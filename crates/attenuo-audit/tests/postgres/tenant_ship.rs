//! Shipping a tenant's chain on Postgres (ADR-0039 section 6; plan PR 5, part 5c): the
//! delivery rows of a tenant's checkpoints and anchors, read by the chain they name only and
//! held by the guard of schema 15 to a checkpoint or anchor of that chain; and a key the
//! keys file dropped (a key with a ceiling) counts for nothing on a tenant's chain, whatever
//! the seq, while the rollback check still compares the sink's checkpoint with the row.

use attenuo_audit::postgres::{judge_reference, Delivery, DeliveryKind, Reference};
use attenuo_audit::{AuditChainsIn, AuditLog, AuditSink, ChainOptions, ChainRef};
use attenuo_core::TenantId;

use crate::audit::{
    hooks_of_a_paused_prune, issuer, keys, limits, noting_hooks, prune_record, signed, sql,
    the_second_of_two_prunes_waits_for_the_firsts_anchor,
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record,
};
use crate::cluster::Bare;
use crate::common::record;
use crate::replication::{checkpointed, led_log};
use crate::tenant_chain::ready;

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

/// A head whose checkpoint does not verify is not signed for the timer: it asks for a checkpoint
/// there, and says what stands in its place.
#[test]
fn a_head_whose_checkpoint_does_not_verify_is_not_signed_yet() {
    let Some(schema) = ready("a_head_whose_checkpoint_does_not_verify_is_not_signed_yet") else {
        return;
    };
    let log = signed(&schema, &issuer(), 100);
    let keys: Vec<_> = ["acme", "beta"].map(|name| (t(name), issuer())).into();
    for (tenant, key) in &keys {
        log.chain_set_signer(tenant, Some(key.detached_signer()))
            .unwrap();
        for i in 0..3 {
            log.chain_append(tenant, record(i), PLAIN).unwrap();
        }
    }
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(log.chains_checkpoint_if_new(now).unwrap(), 2);
    assert_eq!(log.chains_checkpoint_if_new(now).unwrap(), 0);
    // acme's checkpoint gets beta's signature, past the table's trigger.
    sql(
        &schema,
        "ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         UPDATE tenant_checkpoints SET signature = (SELECT signature FROM tenant_checkpoints \
             WHERE tenant = 'beta') WHERE tenant = 'acme'; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER;",
    )
    .unwrap();
    let e = log.chains_checkpoint_if_new(now).unwrap_err().to_string();
    assert!(e.contains("under a key this handle does not trust"), "{e}");
    // One that does not decode keeps no other chain from its checkpoint.
    let beta = &keys[1].0;
    log.chain_append(beta, record(3), PLAIN).unwrap();
    sql(
        &schema,
        "ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         ALTER TABLE tenant_checkpoints ALTER signature DROP NOT NULL; \
         UPDATE tenant_checkpoints SET signature = NULL WHERE tenant = 'acme'; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER;",
    )
    .unwrap();
    assert!(log.chains_checkpoint_if_new(now).is_err());
    let newest = log.chain_checkpoints_before(beta, u64::MAX, 1).unwrap();
    assert_eq!(newest[0].seq, 4);
}

/// A delivery of the platform chain's checkpoint names that chain in what its row says was
/// signed, as a tenant's does.
#[test]
fn a_delivery_of_the_platform_chain_is_of_that_chain() {
    let Some(db) = Bare::new("a_delivery_of_the_platform_chain_is_of_that_chain") else {
        return;
    };
    let (node, own) = (issuer(), issuer());
    let (_lease, log) = led_log(&db, "sink-a", &node);
    let (platform, acme) = (TenantId::platform(), t("acme"));
    for (tenant, key) in [(&platform, &own), (&acme, &node)] {
        log.chain_set_signer(tenant, Some(key.detached_signer()))
            .unwrap();
        log.chain_append(tenant, record(0), PLAIN).unwrap();
    }
    // The timer's pass signs both.
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(log.chains_checkpoint_if_new(now).unwrap(), 2);
    for tenant in [&platform, &acme] {
        let chain = ChainRef::of(tenant);
        let cp = log
            .chain_checkpoints_before(tenant, u64::MAX, 1)
            .unwrap()
            .remove(0);
        assert!(log
            .record_delivery_in(&chain, DeliveryKind::Checkpoint, cp.seq, &cp.head_hash)
            .unwrap());
        assert_eq!(log.delivered_through_in(&chain).unwrap(), Some(cp.seq));
        let rows = log.deliveries_in(&chain, DeliveryKind::Checkpoint).unwrap();
        assert_eq!(rows.len(), 1, "{tenant}");
        assert_eq!(
            rows[0].payload(),
            Delivery::signing_payload_in(
                &chain,
                DeliveryKind::Checkpoint,
                cp.seq,
                &cp.head_hash,
                "sink-a"
            ),
            "{tenant}"
        );
    }
}

/// A record that waits for the platform chain reaches it, and no other chain, through the
/// drain's own pass over the chains with records waiting.
#[test]
fn pending_records_reach_the_platform_chain_only() {
    let Some(db) = Bare::new("pending_records_reach_the_platform_chain_only") else {
        return;
    };
    let (_lease, log) = led_log(&db, "sink-a", &issuer());
    let log = log.with_drain_interval(std::time::Duration::from_millis(50));
    let (platform, acme) = (TenantId::platform(), t("acme"));
    log.chain_append(&platform, record(0), PLAIN).unwrap();
    log.chain_append(&acme, record(1), PLAIN).unwrap();
    let mut waiting = record(2);
    waiting.tenant = Some("platform".into());
    let json = attenuo_audit::canonical_record_json(&waiting).replace('\'', "''");
    db.sql(&format!(
        "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
         VALUES ('platform', '{}', '{json}', false, '2026-10-23T00:00:00Z')",
        waiting.id
    ))
    .unwrap();
    // An append to the default chain starts the drain and takes only its own chain's records.
    log.append(record(3)).unwrap();
    let id = waiting.id.to_string();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let found = loop {
        let found = log.chain_entry_by_record_id(&platform, &id).unwrap();
        if found.is_some() || std::time::Instant::now() > until {
            break found;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(found.expect("drained to the platform chain").seq, 2);
    assert_eq!(db.value("SELECT count(*) FROM audit_pending"), 0);
    assert_eq!(log.chain_head(&acme).unwrap().unwrap().seq, 1);
    assert_eq!(log.head().unwrap().unwrap().seq, 1);
    assert!(log.chain_verify(&platform).unwrap().ok);
}

/// A pass that runs right after the commit of a prune of a tenant's chain hands the checkpoint
/// at the prune record to the hook after the anchor, and once, as on the default chain.
#[test]
fn a_pass_during_a_tenant_prune_ships_the_prune_records_checkpoint_after_the_anchor() {
    let Some(schema) =
        ready("a_pass_during_a_tenant_prune_ships_the_prune_records_checkpoint_after_the_anchor")
    else {
        return;
    };
    let issuer = issuer();
    let (log, seen) = noting_hooks(signed(&schema, &issuer, 4));
    let acme = t("acme");
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
        log.chain_settle_checkpoints(&acme).unwrap();
    }
    let seqs = || -> Vec<u64> {
        let cps = log.chain_checkpoints_between(&acme, 0, 100).unwrap();
        cps.iter().map(|c| c.seq).collect()
    };
    assert_eq!(seqs(), [4]);
    let ra = log.chain_retention(&acme).unwrap();
    let hooks = hooks_of_a_paused_prune(
        &log,
        &seen,
        "checkpoint 7",
        || {
            ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
                .unwrap();
        },
        // It asks for a pass; whether that pass ends in time is not what is tested.
        || _ = log.chain_settle_checkpoints(&acme),
        || seqs().contains(&7),
    );
    assert_eq!(hooks, ["checkpoint 6", "anchor 7", "checkpoint 7"]);
    assert_eq!(seqs(), [4, 6, 7]);
}

/// The "before" checkpoint of a prune of a tenant's chain waits for the anchor of the prune it
/// follows, as on the default chain.
#[test]
fn a_tenant_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows() {
    let Some(schema) =
        ready("a_tenant_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows")
    else {
        return;
    };
    let acme = t("acme");
    the_second_of_two_prunes_waits_for_the_firsts_anchor(
        signed(&schema, &issuer(), 4),
        |log, through| {
            let ra = log.chain_retention(&acme).unwrap();
            while ra.prune_step(100).unwrap().through_seq.is_some() {}
            ra.prune_through_expecting(
                through,
                None,
                &Default::default(),
                &limits(),
                &prune_record,
            )
            .unwrap();
        },
        |log| {
            for i in 0..10 {
                log.chain_append(&acme, record(i), PLAIN).unwrap();
                log.chain_settle_checkpoints(&acme).unwrap();
            }
        },
        |log| {
            let cps = log.chain_checkpoints_between(&acme, 0, 100).unwrap();
            cps.iter().any(|c| c.seq == 11)
        },
    );
}

/// The anchors of two prunes of a tenant's chain go in order also when a pass signed the first
/// prune's record, as on the default chain.
#[test]
fn two_tenant_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record() {
    let Some(schema) =
        ready("two_tenant_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record")
    else {
        return;
    };
    let acme = t("acme");
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
        signed(&schema, &issuer(), 4),
        |log, through| {
            let ra = log.chain_retention(&acme).unwrap();
            while ra.prune_step(100).unwrap().through_seq.is_some() {}
            ra.prune_through_expecting(
                through,
                None,
                &Default::default(),
                &limits(),
                &prune_record,
            )
            .unwrap();
        },
        |log| {
            for i in 0..10 {
                log.chain_append(&acme, record(i), PLAIN).unwrap();
                log.chain_settle_checkpoints(&acme).unwrap();
            }
        },
        // It asks for a pass; whether that pass ends in time is not what is tested.
        |log| _ = log.chain_settle_checkpoints(&acme),
        |log| {
            let cps = log.chain_checkpoints_between(&acme, 0, 100).unwrap();
            cps.iter().map(|c| c.seq).collect()
        },
        |log| {
            log.chain_retention(&acme)
                .unwrap()
                .pruned_through()
                .unwrap()
        },
    );
}
