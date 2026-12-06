//! One audit chain per tenant (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a), through
//! the unscoped log ([`attenuo_audit::AuditChainsIn`]): each tenant's chain starts from its own
//! genesis, holds only records that name it, is read and verified on its own, and leaves the
//! default chain as it was. With a signer, a tenant's checkpoints are version 2 checkpoints of
//! that tenant, which do not verify for another chain.

use attenuo_audit::{genesis_v2, AuditError, ChainOptions, ChainRef, CheckpointKeys, GENESIS_HASH};
use attenuo_core::TenantId;

use crate::cases::signed_log::{limits, now, signed};
use crate::common::record;
use crate::factory::{Cap, Factory};
use crate::support::{keys, prune_record};

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

/// Two tenants' chains and the default chain of one store: each its own seqs, links,
/// genesis and records; a record of one tenant is refused on another's chain; the default
/// tenant has no chain here (its chain is the log).
pub fn each_tenant_has_its_own_chain(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();

    assert_eq!(log.chain_head(&a).unwrap(), None, "{name}");
    assert!(log.chain_range(&a, 1, 10).unwrap().is_empty(), "{name}");
    let empty = log.chain_verify(&a).unwrap();
    assert!(empty.ok && empty.entries == 0, "{name}: {empty:?}");

    // The default chain, then A and B in turns.
    let d1 = log.append(record(0)).unwrap();
    let a1 = log.chain_append(&a, record(1), PLAIN).unwrap();
    let b1 = log.chain_append(&b, record(2), PLAIN).unwrap();
    let a2 = log.chain_append(&a, record(3), PLAIN).unwrap();
    let a3 = log
        .chain_append(
            &a,
            record(4),
            ChainOptions {
                slack: false,
                synced: true,
            },
        )
        .unwrap();
    let d2 = log.append(record(5)).unwrap();

    assert_eq!((d1.seq, d2.seq), (1, 2), "{name}");
    assert_eq!(d1.prev_hash, GENESIS_HASH, "{name}");
    assert_eq!(
        d1.record.tenant, None,
        "{name}: a default record has no tenant"
    );
    assert_eq!(d2.prev_hash, d1.entry_hash, "{name}");

    assert_eq!((a1.seq, a2.seq, a3.seq, b1.seq), (1, 2, 3, 1), "{name}");
    assert_eq!(a1.prev_hash, genesis_v2("chain-a"), "{name}");
    assert_eq!(b1.prev_hash, genesis_v2("chain-b"), "{name}");
    assert_eq!(a2.prev_hash, a1.entry_hash, "{name}");
    assert_eq!(a3.prev_hash, a2.entry_hash, "{name}");
    for e in [&a1, &a2, &a3] {
        assert_eq!(e.record.tenant.as_deref(), Some("chain-a"), "{name}");
    }
    assert_eq!(b1.record.tenant.as_deref(), Some("chain-b"), "{name}");

    assert_eq!(log.chain_head(&a).unwrap().unwrap(), a3, "{name}");
    assert_eq!(log.chain_head(&b).unwrap().unwrap(), b1, "{name}");
    assert_eq!(log.head().unwrap().unwrap(), d2, "{name}");
    assert_eq!(
        log.chain_range(&a, 2, 1).unwrap(),
        vec![a2.clone()],
        "{name}"
    );
    assert_eq!(
        log.chain_range(&a, 1, usize::MAX).unwrap(),
        vec![a1.clone(), a2.clone(), a3.clone()],
        "{name}"
    );
    assert!(log.chain_range(&a, 4, 10).unwrap().is_empty(), "{name}");
    assert_eq!(log.range(1, usize::MAX).unwrap(), vec![d1, d2], "{name}");

    let ra = log.chain_verify(&a).unwrap();
    assert!(ra.ok && ra.entries == 3, "{name}: {ra:?}");
    let rb = log.chain_verify(&b).unwrap();
    assert!(rb.ok && rb.entries == 1, "{name}: {rb:?}");
    let rd = log.verify_chain().unwrap();
    assert!(rd.ok && rd.entries == 2, "{name}: {rd:?}");

    // A record that names B is refused on A's chain, and nothing is written.
    let mut other = record(6);
    other.tenant = Some("chain-b".into());
    let err = log.chain_append(&a, other, PLAIN).unwrap_err();
    assert!(
        matches!(err, AuditError::ChainNotServed(_)),
        "{name}: {err:?}"
    );
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 3, "{name}");

    // The default tenant has no chain of its own here: its chain is the log.
    let default = TenantId::default_tenant();
    for err in [
        log.chain_append(&default, record(7), PLAIN).unwrap_err(),
        log.chain_head(&default).unwrap_err(),
        log.chain_range(&default, 1, 1).unwrap_err(),
        log.chain_verify(&default).unwrap_err(),
        log.chain_checkpoints_between(&default, 0, u64::MAX)
            .unwrap_err(),
        log.chain_checkpoint_signed(&default, now()).unwrap_err(),
        log.chain_verify_signed(&default, &CheckpointKeys::default())
            .unwrap_err(),
    ] {
        assert!(
            matches!(err, AuditError::ChainNotServed(_)),
            "{name}: {err:?}"
        );
    }
    assert_eq!(log.head().unwrap().unwrap().seq, 2, "{name}");

    if !f.has(Cap::SignedLog) {
        // A store without a signer signs no tenant checkpoint and stores none.
        let err = log.chain_checkpoint_signed(&a, now()).unwrap_err();
        assert!(
            matches!(err, AuditError::NoCheckpointSigner),
            "{name}: {err:?}"
        );
        assert!(log
            .chain_checkpoints_between(&a, 0, u64::MAX)
            .unwrap()
            .is_empty());
    }
}

/// A tenant's checkpoints: version 2, of the tenant, at its head (the genesis at seq 0 for
/// a chain never written), stored once, verified with the chain; a checkpoint of A does not
/// verify for B, and B's chain holds none of A's.
pub fn tenant_checkpoints_name_their_chain(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 1000);
    let log = db.raw_audit();
    let keys = keys(&issuer);
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();

    let at_genesis = log.chain_checkpoint_signed(&b, now()).unwrap();
    assert_eq!(at_genesis.seq, 0, "{name}");
    assert_eq!(at_genesis.head_hash, genesis_v2("chain-b"), "{name}");
    assert_eq!(at_genesis.tenant.as_deref(), Some("chain-b"), "{name}");

    log.chain_append(&a, record(0), PLAIN).unwrap();
    let head = log.chain_append(&a, record(1), PLAIN).unwrap();
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(cp.seq, 2, "{name}");
    assert_eq!(cp.head_hash, head.entry_hash, "{name}");
    assert_eq!(cp.tenant.as_deref(), Some("chain-a"), "{name}");
    assert_eq!(cp.context(), "attenuo-checkpoint-v2", "{name}");
    // The head has one: the stored one, not a second.
    assert_eq!(
        log.chain_checkpoint_signed(&a, now()).unwrap(),
        cp,
        "{name}"
    );
    assert_eq!(
        log.chain_checkpoints_between(&a, 0, u64::MAX).unwrap(),
        vec![cp.clone()],
        "{name}"
    );
    assert!(log.chain_checkpoints_between(&a, 3, 9).unwrap().is_empty());
    assert_eq!(
        log.chain_checkpoints_between(&b, 0, u64::MAX).unwrap(),
        vec![at_genesis.clone()],
        "{name}"
    );
    // The default chain has none of them.
    assert!(
        log.checkpoints_between(0, u64::MAX).unwrap().is_empty(),
        "{name}"
    );

    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!((report.entries, report.checkpoints), (2, 1), "{name}");
    assert_eq!(report.last_signed_seq, Some(2), "{name}");
    assert_eq!(report.unsigned_tail, 0, "{name}");

    // A checkpoint of A is not one of B, nor of the default chain.
    keys.verify_in(&ChainRef::of(&a), &cp).unwrap();
    assert!(keys.verify_in(&ChainRef::of(&b), &cp).is_err(), "{name}");
    assert!(
        keys.verify_in(&ChainRef::default_chain(), &cp).is_err(),
        "{name}"
    );
    // Relabelled as B's, its signature no longer holds: the tenant is in what was signed.
    let mut relabelled = cp.clone();
    relabelled.tenant = Some("chain-b".into());
    assert!(
        keys.verify_in(&ChainRef::of(&b), &relabelled).is_err(),
        "{name}"
    );

    // Entries after the checkpoint are its unsigned tail.
    log.chain_append(&a, record(2), PLAIN).unwrap();
    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!(report.unsigned_tail, 1, "{name}");
}

/// The signer per chain (multi-tenancy plan PR 5, part 5b): a tenant's chain gets its boundary
/// checkpoints when a caller settles it, the timer's checkpoint of its head when it moved (one
/// chain, or every chain at once), and its checkpoint reads, each on its own chain only. The default tenant is refused here, and
/// the default chain and another tenant's chain get none of these checkpoints.
pub fn tenant_chains_are_signed_on_their_own(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 4);
    let log = db.raw_audit();
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();
    let kid = issuer.key_id();

    for i in 0..5 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    let boundary = log.chain_checkpoint_covering(&a, 1).unwrap().unwrap();
    assert_eq!(boundary.seq, 4, "{name}: the boundary of A");
    assert_eq!(boundary.tenant.as_deref(), Some("chain-a"), "{name}");
    assert_eq!(
        boundary.head_hash,
        log.chain_range(&a, 4, 1).unwrap()[0].entry_hash,
        "{name}"
    );

    // The timer: A's head moved past its newest checkpoint, B never moved, C has one entry.
    let c = tenant("chain-c");
    let c1 = log.chain_append(&c, record(9), PLAIN).unwrap();
    assert_eq!(
        log.chains_checkpoint_if_new(now()).unwrap(),
        2,
        "{name}: A and C"
    );
    let head = log.chain_checkpoint_covering(&a, 5).unwrap().unwrap();
    assert_eq!(head.seq, 5, "{name}");
    let c_head = log.chain_checkpoint_covering(&c, 1).unwrap().unwrap();
    assert_eq!(
        (c_head.seq, c_head.head_hash.clone()),
        (1, c1.entry_hash),
        "{name}"
    );
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 0, "{name}");
    assert_eq!(
        log.chain_checkpoint_if_new(&a, now()).unwrap(),
        None,
        "{name}"
    );
    assert_eq!(
        log.chain_checkpoint_if_new(&b, now()).unwrap(),
        None,
        "{name}"
    );
    log.chain_append(&a, record(6), PLAIN).unwrap();
    let six = log.chain_checkpoint_if_new(&a, now()).unwrap().unwrap();
    assert_eq!(six.seq, 6, "{name}");
    log.chain_settle_checkpoints(&b).unwrap();

    assert_eq!(
        log.chain_checkpoints_before(&a, u64::MAX, 10).unwrap(),
        vec![six.clone(), head.clone(), boundary.clone()],
        "{name}: newest first"
    );
    assert_eq!(
        log.chain_checkpoints_before(&a, 5, 10).unwrap(),
        vec![boundary.clone()],
        "{name}"
    );
    assert_eq!(
        log.chain_checkpoint_covering(&a, 5).unwrap(),
        Some(head.clone()),
        "{name}"
    );
    assert_eq!(
        log.chain_checkpoint_covering(&a, 7).unwrap(),
        None,
        "{name}"
    );
    assert!(log
        .chain_checkpoints_before(&b, u64::MAX, 10)
        .unwrap()
        .is_empty());
    assert_eq!(
        log.chain_checkpoint_covering(&b, 0).unwrap(),
        None,
        "{name}"
    );
    assert!(
        log.checkpoints_before(u64::MAX, 10).unwrap().is_empty(),
        "{name}"
    );

    assert_eq!(
        log.chain_signing_kids(&a)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec![kid.clone()],
        "{name}"
    );
    assert!(log.chain_signing_kids(&b).unwrap().is_empty(), "{name}");
    // The store's own answer covers every chain its signer signed: a key reload must not
    // drop a key a tenant's checkpoint needs.
    assert!(log.signing_kids().unwrap().contains(&kid), "{name}");

    let report = log.chain_verify_signed(&a, &keys(&issuer)).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!((report.checkpoints, report.unsigned_tail), (3, 0), "{name}");

    let default = TenantId::default_tenant();
    for err in [
        log.chain_checkpoint_if_new(&default, now()).unwrap_err(),
        log.chain_settle_checkpoints(&default).unwrap_err(),
        log.chain_checkpoints_before(&default, u64::MAX, 1)
            .unwrap_err(),
        log.chain_checkpoint_covering(&default, 0).unwrap_err(),
        log.chain_signing_kids(&default).unwrap_err(),
    ] {
        assert!(
            matches!(err, AuditError::ChainNotServed(_)),
            "{name}: {err:?}"
        );
    }
}

/// Plan test 9 (multi-tenancy plan PR 5, part 5c): a prune of one tenant's chain deletes that
/// chain's rows and checkpoints below its boundary and leaves its own version 2 anchor, and
/// leaves another tenant's rows and anchor, and the default chain, as they were. The pruned
/// chain still verifies from its anchor.
pub fn a_tenants_prune_leaves_the_other_chains(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let keys = keys(&issuer);
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        log.chain_append(&b, record(10 + i), PLAIN).unwrap();
        log.append(record(20 + i)).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_settle_checkpoints(&b).unwrap();
    log.settle_checkpoints().unwrap();
    let seqs = |t: &TenantId| -> Vec<u64> {
        log.chain_range(t, 1, 100)
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect()
    };
    // B first, through 2, so that it holds an anchor of its own.
    let rb = log.chain_retention(&b).unwrap();
    rb.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !rb.prune_step(100).unwrap().done {}
    let b_rows = log.chain_range(&b, 1, 100).unwrap();
    let b_anchor = rb.newest_anchor().unwrap().expect("B's anchor");
    let b_checkpoints = log.chain_checkpoints_between(&b, 0, u64::MAX).unwrap();
    assert_eq!(seqs(&b), vec![3, 4, 5, 6, 7], "{name}");
    let default_rows = log.range(1, 100).unwrap();

    let ra = log.chain_retention(&a).unwrap();
    let out = ra
        .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert_eq!(out.anchor.anchor.through_seq, 4, "{name}");
    assert_eq!(
        out.checkpoint_after.map(|c| (c.seq, c.tenant)),
        Some((7, Some("chain-a".to_string()))),
        "{name}: the \"after\" checkpoint is A's"
    );
    while !ra.prune_step(100).unwrap().done {}

    // A: its rows and checkpoints below the boundary are gone; its anchor is its own.
    assert_eq!(seqs(&a), vec![5, 6, 7], "{name}");
    assert_eq!(ra.pruned_through().unwrap(), Some(4), "{name}");
    assert_eq!(ra.first_retained_seq().unwrap(), 5, "{name}");
    let anchor = ra.newest_anchor().unwrap().expect("A's anchor").anchor;
    assert_eq!(anchor.tenant.as_deref(), Some("chain-a"), "{name}");
    assert_eq!(anchor.context(), "attenuo-audit-anchor-v2", "{name}");
    keys.verify_anchor_in(&ChainRef::of(&a), &anchor).unwrap();
    assert!(
        keys.verify_anchor_in(&ChainRef::of(&b), &anchor).is_err(),
        "{name}"
    );
    assert!(
        keys.verify_anchor_in(&ChainRef::default_chain(), &anchor)
            .is_err(),
        "{name}"
    );
    assert!(log.chain_checkpoints_between(&a, 0, 3).unwrap().is_empty());
    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    let report = ra.verify_retained_through(7, &keys).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    // The prune record is A's, at its head.
    let head = log.chain_head(&a).unwrap().unwrap();
    assert_eq!(head.seq, 7, "{name}");
    assert_eq!(head.record.tenant.as_deref(), Some("chain-a"), "{name}");

    // B and the default chain are as they were.
    assert_eq!(log.chain_range(&b, 1, 100).unwrap(), b_rows, "{name}");
    assert_eq!(rb.newest_anchor().unwrap(), Some(b_anchor), "{name}");
    assert_eq!(
        log.chain_checkpoints_between(&b, 0, u64::MAX).unwrap(),
        b_checkpoints,
        "{name}"
    );
    assert_eq!(rb.pruned_through().unwrap(), Some(2), "{name}");
    assert!(log.chain_verify_signed(&b, &keys).unwrap().ok, "{name}");
    assert_eq!(log.range(1, 100).unwrap(), default_rows, "{name}");
    assert_eq!(log.pruned_through().unwrap(), None, "{name}");
    // The default tenant's chain is the log: it has no chain retention of its own here.
    assert!(
        log.chain_retention(&TenantId::default_tenant()).is_err(),
        "{name}"
    );
}

/// Plan test 10: an export of tenant A's chain never yields a row or a checkpoint of B, though
/// both chains hold the same seqs; and after A's prune its export starts at A's anchor.
pub fn a_tenants_export_never_yields_another_tenants_row(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let keys = keys(&issuer);
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        log.chain_append(&b, record(i), PLAIN).unwrap();
        log.append(record(i)).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_settle_checkpoints(&b).unwrap();
    log.settle_checkpoints().unwrap();
    let export = |t: &TenantId, from: u64, through: u64| {
        let mut out = Vec::new();
        let n = log
            .chain_retention(t)
            .unwrap()
            .write_export(from, through, "then".to_string(), &mut out)
            .unwrap();
        let e = attenuo_audit::parse_export(std::str::from_utf8(&out).unwrap()).unwrap();
        assert_eq!(n, e.entries.len() as u64, "{name}");
        e
    };
    let only_of = |e: &attenuo_audit::Export, t: &TenantId, label: &str| {
        let others: std::collections::BTreeSet<String> = [&a, &b]
            .into_iter()
            .filter(|o| *o != t)
            .flat_map(|o| log.chain_range(o, 1, 100).unwrap())
            .map(|x| x.entry_hash)
            .chain(log.range(1, 100).unwrap().into_iter().map(|x| x.entry_hash))
            .collect();
        for x in &e.entries {
            assert_eq!(
                x.record.tenant.as_deref(),
                Some(t.as_str()),
                "{name} {label}"
            );
            assert!(!others.contains(&x.entry_hash), "{name} {label}: {x:?}");
        }
        for c in &e.checkpoints {
            assert_eq!(c.tenant.as_deref(), Some(t.as_str()), "{name} {label}");
            keys.verify_in(&ChainRef::of(t), c).unwrap();
        }
    };

    let head = log.chain_head(&a).unwrap().unwrap().seq;
    let all = export(&a, 1, head);
    only_of(&all, &a, "A, whole");
    assert_eq!(
        all.entries,
        log.chain_range(&a, 1, usize::try_from(head).unwrap())
            .unwrap(),
        "{name}"
    );
    assert_eq!(
        all.checkpoints,
        log.chain_checkpoints_between(&a, 1, head).unwrap(),
        "{name}"
    );
    assert!(!all.checkpoints.is_empty(), "{name}");
    let part = export(&b, 2, 5);
    only_of(&part, &b, "B, part");
    assert_eq!(part.entries, log.chain_range(&b, 2, 4).unwrap(), "{name}");

    // After A's prune through 2, A's export starts at its anchor and B's is unchanged.
    let ra = log.chain_retention(&a).unwrap();
    ra.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    let head = log.chain_head(&a).unwrap().unwrap().seq;
    let kept = export(&a, 3, head);
    only_of(&kept, &a, "A, pruned");
    let anchor = kept.header.as_ref().and_then(|h| h.anchor.clone());
    assert_eq!(
        anchor.as_ref().and_then(|x| x.tenant.as_deref()),
        Some("chain-a"),
        "{name}"
    );
    keys.verify_anchor_in(&ChainRef::of(&a), &anchor.unwrap())
        .unwrap();
    assert!(
        ra.write_export(1, head, "then".to_string(), &mut Vec::new())
            .is_err(),
        "{name}: a pruned seq is not exported"
    );
    let bhead = log.chain_head(&b).unwrap().unwrap().seq;
    let b_all = export(&b, 1, bhead);
    only_of(&b_all, &b, "B, whole");
    assert!(b_all.header.and_then(|h| h.anchor).is_none(), "{name}");
}
