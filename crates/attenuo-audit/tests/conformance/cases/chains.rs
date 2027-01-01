//! One audit chain per tenant (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a), through
//! the unscoped log ([`attenuo_audit::AuditChainsIn`]): each tenant's chain starts from its own
//! genesis, holds only records that name it, is read and verified on its own, and leaves the
//! default chain as it was. With a signer, a tenant's checkpoints are version 2 checkpoints of
//! that tenant, which do not verify for another chain.

use attenuo_audit::record_seal::PageEntry;
use attenuo_audit::{
    genesis_v2, AuditEntry, AuditError, AuditRetention, ChainOptions, ChainRef, CheckpointKeys,
    EntryFilter, Order, GENESIS_HASH,
};
use attenuo_core::{Decision, DecisionRecord, DelegationChain, LeaseId, RecordKind, TenantId};

use crate::cases::signed_log::{limits, now, signed};
use crate::common::{chain, record, record_for};
use crate::factory::{Cap, Factory};
use crate::support::switched_issuer;
use crate::support::{keys, keys_of, prune_record};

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

/// The heads of the chains named are signed in one call, for chains about to lose their keys, and
/// each has its own answer, in the order of the names: signed, or with no key, or refused by its
/// signer. A chain with no record is signed at seq 0. A chain not named gets nothing, and one that
/// is refused holds up none of the others.
pub fn the_heads_of_the_chains_named_are_signed(f: &dyn Factory) {
    let (_switch, _issuer, db) = signed(f, 100);
    let log = db.raw_audit();
    log.chains_require_own_keys();
    let name = f.name();
    let [a, b, down, keyless, empty] = [
        "chain-a",
        "chain-b",
        "chain-down",
        "chain-none",
        "chain-empty",
    ]
    .map(tenant);
    let (off, refuses) = switched_issuer();
    for (t, own) in [
        (&a, &switched_issuer().1),
        (&b, &switched_issuer().1),
        (&down, &refuses),
        (&empty, &switched_issuer().1),
    ] {
        log.chain_set_signer(t, Some(own.detached_signer()))
            .unwrap();
    }
    for t in [&a, &a, &b, &down, &keyless] {
        log.chain_append(t, record(1), PLAIN).unwrap();
    }
    off.set_down(true);
    let signed_through = |t: &TenantId| log.tenant_chain_signed(t).unwrap().signed_through;
    let named = [keyless.clone(), a.clone(), empty.clone(), down.clone()];
    for _ in 0..2 {
        let answers = log.chains_checkpoint_heads(&named, now()).unwrap();
        assert!(
            matches!(
                answers.as_slice(),
                [
                    Err(AuditError::NoCheckpointSigner),
                    Ok(()),
                    Ok(()),
                    Err(AuditError::Signer(_)),
                ]
            ),
            "{name}: {answers:?}"
        );
        assert_eq!(signed_through(&a), Some(2), "{name}");
        assert_eq!(signed_through(&empty), Some(0), "{name}: its genesis hash");
        for t in [&b, &down, &keyless] {
            assert_eq!(signed_through(t), None, "{name}: {t}");
        }
    }
    for t in [&a, &empty] {
        let all = log.chain_checkpoints_before(t, u64::MAX, 9).unwrap();
        assert_eq!(all.len(), 1, "{name}: {t}: the second call signs nothing");
    }
    // An empty chain with no key is signed by nothing, whether the store knows it or not.
    log.chain_set_signer(&empty, None).unwrap();
    let no_key = [empty, tenant("chain-new")];
    let answers = log.chains_checkpoint_heads(&no_key, now()).unwrap();
    assert!(
        matches!(
            answers.as_slice(),
            [
                Err(AuditError::NoCheckpointSigner),
                Err(AuditError::NoCheckpointSigner)
            ]
        ),
        "{name}: {answers:?}"
    );

    // Signed, and then without its key: nobody can tell any more.
    log.chain_set_signer(&a, None).unwrap();
    let answers = log.chains_checkpoint_heads(&[a], now()).unwrap();
    assert!(matches!(
        answers.as_slice(),
        [Err(AuditError::NoCheckpointSigner)]
    ));
    assert!(log.chains_checkpoint_heads(&[], now()).unwrap().is_empty());
    let default = [b, TenantId::default_tenant()];
    let e = log.chains_checkpoint_heads(&default, now()).unwrap_err();
    assert!(matches!(e, AuditError::ChainNotServed(_)), "{name}: {e:?}");
    assert_eq!(signed_through(&default[0]), None, "{name}");
}

/// The platform chain is one more chain to the signer: the timer signs its head when it
/// moved, beside the tenants' chains, with the platform's own key, and signs nothing for it
/// when it did not. While the platform has no key its chain is not signed, and the chains
/// beside it are.
pub fn the_platform_chain_is_signed_as_the_others_are(f: &dyn Factory) {
    let (_switch, store, db) = signed(f, 4);
    let log = db.raw_audit();
    let name = f.name();
    let (a, p) = (tenant("chain-a"), TenantId::platform());
    let (of_a, of_p) = (switched_issuer().1, switched_issuer().1);
    log.chains_require_own_keys();
    log.chain_set_signer(&a, Some(of_a.detached_signer()))
        .unwrap();
    log.chain_append(&p, record(0), PLAIN).unwrap();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    assert_eq!(
        log.chains_checkpoint_if_new(now()).unwrap(),
        1,
        "{name}: A alone while the platform has no key"
    );
    assert_eq!(
        log.chain_checkpoint_covering(&p, 0).unwrap(),
        None,
        "{name}"
    );

    log.chain_set_signer(&p, Some(of_p.detached_signer()))
        .unwrap();
    let signed_now = |head: u64| {
        let of_chain = log.chain_checkpoints_before(&p, u64::MAX, 1).unwrap();
        let cp = of_chain.first().unwrap_or_else(|| panic!("{name}: {head}"));
        assert_eq!(cp.seq, head, "{name}");
        assert_eq!(cp.kid, of_p.key_id(), "{name}");
        assert_eq!(cp.tenant.as_deref(), Some("platform"), "{name}");
        assert_eq!(
            cp.head_hash,
            log.chain_range(&p, head, 1).unwrap()[0].entry_hash,
            "{name}"
        );
    };
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 1, "{name}");
    signed_now(1);
    // The signer's own pass signs the boundary at 4: nothing here asks for it.
    for i in 2..5 {
        log.chain_append(&p, record(i), PLAIN).unwrap();
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while log.chain_checkpoint_covering(&p, 4).unwrap().is_none() {
        assert!(
            std::time::Instant::now() < until,
            "{name}: the boundary of the platform chain is not signed"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    signed_now(4);
    // Both moved: both are signed. Then neither: nothing is.
    log.chain_append(&p, record(5), PLAIN).unwrap();
    log.chain_append(&a, record(6), PLAIN).unwrap();
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 2, "{name}");
    signed_now(5);
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 0, "{name}");

    let report = log.chain_verify_signed(&p, &keys(&of_p)).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!((report.checkpoints, report.unsigned_tail), (3, 0), "{name}");
    // The platform's key answers for its chain only: the store's signer keeps none of it.
    let kids = log.signing_kids().unwrap();
    assert!(!kids.contains(&of_p.key_id()), "{name}: {kids:?}");
    assert!(!kids.contains(&store.key_id()), "{name}: {kids:?}");
}

/// The key ids the store answers for hold no key of the platform chain, also on a handle that
/// was not given that key yet: a reload of the store's keys never asks for it. A tenant's
/// chain whose own keys that handle was not given is answered for.
pub fn the_platform_chains_key_is_never_the_stores_to_keep(f: &dyn Factory) {
    let (_switch, store, db) = signed(f, 4);
    let log = db.raw_audit();
    let name = f.name();
    let (a, p) = (tenant("chain-a"), TenantId::platform());
    let (of_a, of_p) = (switched_issuer().1, switched_issuer().1);
    for (t, key) in [(&a, &of_a), (&p, &of_p)] {
        log.chain_set_signer(t, Some(key.detached_signer()))
            .unwrap();
        log.chain_append(t, record(0), PLAIN).unwrap();
    }
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 2, "{name}");
    // Postgres names only keys the handle trusts: it is given both.
    let second = f.open_second(&db);
    second
        .raw_audit()
        .trust_checkpoint_keys(&keys_of(&[&store, &of_a, &of_p]))
        .unwrap();
    let kids = second.raw_audit().signing_kids().unwrap();
    assert!(kids.contains(&of_a.key_id()), "{name}: {kids:?}");
    assert!(!kids.contains(&of_p.key_id()), "{name}: {kids:?}");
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

/// The records of one run, as `kinds` says: a root token (lease l1), an exchange (l2), then
/// decisions and exchanges; every record has an id of its own.
fn run_records(kinds: &[(RecordKind, Decision)]) -> Vec<DecisionRecord> {
    let run = chain("user:mudit", ("l1", "l2"));
    let one = DelegationChain {
        hops: run.hops[..1].to_vec(),
        ..run.clone()
    };
    kinds
        .iter()
        .enumerate()
        .map(|(i, (kind, decision))| {
            let c = if *kind == RecordKind::RootToken {
                &one
            } else {
                &run
            };
            record_for(c, i, decision.clone()).with_kind(*kind)
        })
        .collect()
}

fn seqs(entries: &[AuditEntry]) -> Vec<u64> {
    entries.iter().map(|e| e.seq).collect()
}

const RUN: &[(RecordKind, Decision)] = &[
    (RecordKind::RootToken, Decision::Allow),
    (RecordKind::Exchange, Decision::Allow),
    (RecordKind::Decision, Decision::Deny),
    (RecordKind::Decision, Decision::Allow),
];

/// The newest allowed admin records of a tool, read for many chains at once: for each chain
/// what its own read with that filter answers, at the place of its tenant, with a limit, for a
/// chain that has none or no row at all, and never another tenant's.
pub fn the_newest_admin_records_of_many_chains_are_those_of_each(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let name = f.name();
    let admin = |tool: &str, kind, decision| {
        let mut r = record(1).with_kind(kind);
        (r.tool, r.decision) = (tool.to_owned(), decision);
        r
    };
    let (yes, no) = (Decision::Allow, Decision::Deny);
    let act = || admin("tenant.retired", RecordKind::Admin, yes.clone());
    let (acts, other, none) = (tenant("acts"), tenant("other"), tenant("none"));
    for r in [
        act(),
        admin("tenant.retired", RecordKind::Admin, no.clone()),
        act(),
        admin("tenant.name_reused", RecordKind::Admin, yes.clone()),
        admin("tenant.retired", RecordKind::Decision, yes.clone()),
        act(),
        admin("t1", RecordKind::Decision, yes.clone()),
    ] {
        log.chain_append(&acts, r, PLAIN).unwrap();
    }
    for r in [admin("t1", RecordKind::Decision, yes.clone()), act()] {
        log.chain_append(&other, r, PLAIN).unwrap();
    }
    for tool in ["t1", "tenant.name_reused"] {
        let r = admin(tool, RecordKind::Decision, yes.clone());
        log.chain_append(&none, r, PLAIN).unwrap();
    }
    log.append(act()).unwrap();
    let asked = [none, acts.clone(), tenant("absent"), other, acts];
    for tool in ["tenant.retired", "tenant.name_reused", "t1", "absent"] {
        let filter = EntryFilter {
            kinds: vec![RecordKind::Admin],
            decision: Some(Decision::Allow),
            tool: Some(tool.into()),
            ..EntryFilter::default()
        };
        for limit in [0, 1, 2, 64] {
            let found = log.chains_newest_admin(&asked, tool, limit).unwrap();
            assert_eq!(found.len(), asked.len(), "{name}");
            for (t, found) in asked.iter().zip(&found) {
                let alone =
                    log.chain_entries_matching(t, 1, 100, &filter, Order::Descending, limit);
                assert_eq!(*found, alone.unwrap(), "{name}: {t}, {tool}, {limit}");
            }
            if (tool, limit) == ("tenant.retired", 64) {
                let seqs: Vec<_> = found.iter().map(|e| seqs(e)).collect();
                let want: [&[u64]; 5] = [&[], &[6, 3, 1], &[], &[2], &[6, 3, 1]];
                assert_eq!(seqs, want, "{name}");
            }
        }
    }
    assert!(log.chains_newest_admin(&[], "t1", 1).unwrap().is_empty());
    let default = [TenantId::default_tenant()];
    let refused = log.chains_newest_admin(&default, "t1", 1);
    assert!(
        matches!(refused, Err(AuditError::ChainNotServed(_))),
        "{name}: {refused:?}"
    );
}

/// The filtered and indexed reads of a tenant's chain (multi-tenancy plan PR 5, the reads of
/// part 5c) never yield a row of another chain. Tenant B, the default chain and tenant A hold
/// the same records, ids included, written in turns with B and the default chain first, and B
/// and the default chain hold more after A's head: a read of A that left its tenant would
/// find theirs first. Each read of A answers A's own entries, as A's range reads them (whose
/// hashes no other chain has); the default tenant has no such reads here (its chain is the
/// log).
pub fn a_tenants_reads_never_yield_another_chains_row(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (a, b, c) = (tenant("chain-a"), tenant("chain-b"), tenant("chain-c"));
    let name = f.name();
    let mut records = run_records(RUN);
    // One call, whose arguments a search by their digest finds.
    let digest = "ab".repeat(32);
    records[1].arguments_digest.clone_from(&digest);
    let records = records;
    for r in &records {
        log.chain_append(&b, r.clone(), PLAIN).unwrap();
        log.append(r.clone()).unwrap();
        log.chain_append(&a, r.clone(), PLAIN).unwrap();
    }
    // Past A's head: a deny of the same run in B and in the default chain only.
    let later = run_records(&[
        (RecordKind::RootToken, Decision::Allow),
        (RecordKind::Exchange, Decision::Allow),
        (RecordKind::Decision, Decision::Deny),
    ]);
    for r in &later {
        log.chain_append(&b, r.clone(), PLAIN).unwrap();
        log.append(r.clone()).unwrap();
    }
    let own = log.chain_range(&a, 1, 100).unwrap();
    assert_eq!(seqs(&own), [1, 2, 3, 4], "{name}");
    let tool = records[2].tool.clone();
    let all = EntryFilter::default();
    let deny = EntryFilter {
        decision: Some(Decision::Deny),
        ..EntryFilter::default()
    };
    let exchange = EntryFilter {
        kinds: vec![RecordKind::Exchange],
        chain_id: Some("l1".into()),
        ..EntryFilter::default()
    };

    // By filter, both ways, and a window and a limit.
    let read = |t: &TenantId, lo, hi, f: &EntryFilter, order, n| {
        log.chain_entries_matching(t, lo, hi, f, order, n).unwrap()
    };
    assert_eq!(read(&a, 1, 100, &all, Order::Ascending, 100), own, "{name}");
    let mut back = own.clone();
    back.reverse();
    assert_eq!(
        read(&a, 1, 100, &all, Order::Descending, 100),
        back,
        "{name}"
    );
    assert_eq!(
        read(&a, 1, 100, &deny, Order::Ascending, 100),
        own[2..3],
        "{name}"
    );
    assert_eq!(
        read(&a, 1, 100, &exchange, Order::Ascending, 100),
        own[1..2],
        "{name}"
    );
    let by_digest = |digest: &str| EntryFilter {
        arguments_digest: Some(digest.into()),
        ..EntryFilter::default()
    };
    // An exact match, never a part of a digest.
    let part = by_digest(&digest[..60]);
    for order in [Order::Ascending, Order::Descending] {
        assert_eq!(
            read(&a, 1, 100, &by_digest(&digest), order, 100),
            own[1..2],
            "{name}: {order:?}"
        );
        assert!(read(&a, 1, 100, &part, order, 100).is_empty(), "{name}");
        // The default chain, where the store has these reads.
        if let Some(audit) = &db.raw_audit {
            let read = |f: &EntryFilter| audit.entries_matching(1, 100, f, order, 100).unwrap();
            assert_eq!(seqs(&read(&by_digest(&digest))), [2], "{name}: {order:?}");
            assert!(read(&part).is_empty(), "{name}: {order:?}");
        }
    }
    assert_eq!(
        read(&a, 2, 3, &all, Order::Descending, 1),
        own[2..3],
        "{name}"
    );
    assert!(
        read(&a, 5, 100, &all, Order::Ascending, 100).is_empty(),
        "{name}"
    );
    assert_eq!(
        seqs(&read(&b, 1, 100, &deny, Order::Ascending, 100)),
        [3, 7],
        "{name}"
    );
    // By record id: the same id in B and in the default chain is not A's.
    for (i, r) in records.iter().enumerate() {
        let id = r.id.to_string();
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id).unwrap().as_ref(),
            Some(&own[i]),
            "{name}"
        );
        assert_eq!(
            log.chain_entry_by_record_id(&b, &id)
                .unwrap()
                .map(|e| e.seq),
            Some(i as u64 + 1),
            "{name}"
        );
    }
    // Nothing is sealed in either, and an entry opens as the record it is.
    for t in [&a, &b] {
        assert!(!log.chain_holds_sealed(t, 1, u64::MAX).unwrap(), "{name}");
    }
    assert_eq!(
        log.chain_open_entry(&a, &own[2]).unwrap(),
        own[2].record,
        "{name}"
    );
    for r in &later {
        let id = r.id.to_string();
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id).unwrap(),
            None,
            "{name}"
        );
    }
    // The first of a kind after a seq: B's and the default chain's later deny is not A's.
    let first = |t: &TenantId, after, d: &Decision| {
        log.chain_first_entry_after(t, after, RecordKind::Decision, &tool, d)
            .unwrap()
    };
    assert_eq!(
        first(&a, 0, &Decision::Deny).as_ref(),
        Some(&own[2]),
        "{name}"
    );
    assert_eq!(first(&a, 3, &Decision::Deny), None, "{name}");
    assert_eq!(
        first(&a, 3, &Decision::Allow).as_ref(),
        Some(&own[3]),
        "{name}"
    );
    assert_eq!(
        first(&b, 3, &Decision::Deny).map(|e| e.seq),
        Some(7),
        "{name}"
    );
    // A run's issuance records: A's own, though B issued the same leases again.
    let (l1, l2) = (LeaseId::new("l1"), LeaseId::new("l2"));
    assert_eq!(
        log.chain_issuance_records(&a, "l1", &[&l1, &l2]).unwrap(),
        own[..2],
        "{name}"
    );
    assert!(
        log.chain_issuance_records(&a, "nope", &[&l1])
            .unwrap()
            .is_empty(),
        "{name}"
    );
    assert_eq!(
        seqs(&log.chain_issuance_records(&b, "l1", &[&l1, &l2]).unwrap()),
        [1, 2],
        "{name}"
    );
    for e in &own {
        assert_eq!(e.record.tenant.as_deref(), Some("chain-a"), "{name}");
        // An entry in the clear gives its record as it is, and needs no key.
        assert_eq!(log.chain_open_entry(&a, e).unwrap(), e.record, "{name}");
    }
    let page = log.chain_open_page(&a, &own, None).unwrap();
    assert_eq!(page.len(), own.len(), "{name}");
    assert!(page.iter().all(|p| matches!(p, PageEntry::Clear)), "{name}");
    assert!(!log.chain_seals_records(&a).unwrap(), "{name}: no keys");

    // A chain never written answers nothing, not another chain's rows.
    assert!(
        read(&c, 1, 100, &all, Order::Ascending, 100).is_empty(),
        "{name}"
    );
    let id = records[0].id.to_string();
    assert_eq!(
        log.chain_entry_by_record_id(&c, &id).unwrap(),
        None,
        "{name}"
    );
    assert_eq!(first(&c, 0, &Decision::Deny), None, "{name}");
    assert!(
        log.chain_issuance_records(&c, "l1", &[&l1])
            .unwrap()
            .is_empty(),
        "{name}"
    );

    // The default tenant's chain is the log: none of these reach it.
    let d = TenantId::default_tenant();
    let refused = [
        log.chain_entries_matching(&d, 1, 100, &all, Order::Ascending, 100)
            .err(),
        log.chain_entry_by_record_id(&d, &id).err(),
        log.chain_first_entry_after(&d, 0, RecordKind::Decision, &tool, &Decision::Deny)
            .err(),
        log.chain_issuance_records(&d, "l1", &[&l1]).err(),
        log.chain_holds_sealed(&d, 1, 100).err(),
        log.chain_open_entry(&d, &own[0]).err(),
        log.chain_open_page(&d, &own, None).err(),
        log.chain_seals_records(&d).err(),
    ];
    for err in refused {
        assert!(
            matches!(err, Some(AuditError::ChainNotServed(_))),
            "{name}: {err:?}"
        );
    }
}

/// The platform chain as the other chain (the tenancy design, section 3.11): a tenant's reads
/// never yield one of its rows. The platform chain and tenant A hold the same records, ids
/// included, the platform chain's written first, and the platform chain holds more after A's
/// head; every read of A answers A's own entries, and the platform chain's reads answer its
/// own, which name the platform chain.
pub fn a_tenants_reads_never_yield_a_platform_row(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (a, p) = (tenant("chain-a"), TenantId::platform());
    let name = f.name();
    let records = run_records(RUN);
    for r in &records {
        log.chain_append(&p, r.clone(), PLAIN).unwrap();
        log.chain_append(&a, r.clone(), PLAIN).unwrap();
    }
    let later = run_records(&[(RecordKind::Decision, Decision::Deny)]);
    for r in &later {
        log.chain_append(&p, r.clone(), PLAIN).unwrap();
    }
    let own = log.chain_range(&a, 1, 100).unwrap();
    assert_eq!(seqs(&own), [1, 2, 3, 4], "{name}");
    let platform = log.chain_range(&p, 1, 100).unwrap();
    assert_eq!(seqs(&platform), [1, 2, 3, 4, 5], "{name}");
    for e in &own {
        assert_eq!(e.record.tenant.as_deref(), Some("chain-a"), "{name}");
        assert!(
            platform.iter().all(|q| q.entry_hash != e.entry_hash),
            "{name}"
        );
    }
    for e in &platform {
        assert_eq!(e.record.tenant.as_deref(), Some("platform"), "{name}");
    }
    let all = EntryFilter::default();
    let deny = EntryFilter {
        decision: Some(Decision::Deny),
        ..EntryFilter::default()
    };
    let read = |t: &TenantId, f: &EntryFilter| {
        log.chain_entries_matching(t, 1, 100, f, Order::Ascending, 100)
            .unwrap()
    };
    assert_eq!(read(&a, &all), own, "{name}");
    assert_eq!(seqs(&read(&a, &deny)), [3], "{name}");
    assert_eq!(seqs(&read(&p, &deny)), [3, 5], "{name}");
    for (i, r) in records.iter().enumerate() {
        let id = r.id.to_string();
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id).unwrap().as_ref(),
            Some(&own[i]),
            "{name}"
        );
    }
    for r in &later {
        let id = r.id.to_string();
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id).unwrap(),
            None,
            "{name}"
        );
    }
    let tool = records[2].tool.clone();
    assert_eq!(
        log.chain_first_entry_after(&a, 3, RecordKind::Decision, &tool, &Decision::Deny)
            .unwrap(),
        None,
        "{name}"
    );
    assert_eq!(
        log.chain_first_entry_after(&p, 3, RecordKind::Decision, &tool, &Decision::Deny)
            .unwrap()
            .map(|e| e.seq),
        Some(5),
        "{name}"
    );
    let (l1, l2) = (LeaseId::new("l1"), LeaseId::new("l2"));
    assert_eq!(
        log.chain_issuance_records(&a, "l1", &[&l1, &l2]).unwrap(),
        own[..2],
        "{name}"
    );
    assert!(log.chain_verify(&a).unwrap().ok, "{name}");
    assert!(log.chain_verify(&p).unwrap().ok, "{name}");
}

/// The newest admin records read for many chains at once start after the anchor of each chain,
/// from the commit of its prune on, before and after the prune's deletes.
pub fn the_newest_admin_records_start_at_the_anchor(f: &dyn Factory) {
    let (_switch, _issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let name = f.name();
    let asked = [tenant("chain-a"), tenant("chain-b")];
    for i in 1..=6 {
        let mut r = record(i).with_kind(RecordKind::Admin);
        (r.tool, r.decision) = ("tenant.retired".into(), Decision::Allow);
        for t in &asked {
            log.chain_append(t, r.clone(), PLAIN).unwrap();
        }
    }
    for t in &asked {
        log.chain_settle_checkpoints(t).unwrap();
    }
    let ra = log.chain_retention(&asked[0]).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    for done in [false, true] {
        if done {
            while !ra.prune_step(100).unwrap().done {}
        }
        for limit in [1, 64] {
            let found = log.chains_newest_admin(&asked, "tenant.retired", limit);
            let found: Vec<_> = found.unwrap().iter().map(|e| seqs(e)).collect();
            let cut = |all: &[u64]| all[..limit.min(all.len())].to_vec();
            let want = [cut(&[6, 5]), cut(&[6, 5, 4, 3, 2, 1])];
            assert_eq!(found, want, "{name} done {done}");
        }
    }
}

/// A tenant's filtered and indexed reads start after its own anchor from the commit of its
/// prune on, before and after the prune's deletes, as the default chain's do; another
/// tenant's chain, which holds the same records, is read whole.
pub fn a_tenants_reads_start_at_its_anchor(f: &dyn Factory) {
    let (_switch, _issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();
    // 1 root token, 2 exchange, 3 deny, 4 allow, 5 exchange (l2 again), 6 deny.
    let records = run_records(&[
        (RecordKind::RootToken, Decision::Allow),
        (RecordKind::Exchange, Decision::Allow),
        (RecordKind::Decision, Decision::Deny),
        (RecordKind::Decision, Decision::Allow),
        (RecordKind::Exchange, Decision::Allow),
        (RecordKind::Decision, Decision::Deny),
    ]);
    for r in &records {
        log.chain_append(&a, r.clone(), PLAIN).unwrap();
        log.chain_append(&b, r.clone(), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_settle_checkpoints(&b).unwrap();
    let tool = records[2].tool.clone();
    let id = |seq: usize| records[seq - 1].id.to_string();
    let (l1, l2) = (LeaseId::new("l1"), LeaseId::new("l2"));
    let all = EntryFilter::default();
    let ra = log.chain_retention(&a).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    for done in [false, true] {
        if done {
            while !ra.prune_step(100).unwrap().done {}
        }
        let up = log
            .chain_entries_matching(&a, 1, 100, &all, Order::Ascending, 100)
            .unwrap();
        assert_eq!(seqs(&up), [5, 6, 7], "{name} done {done}");
        let down = log
            .chain_entries_matching(&a, 1, 4, &all, Order::Descending, 100)
            .unwrap();
        assert!(down.is_empty(), "{name} done {done}: {down:?}");
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id(2)).unwrap(),
            None,
            "{name}"
        );
        assert_eq!(
            log.chain_entry_by_record_id(&a, &id(5))
                .unwrap()
                .map(|e| e.seq),
            Some(5),
            "{name} done {done}"
        );
        assert_eq!(
            log.chain_first_entry_after(&a, 0, RecordKind::Decision, &tool, &Decision::Deny)
                .unwrap()
                .map(|e| e.seq),
            Some(6),
            "{name} done {done}"
        );
        let issued = log.chain_issuance_records(&a, "l1", &[&l1, &l2]).unwrap();
        assert_eq!(seqs(&issued), [5], "{name} done {done}");

        // B holds the same records and no anchor: read whole.
        let b_all = log
            .chain_entries_matching(&b, 1, 100, &all, Order::Ascending, 100)
            .unwrap();
        assert_eq!(seqs(&b_all), [1, 2, 3, 4, 5, 6], "{name} done {done}");
        assert_eq!(
            log.chain_entry_by_record_id(&b, &id(2))
                .unwrap()
                .map(|e| e.seq),
            Some(2),
            "{name}"
        );
        assert_eq!(
            log.chain_first_entry_after(&b, 0, RecordKind::Decision, &tool, &Decision::Deny)
                .unwrap()
                .map(|e| e.seq),
            Some(3),
            "{name}"
        );
        let issued = log.chain_issuance_records(&b, "l1", &[&l1, &l2]).unwrap();
        assert_eq!(seqs(&issued), [1, 2], "{name}");
    }
}

/// Each tenant's share of the writer (`attenuo_audit::chain_share`, plan PR 11): a chain whose
/// share is held up to its cap refuses the next append at once (`Overloaded`), before it
/// writes anything; another tenant's chain, the default chain and a revocation of the same
/// chain are written meanwhile. A share given back admits again; a share whose tenant is no
/// longer served is kept while it is held, and once dropped no longer limits its chain.
pub fn a_chain_at_its_share_refuses_alone(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (a, b) = (tenant("share-a"), tenant("share-b"));
    let name = f.name();
    log.chain_shares().set(&a, 1);
    log.chain_shares().set(&b, 1);
    let share = log.chain_shares().get(&a).unwrap();
    let hold_a = || {
        log.chain_shares()
            .hold(&attenuo_audit::ChainRef::of(&a), false)
            .unwrap()
            .unwrap()
    };
    let held = hold_a();
    let refused = log.chain_append(&a, record(0), PLAIN);
    assert!(
        matches!(refused, Err(AuditError::Overloaded(m)) if m == attenuo_audit::SHARE_FULL),
        "{name}: {refused:?}"
    );
    assert_eq!(log.chain_head(&a).unwrap(), None, "{name}: nothing written");
    assert_eq!(share.refused(), 1, "{name}");
    log.chain_append(&b, record(1), PLAIN).unwrap();
    log.append(record(2)).unwrap();
    let revocation = ChainOptions {
        slack: true,
        synced: true,
    };
    log.chain_append(&a, record(3), revocation).unwrap();
    drop(held);
    assert_eq!(share.held(), 0, "{name}: every append gave its place back");
    log.chain_append(&a, record(4), PLAIN).unwrap();
    let again = hold_a();
    // A tenant no longer served keeps its share while it is held, and stays held to it.
    log.chain_shares().retain(&|t| t != &a);
    assert!(
        log.chain_shares().get(&a).is_some(),
        "{name}: kept while held"
    );
    assert!(log.chain_append(&a, record(5), PLAIN).is_err(), "{name}");
    drop(again);
    log.chain_shares().retain(&|t| t != &a);
    assert!(log.chain_shares().get(&a).is_none(), "{name}");
    log.chain_append(&a, record(5), PLAIN).unwrap();
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 3, "{name}");
}

/// Each tenant's `[[audit.export]]` cursors are its own (plan PR 12): the same sink name on
/// two tenants and the default chain is three rows, each placed at its own chain's head or
/// floor, moved, held and kept active on its own; a commit is held to its own chain's head;
/// and the default tenant's cursors are not a tenant chain's. Run on Postgres as the test
/// login (a superuser, which row-level security does not hold), so a statement that forgot
/// its tenant shows here.
pub fn a_tenants_export_cursors_are_its_own(f: &dyn Factory) {
    use attenuo_audit::{ExportProgress, ExportSinkSpec, ExportStart};
    let (_switch, _issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let name = f.name();
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    for i in 0..3 {
        log.chain_append(&b, record(i), PLAIN).unwrap();
    }
    for i in 0..4 {
        log.append(record(i)).unwrap();
    }
    let spec = |start| ExportSinkSpec {
        name: "siem".into(),
        max_lag_records: None,
        start,
    };
    let ca = log.chain_export_cursors(&a).unwrap();
    let cb = log.chain_export_cursors(&b).unwrap();
    assert!(
        matches!(
            log.chain_export_cursors(&TenantId::default_tenant()),
            Err(AuditError::ChainNotServed(_))
        ),
        "{name}: the default chain's cursors are the log's own"
    );
    let ra = ca
        .export_register(&[spec(ExportStart::Beginning)], now())
        .unwrap();
    let rb = cb
        .export_register(&[spec(ExportStart::Now)], now())
        .unwrap();
    let rd = log
        .export_register(&[spec(ExportStart::Now)], now())
        .unwrap();
    assert_eq!(
        (ra.len(), ra[0].delivered_seq),
        (1, 0),
        "{name}: A from its beginning"
    );
    assert_eq!(
        (rb.len(), rb[0].delivered_seq),
        (1, 3),
        "{name}: B at its own head"
    );
    assert_eq!(
        (rd.len(), rd[0].delivered_seq),
        (1, 4),
        "{name}: the default chain at its own head"
    );
    assert_eq!(
        rb[0].delivered_hash,
        Some(log.chain_head(&b).unwrap().unwrap().entry_hash),
        "{name}"
    );
    assert_eq!(
        (
            ca.export_head().unwrap(),
            cb.export_head().unwrap(),
            log.export_head().unwrap()
        ),
        (6, 3, 4),
        "{name}"
    );
    let keys = [
        ca.export_blind_key("siem").unwrap().unwrap(),
        cb.export_blind_key("siem").unwrap().unwrap(),
        log.export_blind_key("siem").unwrap().unwrap(),
    ];
    assert!(
        keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2],
        "{name}"
    );

    // A's commit moves A's row only, and is held to A's head, not B's or the default's.
    let hash_a = |seq: u64| log.chain_range(&a, seq, 1).unwrap()[0].entry_hash.clone();
    let p = ExportProgress {
        after: 0,
        through: 5,
        through_hash: hash_a(5),
        last_sent: Some(5),
    };
    ca.export_mark_inflight("siem", 5).unwrap();
    assert_eq!(
        ca.export_cursor("siem").unwrap().unwrap().inflight_through,
        Some(5),
        "{name}"
    );
    assert_eq!(
        cb.export_cursor("siem").unwrap().unwrap().inflight_through,
        None,
        "{name}"
    );
    assert_eq!(
        ca.export_commit("siem", &p, now()).unwrap().delivered_seq,
        5
    );
    assert_eq!(
        cb.export_cursor("siem").unwrap().unwrap().delivered_seq,
        3,
        "{name}"
    );
    assert_eq!(
        log.export_cursor("siem").unwrap().unwrap().delivered_seq,
        4,
        "{name}"
    );
    let past = ExportProgress {
        after: 3,
        through: 5,
        through_hash: hash_a(5),
        last_sent: Some(5),
    };
    assert!(
        cb.export_commit("siem", &past, now()).is_err(),
        "{name}: past B's head"
    );
    assert_eq!(
        cb.export_cursor("siem").unwrap().unwrap().delivered_seq,
        3,
        "{name}"
    );

    // A registers no sink: A's row goes inactive, B's and the default's stay active, and only
    // the active ones hold a prune back.
    assert!(ca
        .export_register(&[], now())
        .unwrap()
        .iter()
        .all(|c| !c.active));
    assert_eq!(ca.export_prune_hold().unwrap(), None, "{name}");
    assert_eq!(
        cb.export_prune_hold().unwrap(),
        Some((3, "siem".into())),
        "{name}"
    );
    assert!(cb.export_cursor("siem").unwrap().unwrap().active, "{name}");
    assert!(log.export_cursor("siem").unwrap().unwrap().active, "{name}");
    assert_eq!(
        ca.export_cursors().unwrap().len()
            + cb.export_cursors().unwrap().len()
            + log.export_cursors().unwrap().len(),
        3,
        "{name}"
    );
    // Nothing pruned on any chain: no sink skips a gap.
    assert_eq!(
        ca.export_skip_pruned("siem", now()).unwrap(),
        None,
        "{name}"
    );
    assert_eq!(
        cb.export_skip_pruned("siem", now()).unwrap(),
        None,
        "{name}"
    );
    // A sink one tenant never registered is not another's.
    assert_eq!(ca.export_cursor("other").unwrap(), None, "{name}");
}

/// The sink is owed the anchor of each prune of a chain, the oldest first, until it is marked as
/// shipped, on the default chain as on a tenant's.
pub fn each_prune_anchor_is_owed_until_it_is_shipped(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let name = f.name();
    let a = tenant("chain-a");
    let (_own_switch, own) = switched_issuer();
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        log.append(record(20 + i)).unwrap();
        // Settled each time: a signer that runs behind the appends signs the newest boundary only.
        log.chain_settle_checkpoints(&a).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let both = [TenantId::default_tenant(), a.clone()];
    let owed = || -> Vec<Vec<u64>> {
        let read = log.chains_owed(&both, &keys(&issuer)).unwrap();
        read.into_iter()
            .map(|o| {
                let anchors = o.unwrap().anchors;
                anchors.iter().map(|a| a.anchor.through_seq).collect()
            })
            .collect()
    };
    assert_eq!(owed(), vec![Vec::<u64>::new(); 2], "{name}");
    let of_a = log.chain_retention(&a).unwrap();
    let chains: [&dyn AuditRetention; 2] = [log, &*of_a];
    for through in [2, 4] {
        for chain in chains {
            chain
                .prune_through_expecting(
                    through,
                    None,
                    &Default::default(),
                    &limits(),
                    &prune_record,
                )
                .unwrap();
            while !chain.prune_step(100).unwrap().done {}
        }
    }
    assert_eq!(owed(), [vec![2, 4], vec![2, 4]], "{name}");
    of_a.mark_anchor_shipped(2, now()).unwrap();
    assert_eq!(owed(), [vec![2, 4], vec![4]], "{name}");
    log.mark_anchor_shipped(2, now()).unwrap();
    of_a.mark_anchor_shipped(4, now()).unwrap();
    assert_eq!(owed(), [vec![4], vec![]], "{name}");
    log.mark_anchor_shipped(4, now()).unwrap();
    assert_eq!(owed(), vec![Vec::<u64>::new(); 2], "{name}");
}

/// A store that was given no sink keeps no note of a delivery: it takes the call, and the
/// checkpoint stays owed, on the default chain as on a tenant's.
pub fn a_delivery_told_to_a_store_without_a_sink_changes_nothing(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let name = f.name();
    let a = tenant("chain-a");
    let (_own_switch, own) = switched_issuer();
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    for i in 0..2 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        log.append(record(20 + i)).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.settle_checkpoints().unwrap();
    let both = [TenantId::default_tenant(), a];
    let owed = || -> Vec<(u64, String, Option<u64>)> {
        let read = log.chains_owed(&both, &keys(&issuer)).unwrap();
        read.into_iter()
            .map(|o| {
                let o = o.unwrap();
                let cp = o.checkpoint.unwrap();
                (cp.seq, cp.head_hash, o.delivered)
            })
            .collect()
    };
    let before = owed();
    for (chain, (seq, hash, delivered)) in both.iter().zip(&before) {
        assert_eq!((*seq, *delivered), (2, None), "{name}");
        log.chain_note_delivered(chain, *seq, hash, now()).unwrap();
    }
    assert_eq!(owed(), before, "{name}");
}

/// A start asks for the newest checkpoint of a chain and whether it verifies under the keys it
/// read. SQLite answers for the default chain, a tenant's and the platform's, each as a
/// checkpoint of its own chain; an unknown key is a refusal that names the key, not an error.
/// Postgres gives no answer: there the keys are compared by the digests in force.
pub fn the_newest_checkpoint_is_told_with_whether_it_verifies(f: &dyn Factory) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let name = f.name();
    let (a, empty, platform) = (tenant("chain-a"), tenant("chain-b"), TenantId::platform());
    let default = TenantId::default_tenant();
    let (_own_switch, own) = switched_issuer();
    let (_platform_switch, of_platform) = switched_issuer();
    for (t, key) in [(&a, &own), (&empty, &own), (&platform, &of_platform)] {
        if *t != empty {
            log.chain_set_signer(t, Some(key.detached_signer()))
                .unwrap();
        }
    }
    let newest = |t: &TenantId, i| log.chain_newest_checkpoint(t, &keys(i)).unwrap();
    for t in [&default, &a, &platform, &empty] {
        assert_eq!(newest(t, &issuer), None, "{name}: {t} has no checkpoint");
    }

    for i in 0..4 {
        log.append(record(20 + i)).unwrap();
        log.chain_append(&a, record(i), PLAIN).unwrap();
        // Settled each time: a signer that runs behind the appends signs the newest boundary only.
        log.settle_checkpoints().unwrap();
        log.chain_settle_checkpoints(&a).unwrap();
    }
    log.chain_append(&platform, record(1), PLAIN).unwrap();
    log.chain_checkpoint_if_new(&platform, now())
        .unwrap()
        .unwrap();
    let chains = [
        (&default, &issuer, 4),
        (&a, &own, 4),
        (&platform, &of_platform, 1),
    ];
    for (t, key, seq) in chains {
        for asked in [&issuer, &own, &of_platform] {
            let answer = newest(t, asked);
            if name == "postgres" {
                assert_eq!(answer, None, "{name}: {t}");
                continue;
            }
            let answer = answer.unwrap();
            assert_eq!(
                (answer.seq, answer.kid.clone()),
                (seq, key.key_id()),
                "{name}: {t}"
            );
            let verifies = asked.key_id() == key.key_id();
            assert_eq!(
                answer.refused.is_none(),
                verifies,
                "{name}: {t}: {answer:?}"
            );
        }
    }
    assert_eq!(newest(&empty, &own), None, "{name}: a chain with no record");
}
