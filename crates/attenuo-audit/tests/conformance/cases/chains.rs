//! One audit chain per tenant (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a), through
//! the unscoped log ([`attenuo_audit::AuditChainsIn`]): each tenant's chain starts from its own
//! genesis, holds only records that name it, is read and verified on its own, and leaves the
//! default chain as it was. With a signer, a tenant's checkpoints are version 2 checkpoints of
//! that tenant, which do not verify for another chain.

use attenuo_audit::{genesis_v2, AuditError, ChainOptions, ChainRef, CheckpointKeys, GENESIS_HASH};
use attenuo_core::TenantId;

use crate::cases::signed_log::{now, signed};
use crate::common::record;
use crate::factory::{Cap, Factory};
use crate::support::keys;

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
