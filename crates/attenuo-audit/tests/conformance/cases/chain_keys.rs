//! The keys of the tenants' chains (multi-tenancy plan PR 7, `attenuo_audit::chain_keys`):
//! a chain given its own key is signed by that key alone and trusts its own keys alone; a
//! checkpoint the store's signer made for it before no longer counts; a store that requires
//! own keys signs no chain that has none, and that chain fails closed while the others go on;
//! a tenant's handle changes its own chain's signer and trust only.

use attenuo_audit::{AuditChainsIn, AuditError, ChainOptions, ChainRef, CheckpointTrust, GiveKeys};
use attenuo_core::TenantId;

use crate::cases::signed_log::{limits, now, signed};
use crate::common::record;
use crate::factory::Factory;
use crate::support::{keys, keys_of, prune_record, switched_issuer};

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

/// The `kid`s a trust holds, sorted.
fn kids(t: &CheckpointTrust) -> Vec<String> {
    t.kids().map(str::to_owned).collect()
}

/// A chain given its own key: its checkpoints carry that key's `kid` and verify under its
/// keys only, never under the store's; the other chain, and the default chain, are still the
/// store signer's (own keys not required); the default tenant cannot be given a key here.
pub fn a_chain_given_its_own_key_is_signed_by_it_alone(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 1000);
    let log = db.raw_audit();
    let (_own_switch, own) = switched_issuer();
    let (a, b) = (tenant("keys-a"), tenant("keys-b"));
    let name = f.name();

    assert_eq!(
        log.chain_set_signer(&a, Some(own.detached_signer()))
            .unwrap(),
        None,
        "{name}: A had no key of its own"
    );
    assert_eq!(log.chain_signer_kid(&a), Some(own.key_id()), "{name}");
    assert_eq!(log.chain_signer_kid(&b), Some(platform.key_id()), "{name}");
    assert_eq!(
        log.checkpoint_signer_kid(),
        Some(platform.key_id()),
        "{name}"
    );
    assert_eq!(kids(&log.chain_trust(&a)), vec![own.key_id()], "{name}");

    log.chain_append(&a, record(0), PLAIN).unwrap();
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(cp.kid, own.key_id(), "{name}");
    keys(&own).verify_in(&ChainRef::of(&a), &cp).unwrap();
    assert!(
        keys(&platform).verify_in(&ChainRef::of(&a), &cp).is_err(),
        "{name}: the platform's keys do not vouch for A's checkpoint"
    );
    let report = log.chain_verify_signed(&a, &keys(&own)).unwrap();
    assert!(report.ok, "{name}: {report:?}");

    log.chain_append(&b, record(1), PLAIN).unwrap();
    let other = log.chain_checkpoint_signed(&b, now()).unwrap();
    assert_eq!(other.kid, platform.key_id(), "{name}");

    log.append(record(2)).unwrap();
    let default = log.checkpoint_signed(now()).unwrap();
    assert_eq!(default.kid, platform.key_id(), "{name}");

    // A second key replaces the first and answers it.
    let (_next_switch, next) = switched_issuer();
    assert_eq!(
        log.chain_set_signer(&a, Some(next.detached_signer()))
            .unwrap(),
        Some(own.key_id()),
        "{name}"
    );
    // The trust is put in force whole: the new key and the old one, nothing else.
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys_of(&[&own, &next])))
        .unwrap();
    let mut both = vec![own.key_id(), next.key_id()];
    both.sort();
    assert_eq!(kids(&log.chain_trust(&a)), both, "{name}");
    // A trust left without the chain's own signer keeps it: it signs from here on.
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&own)))
        .unwrap();
    assert!(
        kids(&log.chain_trust(&a)).contains(&next.key_id()),
        "{name}"
    );

    let default = TenantId::default_tenant();
    assert!(
        matches!(
            log.chain_set_signer(&default, Some(own.detached_signer())),
            Err(AuditError::ChainNotServed(_))
        ),
        "{name}"
    );
    assert_eq!(log.chain_signer_kid(&default), None, "{name}");
    // Nothing for the default tenant: its trust is the store's.
    let store_trust = kids(&log.checkpoint_trust());
    log.chain_apply_trust(&default, CheckpointTrust::default())
        .unwrap();
    assert_eq!(kids(&log.checkpoint_trust()), store_trust, "{name}");
}

/// A checkpoint the store's signer made for a chain before the chain got its own key does
/// not verify under the chain's keys, and the chain's trust does not hold the store's key;
/// the chain's next checkpoints are its own key's.
pub fn a_store_signed_checkpoint_stops_counting_under_own_keys(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 1000);
    let log = db.raw_audit();
    let (_own_switch, own) = switched_issuer();
    let a = tenant("keys-a");
    let name = f.name();

    log.chain_append(&a, record(0), PLAIN).unwrap();
    let before = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(before.kid, platform.key_id(), "{name}");

    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    assert!(
        !kids(&log.chain_trust(&a)).contains(&platform.key_id()),
        "{name}: the store's key counts for the chain no more"
    );
    let report = log.chain_verify_signed(&a, &keys(&own)).unwrap();
    assert!(
        !report.ok,
        "{name}: a checkpoint by the store's key fails under the chain's keys: {report:?}"
    );

    let head = log.chain_append(&a, record(1), PLAIN).unwrap();
    let after = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(
        (after.seq, after.kid.clone()),
        (head.seq, own.key_id()),
        "{name}"
    );
    keys(&own).verify_in(&ChainRef::of(&a), &after).unwrap();
}

/// With own keys required, a chain never given keys, and a chain given none, are signed by
/// nothing and trust nothing: a checkpoint of either is refused, and appends to it stop at its
/// bound. The chain under its own key goes on, and so does the default chain under the
/// store's signer; a signer that fails stops only the chains it signs.
pub fn own_keys_required_leave_a_keyless_chain_unsigned(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 4);
    let log = db.raw_audit();
    let (own_switch, own) = switched_issuer();
    let (_other_switch, other) = switched_issuer();
    let (a, b, c, d) = (
        tenant("keys-a"),
        tenant("keys-b"),
        tenant("keys-c"),
        tenant("keys-d"),
    );
    let name = f.name();

    // The store trusts its own key (where it keeps a trust of its own: Postgres; SQLite and
    // memory keep none): none of that reaches a chain with no key.
    log.trust_checkpoint_keys(&keys(&platform)).unwrap();
    log.chains_require_own_keys();
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_set_signer(&c, None).unwrap();
    log.chain_set_signer(&d, Some(other.detached_signer()))
        .unwrap();
    for t in [&b, &c] {
        assert_eq!(log.chain_signer_kid(t), None, "{name}: {t}");
        assert!(kids(&log.chain_trust(t)).is_empty(), "{name}: {t}");
        let r = log.chain_checkpoint_signed(t, now());
        assert!(
            matches!(r, Err(AuditError::NoCheckpointSigner)),
            "{name}: {t}: {r:?}"
        );
    }
    // Appends to a keyless chain stop at its bound.
    let mut stopped = None;
    for i in 0..16 {
        if let Err(e) = log.chain_append(&b, record(i), PLAIN) {
            stopped = Some(e);
            break;
        }
    }
    assert!(
        stopped.is_some(),
        "{name}: B was never stopped at its bound"
    );

    // A goes on under its own key, the default chain under the store's signer.
    for i in 0..5 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    let boundary = log.chain_checkpoint_covering(&a, 1).unwrap().unwrap();
    assert_eq!(boundary.kid, own.key_id(), "{name}");
    log.append(record(9)).unwrap();
    assert_eq!(
        log.checkpoint_signed(now()).unwrap().kid,
        platform.key_id(),
        "{name}"
    );

    // A's key goes down: A stops, D (another key) does not.
    own_switch.set_down(true);
    log.chain_append(&a, record(5), PLAIN).unwrap();
    assert!(log.chain_checkpoint_signed(&a, now()).is_err(), "{name}");
    log.chain_append(&d, record(6), PLAIN).unwrap();
    assert_eq!(
        log.chain_checkpoint_signed(&d, now()).unwrap().kid,
        other.key_id(),
        "{name}"
    );
    // In one pass of the timer too: A's failure is answered for A, and D's head is still
    // checkpointed by its own key.
    log.chain_append(&a, record(7), PLAIN).unwrap();
    let head = log.chain_append(&d, record(8), PLAIN).unwrap().seq;
    assert!(
        log.chains_checkpoint_if_new(now()).is_err(),
        "{name}: A's key is down"
    );
    let cp = log
        .chain_checkpoint_covering(&d, head)
        .unwrap()
        .unwrap_or_else(|| panic!("{name}: D's head was not checkpointed"));
    assert_eq!((cp.seq, cp.kid), (head, other.key_id()), "{name}");
    own_switch.set_down(false);
}

/// A tenant's handle changes its own chain's signer and trust, and nothing else: not the
/// store's signer, not the store's trust, not another tenant's chain.
pub fn a_tenant_handle_changes_only_its_own_chain(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 1000);
    let raw = db.raw_audit();
    let (_own_switch, own) = switched_issuer();
    let (_more_switch, more) = switched_issuer();
    let (a, b) = (tenant("keys-a"), tenant("keys-b"));
    let name = f.name();
    let handle = db.in_tenant("keys-a");
    let scoped = handle.audit.as_ref().expect("a signed log");
    let store_trust = kids(&raw.checkpoint_trust());

    assert_eq!(
        scoped.set_checkpoint_signer(own.detached_signer()).unwrap(),
        platform.key_id(),
        "{name}: the store's signer signed A before"
    );
    assert_eq!(scoped.checkpoint_signer_kid(), Some(own.key_id()), "{name}");
    assert_eq!(raw.chain_signer_kid(&a), Some(own.key_id()), "{name}");
    assert_eq!(raw.chain_signer_kid(&b), Some(platform.key_id()), "{name}");
    assert_eq!(
        raw.checkpoint_signer_kid(),
        Some(platform.key_id()),
        "{name}"
    );

    scoped.trust_checkpoint_keys(&keys(&more)).unwrap();
    let mut both = vec![own.key_id(), more.key_id()];
    both.sort();
    assert_eq!(kids(&scoped.checkpoint_trust()), both, "{name}");
    assert_eq!(kids(&raw.chain_trust(&a)), both, "{name}");
    assert_eq!(kids(&raw.checkpoint_trust()), store_trust, "{name}");
    assert!(
        !kids(&raw.chain_trust(&b)).contains(&more.key_id()),
        "{name}"
    );

    let plan = scoped.plan_checkpoint_trust(&keys(&more)).unwrap();
    scoped.apply_checkpoint_trust(plan);
    assert_eq!(
        kids(&raw.chain_trust(&a)),
        both,
        "{name}: its own signer stays"
    );
    assert_eq!(kids(&raw.checkpoint_trust()), store_trust, "{name}");

    let swap = scoped
        .prepare_checkpoint_signer(more.detached_signer())
        .unwrap();
    assert_eq!(swap.commit().unwrap(), own.key_id(), "{name}");
    assert_eq!(raw.chain_signer_kid(&a), Some(more.key_id()), "{name}");
    assert_eq!(
        raw.checkpoint_signer_kid(),
        Some(platform.key_id()),
        "{name}"
    );
}

/// On every store, the signed or not: a chain's key and trust are kept for that chain alone,
/// a chain given no key has none, and once own keys are required a chain never given keys has
/// none and trusts nothing.
pub fn chain_keys_are_kept_per_chain(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (_own_switch, own) = switched_issuer();
    let (a, b, c) = (tenant("keys-a"), tenant("keys-b"), tenant("keys-c"));
    let name = f.name();

    assert_eq!(
        log.chain_set_signer(&a, Some(own.detached_signer()))
            .unwrap(),
        None,
        "{name}"
    );
    log.chain_set_signer(&c, None).unwrap();
    assert_eq!(log.chain_signer_kid(&a), Some(own.key_id()), "{name}");
    assert_eq!(log.chain_signer_kid(&c), None, "{name}");
    assert_eq!(kids(&log.chain_trust(&a)), vec![own.key_id()], "{name}");
    assert!(kids(&log.chain_trust(&c)).is_empty(), "{name}");

    let (_more_switch, more) = switched_issuer();
    log.chain_apply_trust(&c, CheckpointTrust::of_keys(&keys(&more)))
        .unwrap();
    assert_eq!(kids(&log.chain_trust(&c)), vec![more.key_id()], "{name}");
    assert_eq!(kids(&log.chain_trust(&a)), vec![own.key_id()], "{name}");

    // Every key a chain given keys signs with or trusts, across the chains.
    let mut all = vec![own.key_id(), more.key_id()];
    all.sort();
    assert_eq!(
        log.chain_kids().into_iter().collect::<Vec<_>>(),
        all,
        "{name}"
    );

    log.chains_require_own_keys();
    assert_eq!(log.chain_signer_kid(&b), None, "{name}");
    assert!(kids(&log.chain_trust(&b)).is_empty(), "{name}");
    assert_eq!(log.chain_signer_kid(&a), Some(own.key_id()), "{name}");
}

/// No key serves two chains: a tenant's handle refuses the store's signer and a key the
/// store's chain trusts, as a signer or as a key to trust; the default handle refuses a key a
/// tenant's chain signs with or trusts. Each refusal changes nothing.
pub fn no_key_serves_two_chains(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 1000);
    let raw = db.raw_audit();
    let default = db.in_default();
    let store = default.audit.as_ref().expect("a signed log");
    let (_own_switch, own) = switched_issuer();
    let (_trusted_switch, trusted) = switched_issuer();
    let a = tenant("keys-a");
    let name = f.name();
    let handle = db.in_tenant("keys-a");
    let scoped = handle.audit.as_ref().expect("a signed log");
    let refused = |r: Result<(), AuditError>, what: &str| {
        assert!(
            matches!(r, Err(AuditError::KeyOfAnotherChain(_))),
            "{name}: {what}: {r:?}"
        );
    };
    assert!(raw.chain_kids().is_empty(), "{name}");
    // Before own keys are required a chain never given keys is the store signer's by design;
    // from then on no key serves two chains.
    assert!(!raw.chains_own_keys_required(), "{name}");
    raw.chains_require_own_keys();
    assert!(raw.chains_own_keys_required(), "{name}");

    // The store's signer, to a tenant's chain.
    refused(
        scoped
            .set_checkpoint_signer(platform.detached_signer())
            .map(drop),
        "signer",
    );
    refused(
        scoped
            .prepare_checkpoint_signer(platform.detached_signer())
            .map(drop),
        "prepared signer",
    );
    refused(
        scoped.plan_checkpoint_trust(&keys(&platform)).map(drop),
        "planned trust",
    );
    refused(
        scoped.listed_checkpoint_trust(&keys(&platform)).map(drop),
        "listed trust",
    );
    refused(scoped.trust_checkpoint_keys(&keys(&platform)), "trust");
    assert_eq!(raw.chain_signer_kid(&a), None, "{name}");
    // A key the store's chain trusts, where the store keeps a trust of its own (Postgres).
    store.trust_checkpoint_keys(&keys(&trusted)).unwrap();
    if kids(&raw.checkpoint_trust()).contains(&trusted.key_id()) {
        refused(
            scoped.trust_checkpoint_keys(&keys(&trusted)),
            "a trusted key",
        );
        refused(
            scoped
                .set_checkpoint_signer(trusted.detached_signer())
                .map(drop),
            "a trusted key as signer",
        );
    }

    // A key of its own goes in; the store's chain cannot take it then.
    scoped.set_checkpoint_signer(own.detached_signer()).unwrap();
    assert!(raw.chain_kids().contains(&own.key_id()), "{name}");
    refused(
        store.set_checkpoint_signer(own.detached_signer()).map(drop),
        "the tenant's key as the store's signer",
    );
    refused(
        store
            .prepare_checkpoint_signer(own.detached_signer())
            .map(drop),
        "the tenant's key prepared",
    );
    refused(
        store.plan_checkpoint_trust(&keys(&own)).map(drop),
        "the tenant's key planned",
    );
    refused(
        store.listed_checkpoint_trust(&keys(&own)).map(drop),
        "the tenant's key listed",
    );
    refused(
        store.trust_checkpoint_keys(&keys(&own)),
        "the tenant's key trusted",
    );
    assert_eq!(
        raw.checkpoint_signer_kid(),
        Some(platform.key_id()),
        "{name}"
    );
    assert!(
        !kids(&raw.checkpoint_trust()).contains(&own.key_id()),
        "{name}"
    );
}

/// The store itself refuses a key of another chain, at the entry points the server gives a
/// tenant's chain its keys through (`chain_set_signer`, `chain_apply_trust`): once own keys
/// are required, one tenant's chain cannot take a key another tenant's chain signs with or
/// trusts, and the refusal changes nothing. Before, it can (plan PR 5's shared mode).
pub fn a_tenant_chain_refuses_a_key_of_another_tenant_chain(f: &dyn Factory) {
    let db = f.open();
    let log = &*db.raw_log;
    let (_a_switch, a_key) = switched_issuer();
    let (_t_switch, trusted) = switched_issuer();
    let (_b_switch, b_key) = switched_issuer();
    let (a, b) = (tenant("keys-a"), tenant("keys-b"));
    let name = f.name();
    let refused = |r: Result<(), AuditError>, what: &str| {
        assert!(
            matches!(r, Err(AuditError::KeyOfAnotherChain(_))),
            "{name}: {what}: {r:?}"
        );
    };
    log.chains_require_own_keys();
    log.chain_set_signer(&a, Some(a_key.detached_signer()))
        .unwrap();
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys_of(&[&a_key, &trusted])))
        .unwrap();
    log.chain_set_signer(&b, Some(b_key.detached_signer()))
        .unwrap();

    // A's signer and a key A trusts, to B, as a signer and as a trust.
    refused(
        log.chain_set_signer(&b, Some(a_key.detached_signer()))
            .map(drop),
        "A's signer as B's",
    );
    refused(
        log.chain_set_signer(&b, Some(trusted.detached_signer()))
            .map(drop),
        "a key A trusts as B's signer",
    );
    refused(
        log.chain_apply_trust(&b, CheckpointTrust::of_keys(&keys(&a_key))),
        "A's signer in B's trust",
    );
    refused(
        log.chain_apply_trust(&b, CheckpointTrust::of_keys(&keys(&trusted))),
        "a key A trusts in B's trust",
    );
    refused(
        log.chain_check_kids(&b, &[a_key.key_id()]),
        "the check itself",
    );
    // Nothing changed.
    assert_eq!(log.chain_signer_kid(&b), Some(b_key.key_id()), "{name}");
    assert_eq!(kids(&log.chain_trust(&b)), vec![b_key.key_id()], "{name}");
    // A chain's own keys are its own to give again.
    log.chain_set_signer(&a, Some(a_key.detached_signer()))
        .unwrap();
    log.chain_check_kids(&a, &[trusted.key_id()]).unwrap();
    // Once A no longer holds a key, B may take it.
    log.chain_apply_trust(&a, CheckpointTrust::default())
        .unwrap();
    log.chain_apply_trust(&b, CheckpointTrust::of_keys(&keys(&trusted)))
        .unwrap();
    assert!(
        kids(&log.chain_trust(&b)).contains(&trusted.key_id()),
        "{name}"
    );
}

/// The store itself refuses a key shared between its own chain and a tenant's: a tenant's
/// chain cannot take the store's signer or a key the store's chain trusts, and the store's
/// own chain cannot take a key a tenant's chain signs with or trusts, at the store's own
/// entry points (no tenant handle in between).
pub fn the_store_refuses_a_key_shared_with_its_own_chain(f: &dyn Factory) {
    let (_switch, platform, db) = signed(f, 1000);
    let raw = db.raw_audit();
    let (_own_switch, own) = switched_issuer();
    let (_trusted_switch, trusted) = switched_issuer();
    let a = tenant("keys-a");
    let name = f.name();
    let refused = |r: Result<(), AuditError>, what: &str| {
        assert!(
            matches!(r, Err(AuditError::KeyOfAnotherChain(_))),
            "{name}: {what}: {r:?}"
        );
    };
    raw.chains_require_own_keys();

    // The store's signer to a tenant's chain.
    refused(
        raw.chain_set_signer(&a, Some(platform.detached_signer()))
            .map(drop),
        "the store's signer as a tenant's",
    );
    refused(
        raw.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&platform))),
        "the store's signer in a tenant's trust",
    );
    assert_eq!(raw.chain_signer_kid(&a), None, "{name}");
    // A key the store's chain trusts, where the store keeps a trust of its own (Postgres).
    raw.trust_checkpoint_keys(&keys(&trusted)).unwrap();
    if kids(&raw.checkpoint_trust()).contains(&trusted.key_id()) {
        refused(
            raw.chain_set_signer(&a, Some(trusted.detached_signer()))
                .map(drop),
            "a key the store trusts as a tenant's signer",
        );
    }

    // A tenant's key to the store's own chain.
    raw.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    refused(
        raw.set_checkpoint_signer(own.detached_signer()).map(drop),
        "a tenant's key as the store's signer",
    );
    refused(
        raw.prepare_checkpoint_signer(own.detached_signer())
            .map(drop),
        "a tenant's key prepared as the store's signer",
    );
    refused(
        raw.plan_checkpoint_trust(&keys(&own)).map(drop),
        "a tenant's key planned",
    );
    refused(
        raw.listed_checkpoint_trust(&keys(&own)).map(drop),
        "a tenant's key listed",
    );
    refused(
        raw.trust_checkpoint_keys(&keys(&own)),
        "a tenant's key trusted",
    );
    refused(
        raw.chain_check_kids(&TenantId::default_tenant(), &[own.key_id()]),
        "the check itself",
    );
    assert_eq!(
        raw.checkpoint_signer_kid(),
        Some(platform.key_id()),
        "{name}"
    );
}

/// An unfinished prune of a tenant's chain deletes nothing while no key the chain trusts
/// verifies its anchor, and says so; with the key back among the trusted ones it goes on where
/// it was. A finished prune asks for no key.
pub fn a_prune_deletes_nothing_under_an_anchor_no_key_verifies(f: &dyn Factory) {
    let (_switch, _platform, db) = signed(f, 1000);
    let log = db.raw_audit();
    let (_old_switch, old) = switched_issuer();
    let (_new_switch, new) = switched_issuer();
    let (a, name) = (tenant("keys-a"), f.name());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    for i in 0..4 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    let through = log.chain_checkpoint_signed(&a, now()).unwrap().seq;
    let retention = log.chain_retention(&a).unwrap();
    retention
        .prune_through_expecting(through, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let rows = || log.chain_range(&a, 1, 100).unwrap();
    // One row under the key that signed the anchor, so the prune stands half done.
    let first = retention.prune_step(1).unwrap();
    assert_eq!((first.deleted, first.done), (1, false), "{name}");
    let stored = || {
        retention
            .anchors_before(u64::MAX, 100)
            .unwrap()
            .into_iter()
            .map(|a| (a.anchor.through_seq, a.state))
            .collect::<Vec<_>>()
    };

    // The chain changes its key and trusts the new one alone.
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&new)))
        .unwrap();
    // Read under these keys too: on Postgres reads start only at an anchor they verify.
    let before = (rows(), stored());
    for _ in 0..2 {
        let e = retention.prune_step(100).unwrap_err().to_string();
        assert!(e.contains("keys-a"), "{name}: {e}");
        assert!(e.contains("does not verify"), "{name}: {e}");
        assert!(e.contains("nothing was deleted"), "{name}: {e}");
        assert_eq!((rows(), stored()), before, "{name}");
    }

    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys_of(&[&new, &old])))
        .unwrap();
    // Every other row through the boundary was still there to delete.
    let mut deleted = first.deleted;
    loop {
        let step = retention.prune_step(100).unwrap();
        deleted += step.deleted;
        if step.done {
            break;
        }
    }
    assert_eq!(deleted, through, "{name}");
    assert_eq!(rows().first().map(|e| e.seq), Some(through + 1), "{name}");
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&new)))
        .unwrap();
    assert_eq!(
        retention.prune_step(100).unwrap(),
        attenuo_audit::PruneStep::default(),
        "{name}"
    );
}

/// Many chains given their keys in one call end as they do one after another: the same
/// answers, signers and trusts, for keys that two chains want, a key that moves from a chain
/// closed before, a chain that keeps its signer, a source's key as the signer, and the default
/// tenant. A chain refused its keys is closed before the next one is given its own.
pub fn chains_given_their_keys_together_end_as_one_by_one(f: &dyn Factory) {
    let name = f.name();
    let issuers: Vec<_> = (0..9).map(|_| switched_issuer().1).collect();
    let of = |own: usize, trusts: &[usize]| {
        let trusts: Vec<_> = trusts.iter().map(|i| &issuers[*i]).collect();
        Some((
            issuers[own].detached_signer(),
            CheckpointTrust::of_keys(&keys_of(&trusts)),
        ))
    };
    let source = |own: usize, source: usize| {
        let (signer, trust) = of(own, &[own])?;
        Some((signer, trust.with_source_keys(&keys(&issuers[source]))))
    };
    let give = |tenant_name: &str, keys, kept| GiveKeys {
        tenant: TenantId::parse(tenant_name).unwrap_or_else(|_| TenantId::default_tenant()),
        keys,
        kept,
    };
    let first = || {
        vec![
            give("many-a", of(0, &[0]), false),
            give("many-b", of(1, &[1]), false),
            give("many-c", of(2, &[2]), false),
        ]
    };
    let second = || {
        vec![
            // Closed, so that its key can go to another.
            give("many-a", None, false),
            give("many-d", of(0, &[0]), false),
            // Its signer is another's: refused and closed.
            give("many-e", of(1, &[1]), false),
            // It lists a key that signs another: refused with its signer set, then closed, so
            // that signer is free for the next one.
            give("many-f", of(3, &[3, 1]), false),
            give("many-g", of(3, &[3]), false),
            // It has its signer and only gets a trust.
            give("many-b", of(1, &[1, 6]), true),
            // Refused, and left as it is.
            give("many-c", of(2, &[2, 3]), true),
            // A source's key is never the signer.
            give("many-h", source(5, 5), false),
            give("many-i", source(5, 4), false),
            give("default", of(5, &[5]), false),
            // Its signer is another one now, so it does not stay, also when its trust is refused:
            // no other chain signs with it.
            give("many-d", of(7, &[7]), true),
            give("many-d", of(8, &[8, 1]), true),
            give("many-i", of(8, &[8]), false),
        ]
    };
    let one_by_one = |log: &dyn AuditChainsIn, chains: Vec<GiveKeys>| -> Vec<_> {
        let close = |t: &TenantId| {
            let unset = log.chain_set_signer(t, None).map(drop);
            unset.and(log.chain_apply_trust(t, CheckpointTrust::default()))
        };
        let give = |of: GiveKeys| {
            let Some((signer, trust)) = of.keys else {
                return close(&of.tenant);
            };
            let kept = of.kept && log.chain_signer_kid(&of.tenant) == Some(signer.kid());
            let set = match kept {
                true => Ok(()),
                false => log.chain_set_signer(&of.tenant, Some(signer)).map(drop),
            };
            let given = set.and_then(|()| log.chain_apply_trust(&of.tenant, trust));
            if given.is_err() && !of.kept {
                let _ = close(&of.tenant);
            }
            given
        };
        chains.into_iter().map(give).collect()
    };
    // The answers of both calls, and what each chain has then.
    let run = |one: bool| {
        let (_switch, _platform, db) = signed(f, 1000);
        let log = db.raw_audit();
        log.chains_require_own_keys();
        let mut seen = Vec::new();
        for chains in [first(), second()] {
            let answers = match one {
                true => one_by_one(log, chains),
                false => log.chains_give_keys(chains),
            };
            seen.push(answers.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>());
            for chain in "abcdefghi".chars() {
                let t = tenant(&format!("many-{chain}"));
                let trust = log.chain_trust(&t);
                let source: Vec<_> = trust.source_kids().collect();
                let signer = log.chain_signer_kid(&t);
                seen.push(vec![format!(
                    "{t} {signer:?} {:?} {source:?}",
                    kids(&trust)
                )]);
            }
        }
        seen
    };
    let (apart, together) = (run(true), run(false));
    assert_eq!(apart, together, "{name}");
    let refused: Vec<bool> = together[10].iter().map(|r| r != "Ok(())").collect();
    assert_eq!(
        refused,
        [false, false, true, true, false, false, true, true, false, true, false, true, true],
        "{name}: {:?}",
        together[10]
    );
    let new = Some(issuers[8].detached_signer().kid());
    assert!(
        together[14][0].starts_with(&format!("many-d {new:?} ")),
        "{name}: {:?}",
        together[14]
    );
}
