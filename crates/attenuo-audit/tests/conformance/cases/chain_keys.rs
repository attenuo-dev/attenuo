//! The keys of the tenants' chains (multi-tenancy plan PR 7, `attenuo_audit::chain_keys`):
//! a chain given its own key is signed by that key alone and trusts its own keys alone; a
//! checkpoint the store's signer made for it before no longer counts; a store that requires
//! own keys signs no chain that has none, and that chain fails closed while the others go on;
//! a tenant's handle changes its own chain's signer and trust only.

use attenuo_audit::{AuditError, ChainOptions, ChainRef, CheckpointTrust};
use attenuo_core::TenantId;

use crate::cases::signed_log::{now, signed};
use crate::common::record;
use crate::factory::Factory;
use crate::support::{keys, keys_of, switched_issuer};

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
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys_of(&[&own, &next])));
    let mut both = vec![own.key_id(), next.key_id()];
    both.sort();
    assert_eq!(kids(&log.chain_trust(&a)), both, "{name}");
    // A trust left without the chain's own signer keeps it: it signs from here on.
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&own)));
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
    log.chain_apply_trust(&default, CheckpointTrust::default());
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
    log.chain_apply_trust(&c, CheckpointTrust::of_keys(&keys(&more)));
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
