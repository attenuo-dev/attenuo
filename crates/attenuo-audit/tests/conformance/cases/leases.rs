//! Plan items 1, 3, 4 (sessions) and 14 (session and lease retention): the lease registry.
//! Register, renew, expiry, an unknown lease inactive, revoke with its cascade counting only
//! changes, revoke and renew of an unknown or revoked lease refused, a register under a run
//! being deleted refused, a selector's preview equal to its revocation; the write-once
//! records; session bindings; the bounded retention passes. Moved here from
//! `tests/leases.rs`, unchanged but for the store they open.

use attenuo_audit::{AuditError, LeaseCnf, LeaseSelector, LeaseStatus, SessionBinding};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::{Factory, Leases};
use crate::harness::stores;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// root -> a -> (a1, a2 -> a2x); root -> b. All expire an hour after t0.
fn tree(store: &dyn Leases) {
    let exp = t0() + Duration::hours(1);
    store.register(&id("root"), None, exp).unwrap();
    store.register(&id("a"), Some(&id("root")), exp).unwrap();
    store.register(&id("a1"), Some(&id("a")), exp).unwrap();
    store.register(&id("a2"), Some(&id("a")), exp).unwrap();
    store.register(&id("a2x"), Some(&id("a2")), exp).unwrap();
    store.register(&id("b"), Some(&id("root")), exp).unwrap();
}

fn ids_of(leases: &[LeaseId]) -> Vec<&str> {
    leases.iter().map(|l| l.0.as_str()).collect()
}

fn user(s: &str) -> LeaseSelector {
    LeaseSelector::Subject(s.into())
}

/// [`tree`] for alice, every lease but `b` with its subject recorded (`b` stands for a lease
/// registered before subjects were kept); bob's chain `broot -> bchild`; and `legacy`, a root
/// with no subject.
fn two_users(store: &dyn Leases) {
    tree(store);
    for l in ["root", "a", "a1", "a2", "a2x"] {
        store.record_subject(&id(l), "alice").unwrap();
    }
    let exp = t0() + Duration::hours(1);
    store.register(&id("broot"), None, exp).unwrap();
    store
        .register(&id("bchild"), Some(&id("broot")), exp)
        .unwrap();
    store.record_subject(&id("broot"), "bob").unwrap();
    store.record_subject(&id("bchild"), "bob").unwrap();
    store.register(&id("legacy"), None, exp).unwrap();
}

/// A session digest stand-in (the stores take any string; the proxy passes SHA-256 hex).
const S1: &str = "5e55101100000000000000000000000000000000000000000000000000000001";

const S2: &str = "5e55101100000000000000000000000000000000000000000000000000000002";

fn session(s: &str) -> LeaseSelector {
    LeaseSelector::Session(s.into())
}

/// The default `[leases] session_retention_seconds`: a day.
const GRACE: Duration = Duration::hours(24);

/// Run `prune_sessions` passes of `batch` until one wraps; the total pruned.
fn prune_all(s: &dyn Leases, now: time::OffsetDateTime, batch: usize) -> u64 {
    let mut pruned = 0;
    for _ in 0..10_000 {
        let pass = s.prune_sessions(now, GRACE, batch).unwrap();
        assert!(pass.examined <= batch as u64 && pass.pruned <= pass.examined);
        pruned += pass.pruned;
        if pass.wrapped {
            return pruned;
        }
    }
    panic!("no pass wrapped");
}

/// The default `[leases] retention_seconds`: a week.
pub(crate) const RETAIN: Duration = Duration::weeks(1);

/// Run `prune_leases` passes of `batch` until one wraps; the total pruned.
fn prune_leases_all(s: &dyn Leases, now: time::OffsetDateTime, batch: usize) -> u64 {
    let mut pruned = 0;
    for _ in 0..10_000 {
        let pass = s.prune_leases(now, RETAIN, batch).unwrap();
        assert!(pass.examined <= batch as u64, "{pass:?}");
        pruned += pass.pruned;
        if pass.wrapped {
            return pruned;
        }
    }
    panic!("no pass wrapped");
}

/// Which of `leases` the store still knows.
pub(crate) fn known(s: &dyn Leases, leases: &[&str]) -> Vec<String> {
    let ids: Vec<LeaseId> = leases.iter().map(|l| id(l)).collect();
    let refs: Vec<&LeaseId> = ids.iter().collect();
    let status = s.check_all(&refs, t0()).unwrap();
    leases
        .iter()
        .filter(|l| !status.unknown.contains(&id(l)))
        .map(|l| l.to_string())
        .collect()
}

/// A wide run: `w` with ten children `w-c0`..`w-c9`, each with ten children
/// `w-cN-g0`..`w-cN-g9` (111 leases), all expiring an hour after t0; the root's subject and
/// a session binding, a child's binding, a grandchild's hop limits. Next to it a live run
/// `live` > `live-c`. Returns every lease of the wide run, the root first.
pub(crate) fn wide_run(s: &dyn Leases) -> Vec<String> {
    let exp = t0() + Duration::hours(1);
    let mut all = vec!["w".to_string()];
    s.register(&id("w"), None, exp).unwrap();
    for c in 0..10 {
        let child = format!("w-c{c}");
        s.register(&id(&child), Some(&id("w")), exp).unwrap();
        all.push(child.clone());
        for g in 0..10 {
            let grandchild = format!("{child}-g{g}");
            s.register(&id(&grandchild), Some(&id(&child)), exp)
                .unwrap();
            all.push(grandchild);
        }
    }
    s.record_subject(&id("w"), "wendy").unwrap();
    s.record_session(S1, "github", &id("w"), t0()).unwrap();
    s.bind(&id("w-c3"), "digest").unwrap();
    s.record_hop_limits(&id("w-c3-g3"), &[]).unwrap();
    let far = exp + Duration::weeks(10);
    s.register(&id("live"), None, far).unwrap();
    s.register(&id("live-c"), Some(&id("live")), far).unwrap();
    all
}

fn strs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}

/// What a lease check of the wide run sees between passes. No lease of it is active and no
/// chain of it is; every lease still there has its parent row (children go first); the root
/// is there as long as any lease of the run is. Returns how many leases of the run are left.
fn wide_run_is_consistent(
    name: &str,
    s: &dyn Leases,
    all: &[String],
    now: time::OffsetDateTime,
) -> usize {
    let left = known(s, &strs(all));
    for lease in &left {
        if let Some((parent, _)) = lease.rsplit_once('-') {
            assert!(
                left.iter().any(|l| l == parent),
                "{name}: {lease} left without {parent}"
            );
        }
        assert!(!s.is_active(&id(lease), now).unwrap(), "{name}: {lease}");
    }
    if !left.is_empty() {
        assert!(left.iter().any(|l| l == "w"), "{name}: root went first");
    }
    for c in 0..10 {
        for g in 0..10 {
            let chain = [id("w"), id(&format!("w-c{c}")), id(&format!("w-c{c}-g{g}"))];
            let status = s.check_all(&chain.iter().collect::<Vec<_>>(), now).unwrap();
            assert!(!status.active, "{name}: {chain:?}");
        }
    }
    left.len()
}

/// Passes of 7 until one deletes something (`true`) or the sweep wraps without (`false`).
pub(crate) fn prune_until_deleting(s: &dyn Leases, now: time::OffsetDateTime) -> bool {
    for _ in 0..1000 {
        let pass = s.prune_leases(now, RETAIN, 7).unwrap();
        if pass.pruned > 0 {
            return true;
        }
        if pass.wrapped {
            return false;
        }
    }
    panic!("no pass deleted or wrapped");
}

/// A SHA-256 thumbprint built at run time: 43 base64url characters.
fn thumbprint(seed: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 32])
}

pub fn register_then_active(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        for l in ["root", "a", "a1", "a2", "a2x", "b"] {
            assert!(store.is_active(&id(l), t0()).unwrap(), "{name}: {l}");
        }
        let status = store
            .check_all(&[&id("root"), &id("a"), &id("a2x")], t0())
            .unwrap();
        assert_eq!(
            status,
            LeaseStatus {
                active: true,
                bindings: vec![None; 3],
                ..Default::default()
            }
        );
    }
}

pub fn revoke_cascades_to_descendants_only(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        let now = t0() + Duration::minutes(1);
        let n = store.revoke(&id("a"), "operator_kill", now).unwrap();
        assert_eq!(n, 4, "{name}: a, a1, a2, a2x");
        for l in ["a", "a1", "a2", "a2x"] {
            assert!(!store.is_active(&id(l), now).unwrap(), "{name}: {l}");
        }
        for l in ["root", "b"] {
            assert!(store.is_active(&id(l), now).unwrap(), "{name}: {l}");
        }
        // Revoking again is idempotent: nothing new changes.
        assert_eq!(store.revoke(&id("a"), "again", now).unwrap(), 0);
        // Revoking an ancestor counts only what was still live.
        assert_eq!(store.revoke(&id("root"), "all", now).unwrap(), 2);
        assert!(!store.is_active(&id("b"), now).unwrap());
    }
}

pub fn revoke_leaf_does_not_touch_parent(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert_eq!(store.revoke(&id("a2x"), "leaf", t0()).unwrap(), 1, "{name}");
        assert!(store.is_active(&id("a2"), t0()).unwrap());
        assert!(store.is_active(&id("a"), t0()).unwrap());
    }
}

pub fn revoke_unknown_is_an_error(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let err = store.revoke(&id("ghost"), "x", t0()).unwrap_err();
        assert!(
            matches!(err, AuditError::UnknownLease(ref l) if l == "ghost"),
            "{name}: {err}"
        );
    }
}

pub fn expired_lease_is_inactive(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::minutes(10);
        store.register(&id("short"), None, exp).unwrap();
        assert!(store.is_active(&id("short"), t0()).unwrap(), "{name}");
        assert!(store
            .is_active(&id("short"), exp - Duration::seconds(1))
            .unwrap());
        assert!(
            !store.is_active(&id("short"), exp).unwrap(),
            "{name}: boundary is exclusive"
        );
        assert!(!store
            .is_active(&id("short"), exp + Duration::days(1))
            .unwrap());
    }
}

pub fn unknown_lease_is_inactive(f: &dyn Factory) {
    for (name, store) in stores(f) {
        assert!(
            !store.is_active(&id("never-registered"), t0()).unwrap(),
            "{name}"
        );
        let status = store.check_all(&[&id("never-registered")], t0()).unwrap();
        assert!(!status.active);
        assert_eq!(status.unknown, vec![id("never-registered")]);
    }
}

pub fn check_all_reports_mixed_statuses(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::hours(1);
        store.register(&id("ok"), None, exp).unwrap();
        store.register(&id("gone"), None, exp).unwrap();
        store
            .register(&id("stale"), None, t0() - Duration::seconds(1))
            .unwrap();
        store
            .register(&id("gone-and-stale"), None, t0() - Duration::seconds(1))
            .unwrap();
        store.revoke(&id("gone"), "r", t0()).unwrap();
        store.revoke(&id("gone-and-stale"), "r", t0()).unwrap();

        let leases = [
            id("ok"),
            id("gone"),
            id("stale"),
            id("missing"),
            id("gone-and-stale"),
        ];
        let refs: Vec<&LeaseId> = leases.iter().collect();
        let status = store.check_all(&refs, t0()).unwrap();
        assert_eq!(
            status,
            LeaseStatus {
                active: false,
                revoked: vec![id("gone"), id("gone-and-stale")],
                expired: vec![id("stale")],
                unknown: vec![id("missing")],
                bindings: vec![None; 5],
            },
            "{name}"
        );

        let status = store.check_all(&[&id("ok")], t0()).unwrap();
        assert!(status.active, "{name}");
        let status = store.check_all(&[], t0()).unwrap();
        assert!(status.active, "{name}: vacuously active with no leases");
    }
}

pub fn reregister_keeps_revocation(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::hours(1);
        store.register(&id("x"), None, exp).unwrap();
        store.revoke(&id("x"), "r", t0()).unwrap();
        store
            .register(&id("x"), None, exp + Duration::hours(1))
            .unwrap();
        assert!(!store.is_active(&id("x"), t0()).unwrap(), "{name}");
    }
}

pub fn renew_extends_and_revives_an_expired_lease(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::minutes(5);
        store.register(&id("r"), None, exp).unwrap();
        let later = t0() + Duration::minutes(10);
        assert!(!store.is_active(&id("r"), later).unwrap(), "{name}");
        store
            .renew(&id("r"), later + Duration::minutes(5), later)
            .unwrap();
        assert!(store.is_active(&id("r"), later).unwrap(), "{name}");
        assert!(!store
            .is_active(&id("r"), later + Duration::minutes(5))
            .unwrap());
    }
}

pub fn renew_rejects_unknown_and_revoked(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::minutes(5);
        let err = store.renew(&id("ghost"), exp, t0()).unwrap_err();
        assert!(matches!(err, AuditError::UnknownLease(_)), "{name}: {err}");

        store.register(&id("p"), None, exp).unwrap();
        store.register(&id("c"), Some(&id("p")), exp).unwrap();
        store.revoke(&id("p"), "r", t0()).unwrap();
        for l in ["p", "c"] {
            let err = store
                .renew(&id(l), exp + Duration::hours(1), t0())
                .unwrap_err();
            assert!(matches!(err, AuditError::LeaseRevoked(_)), "{name}: {l}");
            assert!(!store.is_active(&id(l), t0()).unwrap(), "{name}: {l}");
        }
    }
}

/// A user's leases are revoked with their descendants; another user's chain and a lease with
/// no recorded subject are not touched. The preview names exactly what the revocation then
/// changes.
pub fn revoke_by_user_revokes_the_users_leases_with_the_cascade(f: &dyn Factory) {
    for (name, store) in stores(f) {
        two_users(store.as_ref());
        let now = t0() + Duration::minutes(1);
        let preview = store.preview_selected(&user("alice")).unwrap();
        assert_eq!(
            ids_of(&preview.matched),
            ["a", "a1", "a2", "a2x", "root"],
            "{name}"
        );
        // `b` has no subject, but it descends from `root`: the cascade takes it.
        assert_eq!(
            ids_of(&preview.revoked),
            ["a", "a1", "a2", "a2x", "root", "b"],
            "{name}"
        );
        let all = [
            "root", "a", "a1", "a2", "a2x", "b", "broot", "bchild", "legacy",
        ];
        assert!(
            all.iter().all(|l| store.is_active(&id(l), now).unwrap()),
            "{name}: the preview wrote nothing"
        );

        let out = store
            .revoke_selected(&user("alice"), "incident-42", now)
            .unwrap();
        assert_eq!(out, preview, "{name}");
        for l in ["root", "a", "a1", "a2", "a2x", "b"] {
            assert!(!store.is_active(&id(l), now).unwrap(), "{name}: {l}");
        }
        for l in ["broot", "bchild", "legacy"] {
            assert!(store.is_active(&id(l), now).unwrap(), "{name}: {l}");
        }
        // Nothing left to match: a second call is an empty answer, not an error.
        let again = store.revoke_selected(&user("alice"), "x", now).unwrap();
        assert!(
            again.matched.is_empty() && again.revoked.is_empty(),
            "{name}"
        );
        // A subject nobody has matches nothing.
        let none = store.revoke_selected(&user("nobody"), "x", now).unwrap();
        assert_eq!(none, Default::default(), "{name}");
        // Subjects are matched exactly, not as a prefix or case-insensitively.
        assert!(store
            .preview_selected(&user("bo"))
            .unwrap()
            .matched
            .is_empty());
        assert!(store
            .preview_selected(&user("BOB"))
            .unwrap()
            .matched
            .is_empty());
    }
}

/// Leases already revoked are neither matched nor counted again, and a lease reached both as
/// a match and through another match's cascade is listed once.
pub fn revoke_by_user_skips_revoked_leases_and_lists_each_lease_once(f: &dyn Factory) {
    for (name, store) in stores(f) {
        two_users(store.as_ref());
        store.record_subject(&id("b"), "alice").unwrap();
        assert_eq!(store.revoke(&id("a"), "earlier", t0()).unwrap(), 4);
        let out = store.revoke_selected(&user("alice"), "now", t0()).unwrap();
        assert_eq!(ids_of(&out.matched), ["b", "root"], "{name}");
        assert_eq!(ids_of(&out.revoked), ["b", "root"], "{name}");
        let status = store.check_all(&[&id("a2x")], t0()).unwrap();
        assert_eq!(status.revoked, [id("a2x")], "{name}");
    }
}

/// Once a wide run is being deleted, a renewal or a new registration of one of its leases is
/// refused as unknown, so no part of it is live again; a revocation changes nothing usable,
/// and the deletion carries on to the end.
pub fn a_wide_run_being_deleted_cannot_be_revived(f: &dyn Factory) {
    let exp = t0() + Duration::hours(1);
    let now = exp + RETAIN + Duration::seconds(1);
    for (name, s) in stores(f) {
        let s = s.as_ref();
        let all = wide_run(s);
        assert!(prune_until_deleting(s, now), "{name}");
        assert_eq!(
            known(s, &["w", "w-c0"]).len(),
            2,
            "{name}: root and a child left"
        );
        assert!(
            matches!(
                s.renew(&id("w"), now + Duration::hours(1), now),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        assert!(
            matches!(
                s.register(&id("w-c0"), Some(&id("w")), now + Duration::hours(1)),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        s.revoke(&id("w-c0"), "late", now).unwrap();
        assert!(wide_run_is_consistent(name, s, &all, now) > 0, "{name}");
        prune_leases_all(s, now, 7);
        assert!(known(s, &strs(&all)).is_empty(), "{name}");
        // Gone, the run is unknown to a renewal like any pruned run; the live run is there.
        assert!(matches!(
            s.renew(&id("w"), now + Duration::hours(1), now),
            Err(AuditError::UnknownLease(_))
        ));
        assert_eq!(known(s, &["live", "live-c"]).len(), 2, "{name}");
    }
}

/// SR-08 defence in depth: bindings are write-once and only for known leases.
pub fn bindings_are_write_once(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert_eq!(store.binding(&id("a")).unwrap(), None, "{name}");
        store.bind(&id("a"), "d1").unwrap();
        store.bind(&id("a"), "d1").unwrap();
        assert_eq!(store.binding(&id("a")).unwrap().as_deref(), Some("d1"));
        assert!(
            matches!(
                store.bind(&id("a"), "d2"),
                Err(AuditError::BindingConflict(_))
            ),
            "{name}"
        );
        assert_eq!(store.binding(&id("a")).unwrap().as_deref(), Some("d1"));
        assert!(matches!(
            store.bind(&id("nope"), "d1"),
            Err(AuditError::UnknownLease(_))
        ));
        // Revocation does not touch the binding.
        store.revoke(&id("root"), "x", t0()).unwrap();
        assert_eq!(store.binding(&id("a")).unwrap().as_deref(), Some("d1"));
    }
}

/// `check_all` answers the binding of each lease asked about, in the order asked, whatever the
/// state of the lease, and none for a lease with none or an unknown one.
pub fn check_all_answers_the_bindings_in_the_order_asked(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let exp = t0() + Duration::hours(1);
        for l in ["live", "gone", "bare"] {
            store.register(&id(l), None, exp).unwrap();
        }
        store
            .register(&id("stale"), None, t0() - Duration::seconds(1))
            .unwrap();
        for l in ["live", "gone", "stale"] {
            store.bind(&id(l), &format!("d-{l}")).unwrap();
        }
        store.revoke(&id("gone"), "r", t0()).unwrap();
        let of = |l: &str| Some(format!("d-{l}"));
        let asked = ["stale", "bare", "live", "missing", "gone", "live"].map(id);
        let status = store
            .check_all(&asked.iter().collect::<Vec<_>>(), t0())
            .unwrap();
        assert_eq!(
            status,
            LeaseStatus {
                active: false,
                revoked: vec![id("gone")],
                expired: vec![id("stale")],
                unknown: vec![id("missing")],
                bindings: vec![of("stale"), None, of("live"), None, of("gone"), of("live")],
            },
            "{name}"
        );
        // A renewal leaves the binding as it is.
        let later = exp + Duration::hours(1);
        store.renew(&id("stale"), later, t0()).unwrap();
        let status = store.check_all(&[&id("stale")], t0()).unwrap();
        assert!(status.active, "{name}");
        assert_eq!(status.bindings, [of("stale")], "{name}");
        // More leases than one query of the file store takes.
        let many: Vec<LeaseId> = (0..150).map(|i| id(&format!("m{i}"))).collect();
        for l in many.iter().step_by(2) {
            store.register(l, None, exp).unwrap();
            store.bind(l, &format!("d-{}", l.0)).unwrap();
        }
        let status = store
            .check_all(&many.iter().collect::<Vec<_>>(), t0())
            .unwrap();
        for (i, l) in many.iter().enumerate() {
            let want = (i % 2 == 0).then(|| format!("d-{}", l.0));
            assert_eq!(status.bindings[i], want, "{name}: {}", l.0);
        }
    }
}

/// A chain of one hop per name of `agents`, delegated by alice at [`t0`], each hop with the
/// lease `<agent>-lease`.
fn chain_of(agents: &[&str]) -> attenuo_core::DelegationChain {
    use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, OriginatingUser};
    let caps = || CapabilitySet::from_iter([Capability::new("github", "*")]);
    let lease = |a: &str| id(&format!("{a}-lease"));
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: t0(),
        attributes: Default::default(),
    };
    let hour = Duration::hours(1);
    let mut chain = DelegationChain::root(
        user,
        AgentId::new(agents[0]),
        caps(),
        t0(),
        hour,
        lease(agents[0]),
    )
    .unwrap();
    for a in &agents[1..] {
        chain = chain
            .extend(AgentId::new(*a), caps(), t0(), hour, lease(a), 8)
            .unwrap();
    }
    chain
}

/// The comparison every enforcement point makes, on what each store answers: a chain holds only
/// when the lease of every hop was issued for the chain up to that hop. Another user, agent,
/// grant or time in any hop, another chain's live lease in a hop, a hop left out or added and a
/// lease with no binding do not hold, and the first hop that does not is named.
pub fn a_chain_holds_only_for_the_leases_issued_for_it(f: &dyn Factory) {
    use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain};
    for (name, store) in stores(f) {
        let issue = |chain: &DelegationChain| {
            let leases = chain.leases();
            let (lease, above) = leases.split_last().unwrap();
            store
                .register_issued(&attenuo_audit::IssuedLease::new(
                    (*lease).clone(),
                    above.last().map(|l| (*l).clone()),
                    t0() + Duration::hours(1),
                    chain.digest(),
                    "https://idp.example",
                    "alice",
                ))
                .unwrap();
        };
        for depth in 1..=3 {
            issue(&chain_of(&["planner", "coder", "tester"][..depth]));
        }
        issue(&chain_of(&["other"]));
        let first = |chain: &DelegationChain| {
            let status = store.check_all(&chain.leases(), t0()).unwrap();
            assert!(status.active, "{name}: every lease here is live");
            status.first_hop_not_issued(chain)
        };
        let good = chain_of(&["planner", "coder", "tester"]);
        for depth in 1..=3 {
            let mut prefix = good.clone();
            prefix.hops.truncate(depth);
            assert_eq!(first(&prefix), None, "{name}: depth {depth}");
        }
        let changed = |f: &dyn Fn(&mut DelegationChain)| {
            let mut c = good.clone();
            f(&mut c);
            first(&c)
        };
        let wider = CapabilitySet::from_iter([Capability::new("*", "*")]);
        assert_eq!(
            changed(&|c| c.originating_user.subject = "bob".into()),
            Some(0),
            "{name}"
        );
        for hop in 0..3 {
            let some = Some(hop);
            assert_eq!(
                changed(&|c| c.hops[hop].agent = AgentId::new("x")),
                some,
                "{name}"
            );
            assert_eq!(
                changed(&|c| c.hops[hop].capabilities = wider.clone()),
                some,
                "{name}"
            );
            assert_eq!(
                changed(&|c| c.hops[hop].expires_at += Duration::seconds(1)),
                some,
                "{name}"
            );
            assert_eq!(
                changed(&|c| c.hops[hop].lease = id("other-lease")),
                some,
                "{name}: a live lease of another chain"
            );
        }
        assert_eq!(
            changed(&|c| {
                c.hops.remove(1);
            }),
            Some(1),
            "{name}: a hop left out"
        );
        // A live lease that was never bound vouches for no chain.
        store
            .register(&id("bare-lease"), None, t0() + Duration::hours(1))
            .unwrap();
        assert_eq!(first(&chain_of(&["bare"])), Some(0), "{name}");
        // A status that answers for fewer leases, or with no bindings, holds for nothing.
        let mut short = store.check_all(&good.leases(), t0()).unwrap();
        short.bindings.pop();
        assert_eq!(short.first_hop_not_issued(&good), Some(2), "{name}");
        assert_eq!(LeaseStatus::default().first_hop_not_issued(&good), Some(0));
    }
}

pub fn subjects_are_write_once_and_only_for_known_leases(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert_eq!(store.subject(&id("a")).unwrap(), None, "{name}");
        store.record_subject(&id("a"), "alice").unwrap();
        store.record_subject(&id("a"), "alice").unwrap();
        assert_eq!(store.subject(&id("a")).unwrap().as_deref(), Some("alice"));
        assert!(
            matches!(
                store.record_subject(&id("a"), "mallory"),
                Err(AuditError::BindingConflict(_))
            ),
            "{name}"
        );
        assert_eq!(store.subject(&id("a")).unwrap().as_deref(), Some("alice"));
        assert!(matches!(
            store.record_subject(&id("ghost"), "alice"),
            Err(AuditError::UnknownLease(_))
        ));
    }
}

/// `record_resources` keeps a lease's resources (ADR-0032), write-once: none recorded reads as
/// none, an empty list is a no-op, the same list again is a no-op, another list is a conflict,
/// an unknown lease is refused, and the row goes with the lease when it is deleted.
pub fn lease_resources_are_write_once_and_only_for_known_leases(f: &dyn Factory) {
    let github = vec!["https://a.test/mcp/github".to_string()];
    let both = vec![
        "https://a.test/mcp/files".to_string(),
        "https://a.test/mcp/github".to_string(),
    ];
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert!(store.resources(&id("a")).unwrap().is_empty(), "{name}");
        store.record_resources(&id("a"), &[]).unwrap();
        assert!(store.resources(&id("a")).unwrap().is_empty(), "{name}");
        store.record_resources(&id("a"), &github).unwrap();
        store.record_resources(&id("a"), &github).unwrap();
        assert_eq!(store.resources(&id("a")).unwrap(), github, "{name}");
        assert!(
            matches!(
                store.record_resources(&id("a"), &both),
                Err(AuditError::BindingConflict(_))
            ),
            "{name}"
        );
        assert_eq!(store.resources(&id("a")).unwrap(), github, "{name}");
        assert!(
            matches!(
                store.record_resources(&id("ghost"), &github),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        store.record_resources(&id("b"), &both).unwrap();
        assert_eq!(store.resources(&id("b")).unwrap(), both, "{name}");
        // Pruning takes the row with the lease: the same id registered again has none.
        let later = t0() + Duration::hours(2) + RETAIN;
        assert_eq!(prune_leases_all(store.as_ref(), later, 100), 6, "{name}");
        store
            .register(&id("a"), None, later + Duration::hours(1))
            .unwrap();
        assert!(store.resources(&id("a")).unwrap().is_empty(), "{name}");
        store.record_resources(&id("a"), &both).unwrap();
    }
}

/// `record_cnf` keeps the binding of a lease's token (ADR-0033), write-once on both stores:
/// nothing recorded is `Unrecorded` (never "bound to nothing"), a bearer token's `None` is
/// recorded too, the same value again is a no-op, another value (also `None` after a binding)
/// is a conflict, an unknown lease and a value that is not a SHA-256 thumbprint are refused,
/// and the row goes with the lease when it is pruned.
pub fn lease_cnf_is_write_once_and_only_for_known_leases(f: &dyn Factory) {
    let jkt = attenuo_token::Confirmation::Jkt(thumbprint(1));
    let x5t = attenuo_token::Confirmation::X5tS256(thumbprint(2));
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert_eq!(
            store.lease_cnf(&id("a")).unwrap(),
            LeaseCnf::Unrecorded,
            "{name}"
        );
        assert_eq!(
            store.lease_cnf(&id("ghost")).unwrap(),
            LeaseCnf::Unrecorded,
            "{name}"
        );
        store.record_cnf(&id("a"), Some(&jkt)).unwrap();
        store.record_cnf(&id("a"), Some(&jkt)).unwrap();
        assert_eq!(
            store.lease_cnf(&id("a")).unwrap(),
            LeaseCnf::Recorded(Some(jkt.clone())),
            "{name}"
        );
        let other_key = attenuo_token::Confirmation::Jkt(thumbprint(3));
        let same_value_other_member = attenuo_token::Confirmation::X5tS256(thumbprint(1));
        for other in [
            None,
            Some(&x5t),
            Some(&other_key),
            Some(&same_value_other_member),
        ] {
            assert!(
                matches!(
                    store.record_cnf(&id("a"), other),
                    Err(AuditError::BindingConflict(_))
                ),
                "{name} {other:?}"
            );
        }
        // A bearer token is recorded as such, and cannot gain a binding later.
        store.record_cnf(&id("b"), None).unwrap();
        store.record_cnf(&id("b"), None).unwrap();
        assert_eq!(
            store.lease_cnf(&id("b")).unwrap(),
            LeaseCnf::Recorded(None),
            "{name}"
        );
        assert!(
            matches!(
                store.record_cnf(&id("b"), Some(&jkt)),
                Err(AuditError::BindingConflict(_))
            ),
            "{name}"
        );
        store.record_cnf(&id("a1"), Some(&x5t)).unwrap();
        assert_eq!(
            store.lease_cnf(&id("a1")).unwrap(),
            LeaseCnf::Recorded(Some(x5t.clone())),
            "{name}"
        );
        assert!(
            matches!(
                store.record_cnf(&id("ghost"), Some(&jkt)),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        // Only a thumbprint is kept: anything else (a key, a certificate, a short value) is
        // refused, and nothing is recorded.
        let pem_like = format!("{}{}", "-----BEGIN ", "CERTIFICATE-----");
        for bad in [
            String::new(),
            "short".to_string(),
            pem_like,
            thumbprint(4) + "A",
        ] {
            let c = attenuo_token::Confirmation::X5tS256(bad.clone());
            assert!(
                matches!(
                    store.record_cnf(&id("a2"), Some(&c)),
                    Err(AuditError::Storage(_))
                ),
                "{name} {bad:?}"
            );
        }
        assert_eq!(
            store.lease_cnf(&id("a2")).unwrap(),
            LeaseCnf::Unrecorded,
            "{name}"
        );
        // Pruning takes the row with the lease: the same id registered again has none.
        let later = t0() + Duration::hours(2) + RETAIN;
        assert_eq!(prune_leases_all(store.as_ref(), later, 100), 6, "{name}");
        assert_eq!(
            store.lease_cnf(&id("a")).unwrap(),
            LeaseCnf::Unrecorded,
            "{name}"
        );
        store
            .register(&id("a"), None, later + Duration::hours(1))
            .unwrap();
        assert_eq!(
            store.lease_cnf(&id("a")).unwrap(),
            LeaseCnf::Unrecorded,
            "{name}"
        );
        store.record_cnf(&id("a"), None).unwrap();
    }
}

/// `record_originating_user` keeps the issuer with the subject, write-once: the same pair
/// again is a no-op, another subject or issuer a conflict, and a lease whose subject was
/// recorded without an issuer has no originating user and is never given one (the same
/// subject with an issuer is accepted, and changes nothing).
pub fn originating_users_are_write_once_and_need_an_issuer(f: &dyn Factory) {
    for (name, store) in stores(f) {
        tree(store.as_ref());
        assert_eq!(store.originating_user(&id("a")).unwrap(), None, "{name}");
        store
            .record_originating_user(&id("a"), "https://idp.example", "alice")
            .unwrap();
        store
            .record_originating_user(&id("a"), "https://idp.example", "alice")
            .unwrap();
        // `record_subject` of the same subject is still a no-op.
        store.record_subject(&id("a"), "alice").unwrap();
        let alice = Some(("https://idp.example".to_string(), "alice".to_string()));
        assert_eq!(store.originating_user(&id("a")).unwrap(), alice, "{name}");
        assert_eq!(store.subject(&id("a")).unwrap().as_deref(), Some("alice"));
        for (issuer, subject) in [
            ("https://other.example", "alice"),
            ("https://idp.example", "bob"),
        ] {
            assert!(
                matches!(
                    store.record_originating_user(&id("a"), issuer, subject),
                    Err(AuditError::BindingConflict(_))
                ),
                "{name} {issuer} {subject}"
            );
        }
        assert_eq!(store.originating_user(&id("a")).unwrap(), alice, "{name}");
        // A subject without an issuer (a lease from before issuers were kept).
        store.record_subject(&id("b"), "alice").unwrap();
        assert_eq!(store.originating_user(&id("b")).unwrap(), None, "{name}");
        // Registering it again with an issuer is accepted and fills nothing in; another
        // subject is still a conflict.
        store
            .record_originating_user(&id("b"), "https://idp.example", "alice")
            .unwrap();
        assert_eq!(store.originating_user(&id("b")).unwrap(), None, "{name}");
        assert!(
            matches!(
                store.record_originating_user(&id("b"), "https://idp.example", "bob"),
                Err(AuditError::BindingConflict(_))
            ),
            "{name}"
        );
        assert!(matches!(
            store.record_originating_user(&id("ghost"), "https://idp.example", "alice"),
            Err(AuditError::UnknownLease(_))
        ));
    }
}

/// A session binds once per `(session, server)`: the first chain is kept, a second bind (same
/// or another chain) changes nothing, an unknown chain is refused, and a session opened with
/// two upstreams resolves to both.
pub fn session_bindings_are_write_once_per_server(f: &dyn Factory) {
    for (name, s) in stores(f) {
        two_users(s.as_ref());
        assert_eq!(s.sessions(S1).unwrap(), Vec::new(), "{name}");
        assert!(
            s.record_session(S1, "github", &id("root"), t0()).unwrap(),
            "{name}"
        );
        assert!(
            !s.record_session(S1, "github", &id("root"), t0()).unwrap(),
            "{name}"
        );
        let later = t0() + Duration::minutes(1);
        assert!(
            !s.record_session(S1, "github", &id("broot"), later).unwrap(),
            "{name}"
        );
        assert_eq!(
            s.sessions(S1).unwrap(),
            vec![SessionBinding {
                server: "github".into(),
                chain_id: id("root"),
                bound_at: t0(),
            }],
            "{name}"
        );
        assert!(matches!(
            s.record_session(S2, "github", &id("nope"), t0()),
            Err(AuditError::UnknownLease(_))
        ));
        assert_eq!(s.sessions(S2).unwrap(), Vec::new(), "{name}");

        // The same session id from another upstream is another binding.
        assert!(
            s.record_session(S1, "fs", &id("broot"), later).unwrap(),
            "{name}"
        );
        let servers: Vec<(String, String)> = s
            .sessions(S1)
            .unwrap()
            .into_iter()
            .map(|b| (b.server, b.chain_id.0))
            .collect();
        assert_eq!(
            servers,
            [
                ("fs".to_string(), "broot".to_string()),
                ("github".to_string(), "root".to_string())
            ],
            "{name}"
        );
    }
}

/// Retention keeps a binding while its chain may be used: a live chain's binding stays; a
/// revoked chain's goes at the next pass; an expired chain's goes only once it has been
/// expired for longer than the grace period, measured from the root lease's expiry as
/// renewals leave it. A pruned session resolves to no chain, exactly like a session that was
/// never recorded.
pub fn session_bindings_are_pruned_only_once_their_chain_is_over(f: &dyn Factory) {
    for (name, s) in stores(f) {
        two_users(s.as_ref());
        // root: live. broot: revoked. legacy: live now, expires at t0 + 1 h.
        s.record_session(S1, "github", &id("root"), t0()).unwrap();
        s.record_session(S2, "github", &id("broot"), t0()).unwrap();
        s.record_session(S2, "fs", &id("legacy"), t0()).unwrap();
        s.revoke(&id("broot"), "stolen", t0()).unwrap();

        assert_eq!(prune_all(s.as_ref(), t0(), 100), 1, "{name}");
        assert_eq!(s.sessions(S1).unwrap().len(), 1, "{name}: live chain kept");
        let left: Vec<String> = s
            .sessions(S2)
            .unwrap()
            .into_iter()
            .map(|b| b.server)
            .collect();
        assert_eq!(left, ["fs"], "{name}: revoked chain pruned, live one kept");

        // Expired, but not for longer than the grace period: kept.
        let expired = t0() + Duration::hours(1);
        let at_grace = expired + GRACE;
        assert_eq!(prune_all(s.as_ref(), at_grace, 100), 0, "{name}");
        assert_eq!(s.sessions(S2).unwrap().len(), 1, "{name}");
        // Renewed in time: the grace period runs from the new expiry.
        let renewed = expired + Duration::hours(2);
        s.renew(&id("legacy"), renewed, at_grace).unwrap();
        s.renew(&id("root"), renewed, at_grace).unwrap();
        let after = at_grace + Duration::minutes(30);
        assert_eq!(prune_all(s.as_ref(), after, 100), 0, "{name}: renewed");
        // Expired for longer than the grace period: pruned, unless renewed even then.
        let past = renewed + GRACE + Duration::seconds(1);
        s.renew(&id("root"), past + Duration::hours(1), past)
            .unwrap();
        assert_eq!(prune_all(s.as_ref(), past, 100), 1, "{name}");
        assert_eq!(s.sessions(S2).unwrap(), Vec::new(), "{name}");
        assert_eq!(
            s.sessions(S1).unwrap().len(),
            1,
            "{name}: renewed root kept"
        );

        // A pruned session matches nothing, as an unknown one does.
        assert_eq!(
            s.preview_selected(&session(S2)).unwrap(),
            Default::default(),
            "{name}"
        );
        assert_eq!(
            s.revoke_selected(&session(S2), "x", past).unwrap(),
            Default::default(),
            "{name}"
        );
    }
}

/// One pass looks at no more than its batch of bindings and continues where the previous one
/// stopped, so a large table is pruned in bounded steps and every binding is reached.
pub fn session_prune_passes_are_bounded_and_resume(f: &dyn Factory) {
    for (name, s) in stores(f) {
        two_users(s.as_ref());
        s.revoke(&id("broot"), "done", t0()).unwrap();
        // 25 bindings of the revoked chain between 25 of the live one.
        for n in 0..50 {
            let chain = if n % 2 == 0 { "root" } else { "broot" };
            s.record_session(&format!("{n:064}"), "github", &id(chain), t0())
                .unwrap();
        }
        let mut passes = Vec::new();
        loop {
            let pass = s.prune_sessions(t0(), GRACE, 7).unwrap();
            assert!(pass.examined <= 7, "{name}: {pass:?}");
            passes.push(pass);
            if pass.wrapped {
                break;
            }
        }
        let examined: u64 = passes.iter().map(|p| p.examined).sum();
        let pruned: u64 = passes.iter().map(|p| p.pruned).sum();
        assert_eq!((examined, pruned), (50, 25), "{name}: {passes:?}");
        assert_eq!(passes.len(), 8, "{name}: 7 full passes, then 1 binding");
        for n in 0..50 {
            let left = s.sessions(&format!("{n:064}")).unwrap().len();
            assert_eq!(left, usize::from(n % 2 == 0), "{name} {n}");
        }
        // The next sweep starts from the first binding again and finds nothing more.
        assert_eq!(prune_all(s.as_ref(), t0(), 7), 0, "{name}");
    }
}

/// One pass looks at no more than its batch of leases and continues where the previous one
/// stopped; every ended chain is reached, children with their root, and the next sweep finds
/// nothing more.
pub fn lease_prune_passes_are_bounded_and_resume(f: &dyn Factory) {
    for (name, s) in stores(f) {
        let s = s.as_ref();
        let exp = t0() + Duration::hours(1);
        for n in 0..30 {
            let root = format!("r{n:02}");
            s.register(&id(&root), None, exp).unwrap();
            s.register(&id(&format!("{root}c")), Some(&id(&root)), exp)
                .unwrap();
            if n % 2 == 1 {
                s.revoke(&id(&root), "done", t0()).unwrap();
            }
        }
        let now = t0() + RETAIN + Duration::seconds(1);
        let mut passes = Vec::new();
        loop {
            let pass = s.prune_leases(now, RETAIN, 7).unwrap();
            assert!(pass.examined <= 7, "{name}: {pass:?}");
            passes.push(pass);
            if pass.wrapped {
                break;
            }
        }
        let pruned: u64 = passes.iter().map(|p| p.pruned).sum();
        assert_eq!(pruned, 30, "{name}: 15 revoked chains of 2: {passes:?}");
        assert!(passes.len() >= 5, "{name}: {passes:?}");
        for n in 0..30 {
            let root = format!("r{n:02}");
            let child = format!("{root}c");
            let left = known(s, &[&root, &child]).len();
            assert_eq!(left, if n % 2 == 0 { 2 } else { 0 }, "{name} {n}");
        }
        assert_eq!(prune_leases_all(s, now, 7), 0, "{name}");
    }
}

/// `subjects` answers in one call what `subject` answers per lease: leases with no recorded
/// subject (here `b`, standing for a lease from before subjects were kept, `legacy`, and an
/// unknown id) are absent.
pub fn subjects_in_one_call_agree_with_subject_per_lease(f: &dyn Factory) {
    for (name, store) in stores(f) {
        two_users(store.as_ref());
        let all = [
            "root", "a", "a1", "a2", "a2x", "b", "broot", "bchild", "legacy", "ghost",
        ];
        let leases: Vec<LeaseId> = all.iter().map(|l| id(l)).collect();
        let refs: Vec<&LeaseId> = leases.iter().collect();
        let got = store.subjects(&refs).unwrap();
        for l in &leases {
            assert_eq!(
                got.get(l).cloned(),
                store.subject(l).unwrap(),
                "{name}: {}",
                l.0
            );
        }
        assert_eq!(got.len(), 7, "{name}");
        assert!(store.subjects(&[]).unwrap().is_empty(), "{name}");
    }
}

/// The walk's guard alone: a run whose top ended long ago but with a child revoked within the
/// grace period is kept whole. Only the walk sees it: the delete phase rechecks a row for a
/// lease that can be used again, and a revoked child cannot.
pub fn a_child_ended_within_the_grace_keeps_its_run(f: &dyn Factory) {
    for (name, s) in stores(f) {
        let s = s.as_ref();
        let exp = t0() + Duration::hours(1);
        let now = exp + RETAIN + Duration::seconds(1);
        s.register(&id("t"), None, exp).unwrap();
        s.register(&id("t-c"), Some(&id("t")), exp).unwrap();
        s.register(&id("t-d"), Some(&id("t")), exp).unwrap();
        // Revoked a day before `now`, long after it expired.
        s.revoke(&id("t-c"), "late", now - Duration::days(1))
            .unwrap();
        assert_eq!(prune_leases_all(s, now, 10), 0, "{name}");
        assert_eq!(
            known(s, &["t", "t-c", "t-d"]).len(),
            3,
            "{name}: kept whole"
        );
        // Once the grace has passed for it too, the run goes.
        let later = now - Duration::days(1) + RETAIN + Duration::seconds(1);
        assert_eq!(prune_leases_all(s, later, 10), 3, "{name}");
        assert!(known(s, &["t", "t-c", "t-d"]).is_empty(), "{name}");
    }
}
