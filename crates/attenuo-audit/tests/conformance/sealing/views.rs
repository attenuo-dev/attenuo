//! The views of a revoked lease while the key of its reason cannot be used: the lease is shown
//! as revoked all the same, and a view of many leases asks for a key once.

use attenuo_audit::value_seal::testing::Call;
use attenuo_audit::value_seal::REASON_KEY_UNAVAILABLE;
use attenuo_audit::{AuditError, SealingFault};
use attenuo_core::LeaseId;
use time::Duration;

use super::{is_refused, Bed, Mark};
use crate::common::t0;
use crate::factory::Factory;

const A: Mark = Mark("a");
const B: Mark = Mark("b");

on_both!(
    a_revoked_lease_is_shown_while_its_reason_cannot_be_opened,
    a_reason_that_may_not_be_read_fails_the_views_and_no_check,
    a_clear_reason_is_refused_once_every_value_is_sealed,
);

/// No reason of a lease opens, for `kind`.
fn reasons_do_not_open(bed: &Bed<'_>, kind: SealingFault) {
    bed.keys.on_call(move |_, call| match call {
        Call::Open(table, _) if table == "leases" => Err(AuditError::Sealing {
            kind,
            detail: "the key service said no".into(),
        }),
        _ => Ok(()),
    });
}

/// One lease, many leases and a tree: each says that the lease is revoked, with a fixed text in
/// place of every sealed reason, and asks for one key only. A clear reason beside them is shown.
fn a_revoked_lease_is_shown_while_its_reason_cannot_be_opened(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    // A child of the run, revoked before the tenant had keys.
    let clear = f.open_unsealed(&bed.db);
    let child = LeaseId::new("z-child");
    let exp = t0() + Duration::hours(1);
    clear.leases.register(&child, Some(&A.root()), exp).unwrap();
    clear.leases.revoke(&child, "rotated", t0()).unwrap();
    bed.db.leases.revoke(&A.root(), "left", t0()).unwrap();
    B.issue(&bed.db);

    let tree = bed.db.tree();
    let reason = |row: &attenuo_audit::LeaseRow| row.revoke_reason.clone();
    for kind in [SealingFault::Unavailable, SealingFault::Withdrawn] {
        reasons_do_not_open(&bed, kind);
        let asked = |what: &str, f: &dyn Fn()| {
            let before = bed.keys.calls();
            f();
            assert_eq!(bed.keys.calls() - before, 1, "{kind:?}: {what}");
        };
        asked("one lease", &|| {
            let row = tree.get(&A.root()).unwrap().unwrap();
            assert_eq!(row.revoked_at, Some(t0()));
            assert_eq!(reason(&row).as_deref(), Some(REASON_KEY_UNAVAILABLE));
        });
        asked("many leases", &|| {
            let (root, hop, live) = (A.root(), A.hop(), B.root());
            let ghost = LeaseId::new("ghost");
            let rows = tree.rows(&[&root, &hop, &child, &live, &ghost]).unwrap();
            assert_eq!(rows.len(), 4, "an unknown lease is left out");
            for lease in [&root, &hop] {
                assert_eq!(rows[lease].revoked_at, Some(t0()));
                assert_eq!(
                    reason(&rows[lease]).as_deref(),
                    Some(REASON_KEY_UNAVAILABLE)
                );
            }
            assert_eq!(reason(&rows[&child]).as_deref(), Some("rotated"));
            assert_eq!((rows[&live].revoked_at, reason(&rows[&live])), (None, None));
        });
        asked("a tree", &|| {
            let got = tree.subtree(&A.root(), 10).unwrap().unwrap();
            assert!(got.keys_unavailable);
            assert_eq!(got.nodes.len(), 3);
            for n in &got.nodes {
                assert_eq!(n.row.revoked_at, Some(t0()));
                let want = if n.id == child {
                    "rotated"
                } else {
                    REASON_KEY_UNAVAILABLE
                };
                assert_eq!(reason(&n.row).as_deref(), Some(want), "{:?}", n.id);
            }
        });
        asked("a tree with an ancestor", &|| {
            let got = tree.subtree(&A.hop(), 10).unwrap().unwrap();
            assert!(got.keys_unavailable);
            assert_eq!(got.root(), &A.root());
            assert!(got.ancestors[0].row.revoked_at.is_some());
        });
        // A tree with no sealed reason needs no key.
        let got = tree.subtree(&B.root(), 10).unwrap().unwrap();
        assert!(!got.keys_unavailable);
    }

    bed.keys.no_hook();
    let got = tree.subtree(&A.root(), 10).unwrap().unwrap();
    assert!(!got.keys_unavailable);
    assert_eq!(reason(&got.nodes[0].row).as_deref(), Some("left"));
    let row = tree.get(&A.hop()).unwrap().unwrap();
    assert_eq!(reason(&row).as_deref(), Some("left"));
}

/// Once every value of the tenant is sealed, a clear reason in a row is not shown, also in a view
/// that found before it that no key can be had.
fn a_clear_reason_is_refused_once_every_value_is_sealed(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    bed.db.leases.revoke(&A.hop(), "left", t0()).unwrap();
    let clear = f.open_unsealed(&bed.db);
    clear.leases.revoke(&A.root(), "rotated", t0()).unwrap();
    let shown = |db: &crate::factory::Db| db.tree().get(&A.root());
    let row = shown(&bed.db).unwrap().unwrap();
    assert_eq!(row.revoke_reason.as_deref(), Some("rotated"));
    bed.all_sealed();
    let sealed = f.open_second(&bed.db);
    for keys in ["with the keys", "without the keys"] {
        assert!(is_refused(&shown(&sealed)), "{keys}");
        let rows = sealed.tree().rows(&[&A.hop(), &A.root()]);
        assert!(is_refused(&rows), "{keys}");
        assert!(is_refused(&sealed.tree().subtree(&A.hop(), 10)), "{keys}");
        reasons_do_not_open(&bed, SealingFault::Unavailable);
    }
}

/// A stored reason that is broken, or was moved from another lease, is an error of the views;
/// a broken one also while no key can be had. A renewal and the read of the expiry before it do
/// not read the reason: the renewal is refused because the lease is revoked.
fn a_reason_that_may_not_be_read_fails_the_views_and_no_check(f: &dyn Factory) {
    let bed = Bed::new(f);
    let store = &bed.db.leases;
    A.issue(&bed.db);
    store.revoke(&A.hop(), "why", t0()).unwrap();
    store.revoke(&A.root(), "why", t0()).unwrap();
    let cell = |m: LeaseId| {
        bed.text(&format!(
            "SELECT revoke_reason FROM leases WHERE id = '{}'",
            m.0
        ))
    };
    let (own, moved) = (cell(A.root()), cell(A.hop()));
    let tree = bed.db.tree();
    let is_revoked = |what: &str| {
        let used = bed.keys.calls();
        let exp = t0() + Duration::hours(1);
        assert_eq!(tree.expires_at(&A.root()).unwrap(), Some(exp), "{what}");
        let renewed = store.renew(&A.root(), exp + Duration::hours(1), t0());
        assert!(
            matches!(&renewed, Err(AuditError::LeaseRevoked(id)) if *id == A.root().0),
            "{what}: {renewed:?}"
        );
        assert_eq!(bed.keys.calls(), used, "{what}: a key was used");
    };
    assert_eq!(tree.expires_at(&LeaseId::new("ghost")).unwrap(), None);
    for (what, text, without_keys) in [
        ("moved", moved.as_str(), false),
        ("broken", &own[..own.len() - 2], true),
    ] {
        bed.f.exec(
            &bed.db,
            &format!(
                "UPDATE leases SET revoke_reason = '{text}' WHERE id = '{}'",
                A.root().0
            ),
        );
        let refused = |when: &str| {
            assert!(is_refused(&tree.get(&A.root())), "{what}, {when}");
            let rows = tree.rows(&[&A.hop(), &A.root()]);
            assert!(is_refused(&rows), "{what}, {when}");
            let got = tree.subtree(&A.hop(), 10);
            assert!(is_refused(&got), "{what}, {when}");
        };
        refused("with the keys");
        is_revoked(what);
        reasons_do_not_open(&bed, SealingFault::Unavailable);
        if without_keys {
            refused("without the keys");
        }
        is_revoked(what);
        bed.keys.no_hook();
    }
}
