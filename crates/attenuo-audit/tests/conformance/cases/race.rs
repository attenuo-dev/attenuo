//! Plan item 2: a register racing a revoke of its parent, and of its grandparent. Whatever the
//! order, no chain through the revoked ancestor is ever active: either the cascade revoked the
//! child, or the child registered after the revocation sits under a revoked ancestor, which
//! every chain check reads as revoked.
//!
//! The stores do not refuse a register under a revoked parent today (the server checks the
//! parent's chain before it registers a child, and every decision checks every lease of its
//! chain). `differences.rs` pins that (`known_gap_register_does_not_check_its_parent`); this
//! case accepts a refusal too, so that it holds when a store starts refusing.

use std::sync::{Arc, Barrier};

use attenuo_audit::{AuditError, LeaseStore};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;
use crate::harness::other_handle;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// The leases of one round: grandparent, parent, child.
fn family(round: usize) -> [LeaseId; 3] {
    [
        id(&format!("gp{round}")),
        id(&format!("p{round}")),
        id(&format!("c{round}")),
    ]
}

/// The register's answer must be `Ok` or a refusal of the child; nothing else.
fn register_answer(r: Result<(), AuditError>, name: &str) -> bool {
    match r {
        Ok(()) => true,
        Err(AuditError::UnknownLease(_) | AuditError::LeaseRevoked(_)) => false,
        Err(e) => panic!("{name}: the register failed with {e:?}"),
    }
}

/// After the race: the chain `[gp, p, c]` is not active, the revoked ancestor reads as
/// revoked, and the revocation counted the child exactly when it revoked it.
fn check_round(s: &dyn LeaseStore, fam: &[LeaseId; 3], ancestor: usize, revoked: u64, name: &str) {
    let [gp, p, c] = fam;
    let status = s.check_all(&[gp, p, c], t0()).unwrap();
    assert!(!status.active, "{name}: {status:?}");
    assert!(
        status.revoked.contains(&fam[ancestor]),
        "{name}: {status:?}"
    );
    let child_revoked = status.revoked.contains(c);
    let child_unknown = status.unknown.contains(c);
    // What the revocation changed: the ancestor, the parent when the grandparent was revoked,
    // and the child when its row was there to revoke.
    let below = 2 - ancestor as u64; // revoking gp (0) changes gp and p; revoking p (1), p
    assert_eq!(
        revoked,
        below + u64::from(child_revoked),
        "{name}: the count must name exactly what changed ({status:?})"
    );
    if !child_revoked {
        assert!(
            child_unknown || !status.revoked.is_empty(),
            "{name}: an unrevoked child must sit under a revoked ancestor"
        );
    }
}

/// Both orders, one after the other, for the parent (1) and the grandparent (0): register
/// then revoke revokes the child with the cascade; revoke then register leaves no active
/// chain.
pub fn either_order_leaves_no_active_chain(f: &dyn Factory) {
    let name = f.name();
    let exp = t0() + Duration::hours(1);
    for ancestor in [0usize, 1] {
        // Register first: the cascade takes the child.
        let db = f.open();
        let s = &*db.leases;
        let fam = family(0);
        s.register(&fam[0], None, exp).unwrap();
        s.register(&fam[1], Some(&fam[0]), exp).unwrap();
        s.register(&fam[2], Some(&fam[1]), exp).unwrap();
        let n = s.revoke(&fam[ancestor], "r", t0()).unwrap();
        assert!(!s.is_active(&fam[2], t0()).unwrap(), "{name}");
        check_round(s, &fam, ancestor, n, name);
        assert_eq!(n, 3 - ancestor as u64, "{name}: the child was counted");

        // Revoke first: the child registered after is never part of an active chain.
        let db = f.open();
        let s = &*db.leases;
        s.register(&fam[0], None, exp).unwrap();
        s.register(&fam[1], Some(&fam[0]), exp).unwrap();
        let n = s.revoke(&fam[ancestor], "r", t0()).unwrap();
        register_answer(s.register(&fam[2], Some(&fam[1]), exp), name);
        check_round(s, &fam, ancestor, n, name);
    }
}

/// The register and the revocation start together, through two handles where the backend
/// has them, for many rounds and both ancestors: every round ends as one of the two orders
/// would.
pub fn concurrent_never_leaves_an_active_chain(f: &dyn Factory) {
    let name = f.name();
    let exp = t0() + Duration::hours(1);
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..40 {
        let ancestor = round % 2;
        let fam = family(round);
        a.leases.register(&fam[0], None, exp).unwrap();
        a.leases.register(&fam[1], Some(&fam[0]), exp).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let (reg, rev) = std::thread::scope(|scope| {
            let reg = scope.spawn(|| {
                barrier.wait();
                a.leases.register(&fam[2], Some(&fam[1]), exp)
            });
            let rev = scope.spawn(|| {
                barrier.wait();
                b.leases.revoke(&fam[ancestor], "r", t0())
            });
            (reg.join().unwrap(), rev.join().unwrap())
        });
        register_answer(reg, name);
        let n = rev.unwrap();
        for s in [&a, &b] {
            check_round(&*s.leases, &fam, ancestor, n, name);
        }
    }
}
