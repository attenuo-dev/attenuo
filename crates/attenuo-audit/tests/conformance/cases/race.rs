//! Plan item 2: a register racing a revoke of its parent, and of its grandparent. Whatever the
//! order, the child ends revoked or its register is refused: register first, and the cascade
//! revokes it; revoke first, and the store refuses the register (`LeaseRevoked`, naming the
//! nearest revoked ancestor) and keeps no row for it. Either way the child is not active on
//! its own (`is_active`) nor through its chain (`check_all`), on every handle.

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

/// How a round ended.
#[derive(Debug, PartialEq, Eq)]
enum Order {
    /// The register came first and the revocation's cascade revoked the child.
    RegisterFirst,
    /// The revocation came first and the register was refused.
    RevokeFirst,
}

/// After a round in which `fam[ancestor]` was revoked (the revocation answered `revoked`) and
/// the child's register answered `reg`: which order it was, with everything that order must
/// leave asserted.
fn check_round(
    s: &dyn LeaseStore,
    fam: &[LeaseId; 3],
    ancestor: usize,
    reg: &Result<(), AuditError>,
    revoked: u64,
    name: &str,
) -> Order {
    let [gp, p, c] = fam;
    assert!(
        !s.is_active(c, t0()).unwrap(),
        "{name}: the child on its own"
    );
    assert!(!s.is_active(p, t0()).unwrap(), "{name}: the parent");
    let status = s.check_all(&[gp, p, c], t0()).unwrap();
    assert!(!status.active, "{name}: {status:?}");
    assert!(status.expired.is_empty(), "{name}: {status:?}");
    // Revoking gp (0) changes gp and p; revoking p (1) changes p; and the child when it was
    // there to revoke.
    let above = 2 - ancestor as u64;
    match reg {
        Ok(()) => {
            let want: Vec<LeaseId> = fam[ancestor..].to_vec();
            assert_eq!(status.revoked, want, "{name}: the cascade took the child");
            assert!(status.unknown.is_empty(), "{name}: {status:?}");
            assert_eq!(revoked, above + 1, "{name}: the child was counted");
            Order::RegisterFirst
        }
        Err(AuditError::LeaseRevoked(nearest)) => {
            // The nearest revoked ancestor is the parent either way: revoking the grandparent
            // revoked the parent with it.
            assert_eq!(nearest, &p.0, "{name}");
            let want: Vec<LeaseId> = fam[ancestor..2].to_vec();
            assert_eq!(status.revoked, want, "{name}: {status:?}");
            assert_eq!(
                status.unknown,
                vec![c.clone()],
                "{name}: no row for the child"
            );
            assert_eq!(revoked, above, "{name}: nothing more was counted");
            Order::RevokeFirst
        }
        Err(e) => panic!("{name}: the register failed with {e:?}"),
    }
}

/// Both orders, one after the other, for the parent (1) and the grandparent (0): register
/// then revoke revokes the child with the cascade; revoke then register is refused.
pub fn either_order_ends_revoked_or_refused(f: &dyn Factory) {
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
        assert_eq!(
            check_round(s, &fam, ancestor, &Ok(()), n, name),
            Order::RegisterFirst
        );

        // Revoke first: the register is refused.
        let db = f.open();
        let s = &*db.leases;
        s.register(&fam[0], None, exp).unwrap();
        s.register(&fam[1], Some(&fam[0]), exp).unwrap();
        let n = s.revoke(&fam[ancestor], "r", t0()).unwrap();
        let reg = s.register(&fam[2], Some(&fam[1]), exp);
        assert_eq!(
            check_round(s, &fam, ancestor, &reg, n, name),
            Order::RevokeFirst
        );
    }
}

/// The register and the revocation start together, through two handles where the backend
/// has them, for many rounds and both ancestors: every round ends exactly as one of the two
/// orders does, seen the same from both handles.
pub fn concurrent_ends_revoked_or_refused(f: &dyn Factory) {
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
        let n = rev.unwrap();
        let seen = check_round(&*a.leases, &fam, ancestor, &reg, n, name);
        assert_eq!(check_round(&*b.leases, &fam, ancestor, &reg, n, name), seen);
    }
}
