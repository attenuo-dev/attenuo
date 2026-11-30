//! Plan items 1 and 3: the chain and session selectors' previews against their revocations,
//! and what a second handle on the same database sees of leases and write-once records.

use attenuo_audit::{AuditError, LeaseSelector};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn names(leases: &[LeaseId]) -> Vec<&str> {
    leases.iter().map(|l| l.0.as_str()).collect()
}

const SESSION: &str = "5e55101100000000000000000000000000000000000000000000000000000003";

/// The chain and session selectors: the preview writes nothing and names exactly what the
/// revocation then changes; a second revocation matches nothing; an unknown chain or session
/// matches nothing and is no error.
pub fn chain_and_session_previews_equal_their_revocations(f: &dyn Factory) {
    let name = f.name();
    let exp = t0() + Duration::hours(1);
    for selector in [
        LeaseSelector::Chain(id("root")),
        LeaseSelector::Session(SESSION.into()),
    ] {
        let db = f.open();
        let s = &*db.leases;
        s.register(&id("root"), None, exp).unwrap();
        s.register(&id("a"), Some(&id("root")), exp).unwrap();
        s.register(&id("a1"), Some(&id("a")), exp).unwrap();
        s.register(&id("other"), None, exp).unwrap();
        s.record_session(SESSION, "github", &id("root"), t0())
            .unwrap();
        s.revoke(&id("a1"), "earlier", t0()).unwrap();

        let preview = s.preview_selected(&selector).unwrap();
        // Every unrevoked lease of the chain is a match (`a1` was revoked before), by id.
        assert_eq!(
            names(&preview.matched),
            ["a", "root"],
            "{name} {selector:?}"
        );
        assert_eq!(
            names(&preview.revoked),
            ["a", "root"],
            "{name} {selector:?}"
        );
        assert!(
            s.is_active(&id("root"), t0()).unwrap(),
            "{name}: preview wrote"
        );
        let out = s.revoke_selected(&selector, "incident", t0()).unwrap();
        assert_eq!(out, preview, "{name} {selector:?}");
        for l in ["root", "a", "a1"] {
            assert!(!s.is_active(&id(l), t0()).unwrap(), "{name}: {l}");
        }
        assert!(s.is_active(&id("other"), t0()).unwrap(), "{name}");
        let again = s.revoke_selected(&selector, "again", t0()).unwrap();
        assert!(
            again.matched.is_empty() && again.revoked.is_empty(),
            "{name}"
        );
    }
    let db = f.open();
    let s = &*db.leases;
    for selector in [
        LeaseSelector::Chain(id("ghost")),
        LeaseSelector::Session("ghost".into()),
    ] {
        assert_eq!(s.preview_selected(&selector).unwrap(), Default::default());
        assert_eq!(
            s.revoke_selected(&selector, "x", t0()).unwrap(),
            Default::default(),
            "{name}"
        );
    }
}

/// Each handle sees the other's writes as soon as they return: a lease registered on one is
/// active on the other, a revocation on the second cascades over what the first registered,
/// a renewal of it is refused on the first, and an unknown lease is refused on both.
pub fn a_second_handle_sees_registrations_and_revocations(f: &dyn Factory) {
    let a = f.open();
    let b = f.open_second(&a);
    let exp = t0() + Duration::hours(1);
    a.leases.register(&id("root"), None, exp).unwrap();
    a.leases
        .register(&id("child"), Some(&id("root")), exp)
        .unwrap();
    assert!(b.leases.is_active(&id("child"), t0()).unwrap());
    assert_eq!(b.leases.revoke(&id("root"), "r", t0()).unwrap(), 2);
    assert!(!a.leases.is_active(&id("child"), t0()).unwrap());
    assert!(matches!(
        a.leases.renew(&id("child"), exp + Duration::hours(1), t0()),
        Err(AuditError::LeaseRevoked(l)) if l == "child"
    ));
    assert_eq!(b.leases.revoke(&id("root"), "again", t0()).unwrap(), 0);
    for s in [&a, &b] {
        assert!(matches!(
            s.leases.revoke(&id("ghost"), "r", t0()),
            Err(AuditError::UnknownLease(l)) if l == "ghost"
        ));
    }
}

/// A write-once record made through one handle binds the other: the same value is a no-op
/// there, another value a conflict, and the first value stays.
pub fn write_once_holds_across_handles(f: &dyn Factory) {
    let a = f.open();
    let b = f.open_second(&a);
    a.leases
        .register(&id("l"), None, t0() + Duration::hours(1))
        .unwrap();
    a.leases.bind(&id("l"), "d1").unwrap();
    b.leases.bind(&id("l"), "d1").unwrap();
    assert!(matches!(
        b.leases.bind(&id("l"), "d2"),
        Err(AuditError::BindingConflict(l)) if l == "l"
    ));
    a.leases.record_subject(&id("l"), "alice").unwrap();
    assert!(matches!(
        b.leases.record_subject(&id("l"), "mallory"),
        Err(AuditError::BindingConflict(_))
    ));
    assert!(b
        .leases
        .record_session(SESSION, "github", &id("l"), t0())
        .unwrap());
    assert!(!a
        .leases
        .record_session(SESSION, "github", &id("l"), t0())
        .unwrap());
    assert_eq!(a.leases.binding(&id("l")).unwrap().as_deref(), Some("d1"));
    assert_eq!(
        b.leases.subject(&id("l")).unwrap().as_deref(),
        Some("alice")
    );
}
