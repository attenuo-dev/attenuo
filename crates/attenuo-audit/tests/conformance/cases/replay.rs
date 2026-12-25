//! Plan item 7: the single-use markers of credentials. A first use is recorded and a second
//! refused until the marker expires; an expired marker is overwritten; a key given twice in
//! one call is refused; several keys are recorded all or none; a call that would pass the
//! capacity is refused and records nothing.

use attenuo_audit::ReplayOutcome;

use crate::factory::Factory;

const NOW: i64 = 1_800_000_000;
const CAP: usize = 100;

pub fn first_use_then_refused_until_expiry(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let exp = NOW + 60;
    assert!(!s.is_used("k1", NOW).unwrap(), "{name}");
    assert_eq!(
        s.use_all_once(&[("k1", exp)], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert!(s.is_used("k1", NOW).unwrap(), "{name}");
    assert!(s.is_used("k1", exp - 1).unwrap(), "{name}");
    assert!(
        !s.is_used("k1", exp).unwrap(),
        "{name}: live while the expiry is after now"
    );
    for at in [NOW, exp - 1] {
        assert_eq!(
            s.use_all_once(&[("k1", exp + 100)], at, CAP).unwrap(),
            ReplayOutcome::Replayed,
            "{name}: at {at}"
        );
    }
    // The refusal changed nothing: the marker still expires at `exp`.
    assert!(!s.is_used("k1", exp).unwrap(), "{name}");
    // Expired: the marker is overwritten, with its new expiry.
    assert_eq!(
        s.use_all_once(&[("k1", exp + 100)], exp, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert!(s.is_used("k1", exp + 99).unwrap(), "{name}");
    assert_eq!(
        s.use_all_once(&[("k1", exp + 200)], exp + 99, CAP).unwrap(),
        ReplayOutcome::Replayed,
        "{name}"
    );
    // `is_used` only reads.
    assert!(!s.is_used("k2", NOW).unwrap(), "{name}");
    assert_eq!(
        s.use_all_once(&[("k2", exp)], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
}

pub fn duplicates_and_all_or_none(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let exp = NOW + 60;
    // The same key twice in one call is a replay of itself: nothing is recorded.
    assert_eq!(
        s.use_all_once(&[("a", exp), ("b", exp), ("a", exp)], NOW, CAP)
            .unwrap(),
        ReplayOutcome::Replayed,
        "{name}"
    );
    for k in ["a", "b"] {
        assert!(!s.is_used(k, NOW).unwrap(), "{name}: {k}");
    }
    assert_eq!(s.replay_markers().unwrap(), 0, "{name}");
    // Several keys: all are recorded.
    assert_eq!(
        s.use_all_once(&[("a", exp), ("b", exp)], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert_eq!(s.replay_markers().unwrap(), 2, "{name}");
    // One live key among new ones: none of them is recorded.
    assert_eq!(
        s.use_all_once(&[("c", exp), ("b", exp), ("d", exp)], NOW, CAP)
            .unwrap(),
        ReplayOutcome::Replayed,
        "{name}"
    );
    for k in ["c", "d"] {
        assert!(!s.is_used(k, NOW).unwrap(), "{name}: {k}");
    }
    assert_eq!(s.replay_markers().unwrap(), 2, "{name}");
    // An empty call records nothing and refuses nothing.
    assert_eq!(
        s.use_all_once(&[], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert_eq!(s.replay_markers().unwrap(), 2, "{name}");
}

pub fn full_is_refused(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let exp = NOW + 60;
    assert_eq!(
        s.use_all_once(&[("a", exp), ("b", exp)], NOW, 2).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    // Full of live markers: a new key is refused, and nothing is recorded or forgotten.
    assert_eq!(
        s.use_all_once(&[("c", exp)], NOW, 2).unwrap(),
        ReplayOutcome::Full,
        "{name}"
    );
    assert!(!s.is_used("c", NOW).unwrap(), "{name}");
    assert!(
        s.is_used("a", NOW).unwrap() && s.is_used("b", NOW).unwrap(),
        "{name}"
    );
    // A live marker is still a replay when full, not `Full`.
    assert_eq!(
        s.use_all_once(&[("a", exp)], NOW, 2).unwrap(),
        ReplayOutcome::Replayed,
        "{name}"
    );
    // Once the markers have expired there is room again.
    assert_eq!(
        s.use_all_once(&[("c", exp + 60), ("d", exp + 60)], exp, 2)
            .unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert!(
        s.is_used("c", exp).unwrap() && s.is_used("d", exp).unwrap(),
        "{name}"
    );
    assert!(!s.is_used("a", exp).unwrap(), "{name}");
    // A capacity of 0 is read as 1.
    let db = f.open();
    let s = &*db.leases;
    assert_eq!(
        s.use_all_once(&[("x", exp)], NOW, 0).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert_eq!(
        s.use_all_once(&[("y", exp)], NOW, 0).unwrap(),
        ReplayOutcome::Full,
        "{name}"
    );
}

/// The calls made on behalf of a tenant's request mark the same keys as the plain ones, for
/// every tenant: a key used by one tenant is used for all, and the default tenant too.
pub fn a_tenants_calls_share_the_markers(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.raw;
    let exp = NOW + 60;
    let a = attenuo_core::TenantId::parse("tenant-a").unwrap();
    let default = attenuo_core::TenantId::default_tenant();
    assert!(!s.is_used_for(&a, "t1", NOW).unwrap(), "{name}");
    assert_eq!(
        s.use_all_once_for(&a, &[("t1", exp)], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert!(s.is_used("t1", NOW).unwrap(), "{name}");
    assert!(s.is_used_for(&default, "t1", NOW).unwrap(), "{name}");
    assert_eq!(
        s.use_all_once_for(&default, &[("t1", exp)], NOW, CAP)
            .unwrap(),
        ReplayOutcome::Replayed,
        "{name}: used once anywhere"
    );
    assert_eq!(
        s.use_all_once(&[("t2", exp)], NOW, CAP).unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert!(s.is_used_for(&a, "t2", NOW).unwrap(), "{name}");
}

/// Each marker keeps the tenant whose request recorded it (schema 16), which
/// `live_markers_of` reads back: the live markers of one tenant, by expiry, and none of
/// another's or of an expired one. A marker `use_all_once` recorded is the default tenant's;
/// an expired marker overwritten for another tenant is that tenant's.
pub fn each_tenant_reads_back_its_live_markers(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.raw;
    let a = attenuo_core::TenantId::parse("tenant-a").unwrap();
    let c = attenuo_core::TenantId::parse("tenant-c").unwrap();
    let default = attenuo_core::TenantId::default_tenant();
    let sorted = |mut v: Vec<(i64, usize)>| {
        v.sort_unstable();
        v
    };
    s.use_all_once_for(&a, &[("m1", NOW + 60), ("m2", NOW + 60)], NOW, CAP)
        .unwrap();
    s.use_all_once_for(&a, &[("m3", NOW + 120)], NOW, CAP)
        .unwrap();
    s.use_all_once_for(&a, &[("m-old", NOW + 5)], NOW, CAP)
        .unwrap();
    s.use_all_once(&[("m4", NOW + 60)], NOW, CAP).unwrap();
    let at = NOW + 10;
    assert_eq!(
        sorted(s.live_markers_of(&a, at).unwrap()),
        [(NOW + 60, 2), (NOW + 120, 1)],
        "{name}"
    );
    assert_eq!(
        s.live_markers_of(&default, at).unwrap(),
        [(NOW + 60, 1)],
        "{name}"
    );
    assert!(s.live_markers_of(&c, at).unwrap().is_empty(), "{name}");
    // The expired marker, recorded again for another tenant, is that tenant's.
    assert_eq!(
        s.use_all_once_for(&c, &[("m-old", NOW + 300)], at, CAP)
            .unwrap(),
        ReplayOutcome::Recorded,
        "{name}"
    );
    assert_eq!(
        s.live_markers_of(&c, at).unwrap(),
        [(NOW + 300, 1)],
        "{name}"
    );
    assert_eq!(
        sorted(s.live_markers_of(&a, at).unwrap()),
        [(NOW + 60, 2), (NOW + 120, 1)],
        "{name}"
    );
    // All at once, each answer in the place of its tenant, one asked for twice too.
    let asked = [c.clone(), a.clone(), default.clone(), a.clone()];
    let each = s.live_markers_of_each(&asked, at).unwrap();
    assert_eq!(each.len(), asked.len(), "{name}");
    for (t, markers) in asked.iter().zip(each) {
        assert_eq!(
            sorted(markers),
            sorted(s.live_markers_of(t, at).unwrap()),
            "{name}: {t}"
        );
    }
    assert!(
        s.live_markers_of_each(&[], at).unwrap().is_empty(),
        "{name}"
    );
    // At the expiry, a marker is no longer live.
    assert_eq!(
        s.live_markers_of(&a, NOW + 60).unwrap(),
        [(NOW + 120, 1)],
        "{name}"
    );
}
