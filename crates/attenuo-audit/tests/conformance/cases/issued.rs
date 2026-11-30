//! Plan items 1 and 3: `LeaseRegistry::register_issued`, the one write of a new lease with
//! everything the issuer records with it. Its records read back as the single methods would
//! write them; a revoked ancestor refuses it and nothing is written; any refusal leaves the
//! store as it was (a lease never exists without its records, and a re-issue that conflicts
//! does not move the lease's expiry); a second handle sees it whole.

use attenuo_audit::{AuditError, IssuedLease, LeaseCnf, LeaseRegistry, LeaseSelector};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn thumbprint(seed: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 32])
}

/// A lease issued for `subject`, bound to `binding`, with one resource and a DPoP key.
fn issued(lease: &str, parent: Option<&str>, subject: &str, binding: &str) -> IssuedLease {
    IssuedLease::new(
        id(lease),
        parent.map(id),
        t0() + Duration::hours(1),
        binding,
        "https://idp.example",
        subject,
    )
    .with_resources(vec!["https://mcp.example/github".into()])
    .with_cnf(Some(attenuo_token::Confirmation::Jkt(thumbprint(1))))
}

fn user(s: &str) -> LeaseSelector {
    LeaseSelector::Subject(s.into())
}

/// Nothing of `lease` is in `s`: no row, no record.
fn nothing_of(s: &dyn LeaseRegistry, lease: &LeaseId, subject: &str, name: &str) {
    let status = s.check_all(&[lease], t0()).unwrap();
    assert_eq!(status.unknown, vec![lease.clone()], "{name}: no row");
    assert_eq!(s.binding(lease).unwrap(), None, "{name}: no binding");
    assert!(
        s.resources(lease).unwrap().is_empty(),
        "{name}: no resources"
    );
    assert_eq!(
        s.lease_cnf(lease).unwrap(),
        LeaseCnf::Unrecorded,
        "{name}: no cnf"
    );
    assert_eq!(s.subject(lease).unwrap(), None, "{name}: no subject");
    assert_eq!(
        s.originating_user(lease).unwrap(),
        None,
        "{name}: no originating user"
    );
    assert!(
        !s.preview_selected(&user(subject))
            .unwrap()
            .matched
            .contains(lease),
        "{name}: a revocation by user does not see it"
    );
}

/// Everything `want` records reads back from `s`, and the lease is active.
fn all_of(s: &dyn LeaseRegistry, want: &IssuedLease, name: &str) {
    let lease = &want.lease;
    assert!(s.is_active(lease, t0()).unwrap(), "{name}");
    assert_eq!(
        s.binding(lease).unwrap().as_deref(),
        Some(want.binding.as_str()),
        "{name}"
    );
    assert_eq!(s.resources(lease).unwrap(), want.resources, "{name}");
    assert_eq!(
        s.lease_cnf(lease).unwrap(),
        LeaseCnf::Recorded(want.cnf.clone()),
        "{name}"
    );
    assert_eq!(
        s.subject(lease).unwrap().as_deref(),
        Some(want.subject.as_str()),
        "{name}"
    );
    assert_eq!(
        s.originating_user(lease).unwrap(),
        Some((want.issuer.clone(), want.subject.clone())),
        "{name}"
    );
}

/// A root and a child issued with their records: each reads back as the single methods would
/// have written it, a bearer token's `cnf` as `None` and no resources as none, the same
/// issue again is a no-op, and a revocation by user finds both.
pub fn issued_lease_carries_every_record(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let s = &*db.leases;
    let root = issued("root", None, "alice", "d-root");
    s.register_issued(&root).unwrap();
    all_of(s, &root, name);
    let mut child = issued("child", Some("root"), "alice", "d-child");
    child.cnf = None;
    child.resources = Vec::new();
    s.register_issued(&child).unwrap();
    all_of(s, &child, name);
    // The same issue again changes nothing and is no error, like the single methods.
    s.register_issued(&root).unwrap();
    all_of(s, &root, name);
    let preview = s.preview_selected(&user("alice")).unwrap();
    assert_eq!(preview.matched, vec![id("child"), id("root")], "{name}");
    let out = s.revoke_selected(&user("alice"), "r", t0()).unwrap();
    assert_eq!(out.revoked, vec![id("child"), id("root")], "{name}");
    assert!(!s.is_active(&id("root"), t0()).unwrap(), "{name}");
    // A re-issue never clears the revocation, as `register` does not.
    s.register_issued(&root).unwrap();
    assert!(!s.is_active(&id("root"), t0()).unwrap(), "{name}");
}

/// A revoked parent or grandparent refuses the issue with `LeaseRevoked` naming the nearest
/// revoked ancestor, and nothing of the new lease is written.
pub fn issued_under_a_revoked_ancestor_is_refused_and_writes_nothing(f: &dyn Factory) {
    let name = f.name();
    for revoked in ["gp", "p"] {
        let db = f.open();
        let s = &*db.leases;
        s.register_issued(&issued("gp", None, "alice", "d-gp"))
            .unwrap();
        s.register_issued(&issued("p", Some("gp"), "alice", "d-p"))
            .unwrap();
        s.revoke(&id(revoked), "r", t0()).unwrap();
        let answer = s.register_issued(&issued("c", Some("p"), "alice", "d-c"));
        assert!(
            matches!(&answer, Err(AuditError::LeaseRevoked(p)) if p == "p"),
            "{name} {revoked}: {answer:?}"
        );
        nothing_of(s, &id("c"), "alice", name);
    }
}

/// Any refusal leaves the store as it was. A lease known with one binding, resources, `cnf`
/// or user, issued again with another (and a new expiry, already past): `BindingConflict`,
/// and the lease keeps its expiry and every record, though the lease row is the first thing
/// the issue writes. A malformed `cnf` refuses a new lease with no row left behind.
pub fn issued_is_all_or_nothing(f: &dyn Factory) {
    let name = f.name();
    let past = t0() - Duration::minutes(1);
    type Change = fn(&mut IssuedLease);
    let changes: [(&str, Change); 5] = [
        ("binding", |i| i.binding = "d-other".into()),
        ("resources", |i| {
            i.resources = vec!["https://mcp.example/other".into()]
        }),
        ("cnf", |i| {
            i.cnf = Some(attenuo_token::Confirmation::X5tS256(thumbprint(2)))
        }),
        ("subject", |i| i.subject = "mallory".into()),
        ("issuer", |i| i.issuer = "https://other-idp.example".into()),
    ];
    for (what, change) in changes {
        let db = f.open();
        let s = &*db.leases;
        let first = issued("l", None, "alice", "d-l");
        s.register_issued(&first).unwrap();
        let mut again = first.clone();
        again.expires_at = past;
        change(&mut again);
        let answer = s.register_issued(&again);
        assert!(
            matches!(&answer, Err(AuditError::BindingConflict(l)) if l == "l"),
            "{name} {what}: {answer:?}"
        );
        all_of(
            s,
            &first,
            &format!("{name} {what}: the expiry and records stand"),
        );
    }
    // A new lease whose `cnf` is not a SHA-256 thumbprint: refused, nothing written.
    let db = f.open();
    let s = &*db.leases;
    let mut bad = issued("bad", None, "alice", "d-bad");
    bad.cnf = Some(attenuo_token::Confirmation::Jkt("short".into()));
    let answer = s.register_issued(&bad);
    assert!(
        matches!(&answer, Err(AuditError::Storage(_))),
        "{name}: {answer:?}"
    );
    nothing_of(s, &id("bad"), "alice", name);
}

/// A lease id is issued once. The same issue again, every field equal, is a no-op (a revoked
/// lease stays revoked); the same id with any one field different (parent, expiry, binding,
/// resources, `cnf`, issuer, subject) is refused with `BindingConflict` and changes nothing; and
/// a lease known only from `register`, with no records, cannot be issued over either.
pub fn issued_reissue_is_refused_unless_identical(f: &dyn Factory) {
    let name = f.name();
    type Change = fn(&mut IssuedLease);
    let changes: [(&str, Change); 7] = [
        ("parent", |i| i.parent = Some(id("other"))),
        ("expiry", |i| i.expires_at += Duration::minutes(1)),
        ("binding", |i| i.binding = "d-other".into()),
        ("resources", |i| i.resources = Vec::new()),
        ("cnf", |i| i.cnf = None),
        ("issuer", |i| i.issuer = "https://other-idp.example".into()),
        ("subject", |i| i.subject = "mallory".into()),
    ];
    for (what, change) in changes {
        let db = f.open();
        let s = &*db.leases;
        s.register_issued(&issued("other", None, "alice", "d-other-root"))
            .unwrap();
        let first = issued("l", None, "alice", "d-l");
        s.register_issued(&first).unwrap();
        s.register_issued(&first).unwrap();
        let mut again = first.clone();
        change(&mut again);
        let answer = s.register_issued(&again);
        assert!(
            matches!(&answer, Err(AuditError::BindingConflict(l)) if l == "l"),
            "{name} {what}: {answer:?}"
        );
        all_of(s, &first, &format!("{name} {what}"));
        let status = s.check_all(&[&id("l")], t0()).unwrap();
        assert!(status.active, "{name} {what}: {status:?}");
        // The parent stayed: revoking the other root does not reach the lease.
        s.revoke(&id("other"), "r", t0()).unwrap();
        assert!(s.is_active(&id("l"), t0()).unwrap(), "{name} {what}");
    }
    let db = f.open();
    let s = &*db.leases;
    // A revoked lease issued again, identical: a no-op that does not bring it back.
    let first = issued("l", None, "alice", "d-l");
    s.register_issued(&first).unwrap();
    s.revoke(&id("l"), "r", t0()).unwrap();
    s.register_issued(&first).unwrap();
    assert!(!s.is_active(&id("l"), t0()).unwrap(), "{name}");
    // A lease from `register` alone has no records: issuing over it is refused.
    s.register(&id("bare"), None, t0() + Duration::hours(1))
        .unwrap();
    let answer = s.register_issued(&issued("bare", None, "alice", "d-bare"));
    assert!(
        matches!(&answer, Err(AuditError::BindingConflict(l)) if l == "bare"),
        "{name}: {answer:?}"
    );
    assert_eq!(s.binding(&id("bare")).unwrap(), None, "{name}");
    assert_eq!(s.subject(&id("bare")).unwrap(), None, "{name}");
}

/// A second handle sees an issued lease whole, finds it by user, and is held to its
/// write-once records; an ancestor revoked on one handle refuses an issue on the other.
pub fn issued_lease_is_seen_whole_from_a_second_handle(f: &dyn Factory) {
    let a = f.open();
    let b = f.open_second(&a);
    let root = issued("root", None, "alice", "d-root");
    a.leases.register_issued(&root).unwrap();
    all_of(&*b.leases, &root, "second handle");
    let mut other = root.clone();
    other.binding = "d-forged".into();
    assert!(matches!(
        b.leases.register_issued(&other),
        Err(AuditError::BindingConflict(l)) if l == "root"
    ));
    b.leases
        .register_issued(&issued("child", Some("root"), "alice", "d-child"))
        .unwrap();
    b.leases.revoke(&id("root"), "r", t0()).unwrap();
    let answer = a
        .leases
        .register_issued(&issued("late", Some("child"), "alice", "d-late"));
    assert!(
        matches!(&answer, Err(AuditError::LeaseRevoked(p)) if p == "child"),
        "{answer:?}"
    );
    nothing_of(&*b.leases, &id("late"), "alice", "second handle");
    // A new root for the same user, issued on one handle after a revocation by user on the
    // other: a new grant, which that revocation did not cover; the next one does.
    let next = issued("root2", None, "alice", "d-root2");
    a.leases.register_issued(&next).unwrap();
    all_of(&*b.leases, &next, "second handle");
    let out = b.leases.revoke_selected(&user("alice"), "r", t0()).unwrap();
    assert_eq!(out.matched, vec![id("root2")]);
    assert!(!a.leases.is_active(&id("root2"), t0()).unwrap());
}
