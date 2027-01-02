//! Each tenant's quotas of live leases and pending approvals (ADR-0039 section 8): the store
//! counts what the tenant holds from its rows, in the same transaction (or under the same
//! lock) as the write that would add one more, and refuses one past the cap with
//! [`AuditError::TenantQuotaExceeded`], writing nothing. A revocation (a cascade too), an
//! expiry, a decision and a renewal change the count with no bookkeeping. The default tenant
//! has no quota. Every backend: memory, SQLite and Postgres.

use std::sync::{Arc, Barrier};

use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, Approver, AuditError, IssuedLease, LeaseRegistryIn,
    QuotaKind, TenantQuota,
};
use attenuo_core::{LeaseId, TenantId};
use serde_json::json;
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::common::{chain, t0};
use crate::factory::{Db, Factory};
use crate::harness::other_handle;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).expect("a tenant name")
}

/// A root lease `lease`, issued at `now`, active until `expires_at`.
fn issued(lease: &str, expires_at: OffsetDateTime, now: OffsetDateTime) -> IssuedLease {
    IssuedLease::new(
        id(lease),
        None,
        expires_at,
        format!("binding-{lease}"),
        "https://idp.example",
        "alice",
    )
    .with_issued_at(now)
}

/// A pending approval of the hop [`hop`] of the run `root`, for the call `call`, made at `now`
/// and open for an hour.
fn approval(n: usize, root: &str, call: &str, now: OffsetDateTime) -> Approval {
    let hop = hop(root);
    Approval {
        id: format!("00000000-0000-4000-9000-{n:012}"),
        chain_id: id(root),
        lease: id(&hop),
        call_hash: call.into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![],
        untrusted_args: vec![],
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-quota-{n}"),
        chain: chain("alice", (root, &hop)),
        created_at: now,
        expires_at: now + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

/// The hop of the run `root` that makes the approvals.
fn hop(root: &str) -> String {
    format!("{root}-hop")
}

/// The run `root` and its hop, active until `until`.
fn run(db: &Db, root: &str, until: OffsetDateTime) {
    db.leases.register(&id(root), None, until).unwrap();
    db.leases
        .register(&id(&hop(root)), Some(&id(root)), until)
        .unwrap();
}

/// `got` is the refusal of one more of `kind` for `who`, at `max`.
fn over<T: std::fmt::Debug>(
    what: &str,
    got: Result<T, AuditError>,
    who: &str,
    kind: QuotaKind,
    max: u64,
) {
    match got {
        Err(AuditError::TenantQuotaExceeded {
            tenant,
            quota,
            max: m,
        }) => {
            assert_eq!((tenant.as_str(), quota, m), (who, kind, max), "{what}");
        }
        other => panic!("{what}: one past the quota is refused, got {other:?}"),
    }
}

/// Put `caps` (each tenant's own) and `others` in force on the store of `db`.
fn serve(db: &Db, caps: &[(&str, TenantQuota)], others: TenantQuota) {
    let caps: Vec<(TenantId, TenantQuota)> = caps.iter().map(|(t, q)| (tenant(t), *q)).collect();
    LeaseRegistryIn::tenant_quotas(&*db.raw).serve(&caps, others);
}

/// Live leases: counted from the rows at the issue's `now`. A re-issue of the same lease is
/// no new one; a revocation (and its cascade) and an expiry free a place; a tenant with no
/// entry of its own has the cap of every other tenant; the default tenant has none.
pub fn live_leases_are_counted_from_the_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[("quota-a", TenantQuota::new(Some(2), None))],
        TenantQuota::new(Some(1), Some(1)),
    );
    assert_eq!(
        LeaseRegistryIn::tenant_quotas(&*db.raw).of(&tenant("quota-a")),
        TenantQuota::new(Some(2), None),
        "{name}"
    );
    let a = db.in_tenant("quota-a");
    let now = t0();
    let far = now + Duration::days(1);
    a.leases.register_issued(&issued("qa-1", far, now)).unwrap();
    a.leases.register_issued(&issued("qa-2", far, now)).unwrap();
    over(
        name,
        a.leases.register_issued(&issued("qa-3", far, now)),
        "quota-a",
        QuotaKind::LiveLeases,
        2,
    );
    assert!(
        a.leases.check_all(&[&id("qa-3")], now).unwrap().unknown == vec![id("qa-3")],
        "{name}: nothing written"
    );
    // The same issue again adds no lease, and is not refused.
    a.leases.register_issued(&issued("qa-1", far, now)).unwrap();
    // A revocation frees a place.
    assert_eq!(a.leases.revoke(&id("qa-2"), "r", now).unwrap(), 1);
    a.leases.register_issued(&issued("qa-3", far, now)).unwrap();
    // A cascade frees every lease it revokes: a child of qa-3, then qa-3 with it.
    a.leases
        .register(&id("qa-3c"), Some(&id("qa-3")), far)
        .unwrap();
    over(
        name,
        a.leases.register_issued(&issued("qa-4", far, now)),
        "quota-a",
        QuotaKind::LiveLeases,
        2,
    );
    assert_eq!(a.leases.revoke(&id("qa-3"), "r", now).unwrap(), 2);
    a.leases.register_issued(&issued("qa-4", far, now)).unwrap();

    // A tenant with no entry of its own: every other tenant's cap. An expiry frees a place:
    // the lease is not live once its expiry is not after `now`.
    let b = db.in_tenant("quota-b");
    let soon = now + Duration::seconds(10);
    b.leases
        .register_issued(&issued("qb-1", soon, now))
        .unwrap();
    over(
        name,
        b.leases
            .register_issued(&issued("qb-2", far, soon - Duration::milliseconds(1))),
        "quota-b",
        QuotaKind::LiveLeases,
        1,
    );
    b.leases
        .register_issued(&issued("qb-2", far, soon))
        .unwrap();
    // A lease already over at its issue holds no place, and is written.
    b.leases
        .register_issued(&issued("qb-old", now, soon))
        .unwrap();
    assert!(
        b.leases.check_all(&[&id("qb-old")], soon).unwrap().expired == vec![id("qb-old")],
        "{name}"
    );

    // The default tenant: no quota whatever the others' caps.
    let d = db.in_default();
    for n in 0..4 {
        d.leases
            .register_issued(&issued(&format!("qd-{n}"), far, now))
            .unwrap();
    }
    assert_eq!(
        LeaseRegistryIn::tenant_quotas(&*db.raw).of(&TenantId::default_tenant()),
        TenantQuota::none(),
        "{name}"
    );
    // Caps lifted: one more for each is taken.
    serve(&db, &[], TenantQuota::none());
    a.leases.register_issued(&issued("qa-5", far, now)).unwrap();
    b.leases
        .register_issued(&issued("qb-3", far, soon))
        .unwrap();
}

/// An expiry written with an offset other than UTC is compared as a time, not as text: a lease
/// whose text sorts before `now` but which ends after it holds a place, and one whose text
/// sorts after `now` but which ended before it holds none.
pub fn an_expiry_in_another_offset_is_compared_as_a_time(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[
            ("quota-west", TenantQuota::new(Some(1), None)),
            ("quota-east", TenantQuota::new(Some(1), None)),
        ],
        TenantQuota::none(),
    );
    let now = t0();
    let far = now + Duration::days(1);
    // Half an hour after `now`, written ten hours behind UTC: its text is before `now`'s.
    let west = UtcOffset::from_hms(-10, 0, 0).unwrap();
    let w = db.in_tenant("quota-west");
    w.leases
        .register_issued(&issued(
            "qw-1",
            (now + Duration::minutes(30)).to_offset(west),
            now,
        ))
        .unwrap();
    over(
        name,
        w.leases.register_issued(&issued("qw-2", far, now)),
        "quota-west",
        QuotaKind::LiveLeases,
        1,
    );
    // Half an hour before `now`, written ten hours ahead: its text is after `now`'s.
    let east = UtcOffset::from_hms(10, 0, 0).unwrap();
    let e = db.in_tenant("quota-east");
    e.leases
        .register_issued(&issued(
            "qe-1",
            (now - Duration::minutes(30)).to_offset(east),
            now - Duration::hours(1),
        ))
        .unwrap();
    e.leases.register_issued(&issued("qe-2", far, now)).unwrap();
}

/// A renewal that makes an expired lease live again is one more live lease, refused past the
/// cap with nothing changed; a renewal of a live lease adds none and is never refused.
pub fn a_renewal_that_revives_a_lease_is_counted(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[("quota-r", TenantQuota::new(Some(2), None))],
        TenantQuota::none(),
    );
    let r = db.in_tenant("quota-r");
    let now = t0();
    let short = now + Duration::minutes(1);
    r.leases
        .register_issued(&issued("qr-old", short, now))
        .unwrap();
    let later = now + Duration::hours(1);
    let far = now + Duration::days(1);
    r.leases
        .register_issued(&issued("qr-1", far, later))
        .unwrap();
    r.leases
        .register_issued(&issued("qr-2", far, later))
        .unwrap();
    over(
        name,
        r.leases.renew(&id("qr-old"), far, later),
        "quota-r",
        QuotaKind::LiveLeases,
        2,
    );
    assert!(
        !r.leases.is_active(&id("qr-old"), later).unwrap(),
        "{name}: the refused renewal changed nothing"
    );
    // A live lease renewed: no new place, at the cap.
    r.leases
        .renew(&id("qr-1"), far + Duration::hours(1), later)
        .unwrap();
    // A place freed: the revival is taken.
    r.leases.revoke(&id("qr-2"), "r", later).unwrap();
    r.leases.renew(&id("qr-old"), far, later).unwrap();
    assert!(r.leases.is_active(&id("qr-old"), later).unwrap(), "{name}");
}

/// Pending approvals: counted from the rows at the approval's `created_at`, as the per-run cap
/// counts them (pending, unexpired, of a hop whose lease is known and not revoked). A repeated
/// gated call joins its pending approval and is never refused; a decision, an expiry and a
/// revocation of the hop free a place; the default tenant has no quota.
pub fn pending_approvals_are_counted_from_the_rows(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[("quota-p", TenantQuota::new(None, Some(2)))],
        TenantQuota::new(None, Some(1)),
    );
    let p = db.in_tenant("quota-p");
    let now = t0();
    let far = now + Duration::days(1);
    run(&p, "qp-r1", far);
    run(&p, "qp-r2", far);
    let (a1, fresh) = p
        .leases
        .create_approval(&approval(1, "qp-r1", "c1", now))
        .unwrap();
    assert!(fresh, "{name}");
    p.leases
        .create_approval(&approval(2, "qp-r2", "c2", now))
        .unwrap();
    over(
        name,
        p.leases.create_approval(&approval(3, "qp-r1", "c3", now)),
        "quota-p",
        QuotaKind::PendingApprovals,
        2,
    );
    assert!(
        p.leases
            .approval(&approval(3, "qp-r1", "c3", now).id)
            .unwrap()
            .is_none(),
        "{name}: nothing written"
    );
    // The same call again joins its approval, at the cap.
    let (joined, fresh) = p
        .leases
        .create_approval(&approval(4, "qp-r1", "c1", now))
        .unwrap();
    assert!(!fresh, "{name}");
    assert_eq!(joined.id, a1.id, "{name}");
    // A decision frees a place.
    let approver = Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    };
    p.leases
        .decide_approval(&a1.id, true, &approver, now)
        .unwrap();
    p.leases
        .create_approval(&approval(5, "qp-r1", "c5", now))
        .unwrap();
    // A revocation of the hop frees its approvals' places.
    p.leases.revoke(&id("qp-r2"), "r", now).unwrap();
    p.leases
        .create_approval(&approval(6, "qp-r1", "c6", now))
        .unwrap();
    over(
        name,
        p.leases.create_approval(&approval(7, "qp-r1", "c7", now)),
        "quota-p",
        QuotaKind::PendingApprovals,
        2,
    );
    // An expiry frees every place: an hour on, both pending approvals are over.
    let later = now + Duration::hours(1);
    p.leases
        .create_approval(&approval(8, "qp-r1", "c8", later))
        .unwrap();
    p.leases
        .create_approval(&approval(9, "qp-r1", "c9", later))
        .unwrap();

    // Another tenant: the cap of every other tenant.
    let o = db.in_tenant("quota-o");
    run(&o, "qo-r", far);
    o.leases
        .create_approval(&approval(20, "qo-r", "c1", now))
        .unwrap();
    over(
        name,
        o.leases.create_approval(&approval(21, "qo-r", "c2", now)),
        "quota-o",
        QuotaKind::PendingApprovals,
        1,
    );
    // The default tenant: none.
    let d = db.in_default();
    run(&d, "qd-r", far);
    for n in 30..34 {
        d.leases
            .create_approval(&approval(n, "qd-r", &format!("c{n}"), now))
            .unwrap();
    }
}

/// A unit of changes and records keeps the quota as the store does: its issue past the cap is
/// refused with nothing written, and the unit goes on.
pub fn a_unit_keeps_the_quota(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[("quota-u", TenantQuota::new(Some(1), None))],
        TenantQuota::none(),
    );
    let u = db.in_tenant("quota-u");
    let now = t0();
    let far = now + Duration::days(1);
    u.leases.register_issued(&issued("qu-1", far, now)).unwrap();
    let unit = u.recorded.begin_change();
    over(
        name,
        unit.register_issued(&issued("qu-2", far, now)),
        "quota-u",
        QuotaKind::LiveLeases,
        1,
    );
    unit.commit_with(vec![crate::common::record(1)], Default::default())
        .unwrap();
    assert_eq!(
        u.leases.check_all(&[&id("qu-2")], now).unwrap().unknown,
        vec![id("qu-2")],
        "{name}: nothing written"
    );
}

/// Issues and approvals of one tenant start together, through two handles where the backend
/// has them: however they interleave, exactly as many as the cap are taken, and the others
/// are refused.
pub fn concurrent_writes_keep_the_cap(f: &dyn Factory) {
    const CAP: u64 = 3;
    const WRITERS: usize = 8;
    let name = f.name();
    let a = f.open();
    let b = other_handle(f, &a);
    let now = t0();
    let far = now + Duration::days(1);
    for round in 0..6 {
        let who = format!("quota-race-{round}");
        for db in [&a, &b] {
            serve(
                db,
                &[(who.as_str(), TenantQuota::new(Some(CAP), Some(CAP)))],
                TenantQuota::none(),
            );
        }
        let (ta, tb) = (a.in_tenant(&who), b.in_tenant(&who));
        // The runs of the approvals, one each, so that the per-run cap is not what refuses.
        for w in 0..WRITERS {
            run(&ta, &format!("qx-{round}-run-{w}"), far);
        }
        let barrier = Arc::new(Barrier::new(WRITERS));
        let approvals: Vec<Result<bool, AuditError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..WRITERS)
                .map(|w| {
                    let (barrier, t) = (&barrier, if w % 2 == 0 { &ta } else { &tb });
                    scope.spawn(move || {
                        let run = format!("qx-{round}-run-{w}");
                        let n = round * 100 + w;
                        barrier.wait();
                        t.leases
                            .create_approval(&approval(n, &run, &format!("c{w}"), now))
                            .map(|(_, fresh)| fresh)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let taken = approvals.iter().filter(|r| matches!(r, Ok(true))).count();
        assert_eq!(taken as u64, CAP, "{name}: {approvals:?}");
        for r in approvals.iter().filter(|r| r.is_err()) {
            assert!(
                matches!(
                    r,
                    Err(AuditError::TenantQuotaExceeded {
                        quota: QuotaKind::PendingApprovals,
                        ..
                    })
                ),
                "{name}: {r:?}"
            );
        }
        // The leases: the runs and their hops hold places already, so a cap of those and CAP
        // more.
        let cap = 2 * WRITERS as u64 + CAP;
        for db in [&a, &b] {
            serve(
                db,
                &[(who.as_str(), TenantQuota::new(Some(cap), None))],
                TenantQuota::none(),
            );
        }
        let barrier = Arc::new(Barrier::new(WRITERS));
        let issues: Vec<Result<(), AuditError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..WRITERS)
                .map(|w| {
                    let (barrier, t) = (&barrier, if w % 2 == 0 { &ta } else { &tb });
                    scope.spawn(move || {
                        let lease = format!("qx-{round}-lease-{w}");
                        barrier.wait();
                        t.leases.register_issued(&issued(&lease, far, now))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let taken = issues.iter().filter(|r| r.is_ok()).count();
        assert_eq!(taken as u64, CAP, "{name}: {issues:?}");
        for r in issues.iter().filter(|r| r.is_err()) {
            assert!(
                matches!(
                    r,
                    Err(AuditError::TenantQuotaExceeded {
                        quota: QuotaKind::LiveLeases,
                        ..
                    })
                ),
                "{name}: {r:?}"
            );
        }
        let ids: Vec<LeaseId> = (0..WRITERS)
            .map(|w| id(&format!("qx-{round}-lease-{w}")))
            .collect();
        let refs: Vec<&LeaseId> = ids.iter().collect();
        for t in [&ta, &tb] {
            let status = t.leases.check_all(&refs, now).unwrap();
            assert_eq!(
                status.unknown.len(),
                WRITERS - CAP as usize,
                "{name}: the refused issues wrote nothing: {status:?}"
            );
        }
        // Renewals that make expired leases live again: room for CAP more.
        let old: Vec<LeaseId> = (0..WRITERS)
            .map(|w| id(&format!("qx-{round}-old-{w}")))
            .collect();
        for lease in &old {
            ta.leases
                .register(lease, None, now - Duration::hours(1))
                .unwrap();
        }
        for db in [&a, &b] {
            serve(
                db,
                &[(who.as_str(), TenantQuota::new(Some(cap + CAP), None))],
                TenantQuota::none(),
            );
        }
        let barrier = Arc::new(Barrier::new(WRITERS));
        let renewals: Vec<Result<(), AuditError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = old
                .iter()
                .enumerate()
                .map(|(w, lease)| {
                    let (barrier, t) = (&barrier, if w % 2 == 0 { &ta } else { &tb });
                    scope.spawn(move || {
                        barrier.wait();
                        t.leases.renew(lease, far, now)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let taken = renewals.iter().filter(|r| r.is_ok()).count();
        assert_eq!(taken as u64, CAP, "{name}: {renewals:?}");
        for r in renewals.iter().filter(|r| r.is_err()) {
            assert!(
                matches!(
                    r,
                    Err(AuditError::TenantQuotaExceeded {
                        quota: QuotaKind::LiveLeases,
                        ..
                    })
                ),
                "{name}: {r:?}"
            );
        }
        let live = old
            .iter()
            .filter(|l| ta.leases.is_active(l, now).unwrap())
            .count();
        assert_eq!(
            live as u64, CAP,
            "{name}: the refused renewals changed nothing"
        );
    }
}

/// The check before a write (`LeaseRegistryIn::check_quota`) reads the count the write takes,
/// and writes nothing: room under the cap, the refusal at the cap (live leases and pending
/// approvals alike), room again once a place is freed; never a refusal for a tenant with no
/// cap, nor for the default tenant.
pub fn the_check_before_a_write_reads_the_same_count(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    serve(
        &db,
        &[("quota-check", TenantQuota::new(Some(3), Some(1)))],
        TenantQuota::none(),
    );
    let now = t0();
    let far = now + Duration::days(1);
    let who = tenant("quota-check");
    let c = db.in_tenant("quota-check");
    let check = |kind| LeaseRegistryIn::check_quota(&*db.raw, &who, kind, now);
    check(QuotaKind::LiveLeases).unwrap();
    check(QuotaKind::PendingApprovals).unwrap();
    // The run and its hop hold two places; an issue takes the third.
    run(&c, "qc-run", far);
    check(QuotaKind::LiveLeases).unwrap();
    c.leases.register_issued(&issued("qc-1", far, now)).unwrap();
    over(
        name,
        check(QuotaKind::LiveLeases),
        "quota-check",
        QuotaKind::LiveLeases,
        3,
    );
    c.leases
        .create_approval(&approval(1, "qc-run", "c1", now))
        .unwrap();
    over(
        name,
        check(QuotaKind::PendingApprovals),
        "quota-check",
        QuotaKind::PendingApprovals,
        1,
    );
    // Reading changed nothing: the count is what the write sees.
    over(
        name,
        c.leases.register_issued(&issued("qc-2", far, now)),
        "quota-check",
        QuotaKind::LiveLeases,
        3,
    );
    // A place freed is room again.
    c.leases.revoke(&id("qc-1"), "r", now).unwrap();
    check(QuotaKind::LiveLeases).unwrap();
    // No cap, and the default tenant: no refusal, whatever they hold.
    serve(&db, &[], TenantQuota::none());
    check(QuotaKind::PendingApprovals).unwrap();
    let d = TenantId::default_tenant();
    LeaseRegistryIn::check_quota(&*db.raw, &d, QuotaKind::LiveLeases, now).unwrap();
}
