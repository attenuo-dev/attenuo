//! Recorded changes (ADR-0037 section 5, plan PR 7b-2c): a store change and its records,
//! through one unit ([`RecordedChanges`]).
//!
//! On every backend each write of a unit answers as the lease-store method it mirrors, and
//! the records it is handed take their place in the chain, after the change. On an atomic
//! backend (Postgres) the change and its records commit together: a unit given up or dropped
//! leaves neither, a second handle sees neither before the commit, a write that fails or is
//! refused inside the unit changes nothing and the unit goes on, and records the log cannot
//! take (at its bound, the signer down) leave nothing of the unit.

use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalTake, Approver, AuditEntry, AuditError,
    ChainOptions, ChargeOutcome, Holder, HopLimit, IssuedLease, LeaseSelector, RecordedChanges,
    RunLabel,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::{Charge, DecisionRecord, LeaseId, LimitKind, Limits};
use serde_json::json;
use time::Duration;

use crate::cases::signed_log::{fill_signed, head, signed};
use crate::common::{chain, record, t0};
use crate::factory::{Cap, Factory, Leases};
use crate::support::revocation;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn issued(lease: &str, parent: Option<&str>) -> IssuedLease {
    IssuedLease::new(
        id(lease),
        parent.map(id),
        t0() + Duration::hours(1),
        format!("binding-{lease}"),
        "https://idp.example",
        "alice",
    )
}

fn calls(lease: &str, max: u64) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }]
}

fn approval(n: u32) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("l1"),
        lease: id("l2"),
        call_hash: format!("h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![],
        untrusted_args: vec![],
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", ("l1", "l2")),
        created_at: t0(),
        expires_at: t0() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn approver() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

fn hop_limits() -> Vec<HopLimit> {
    vec![HopLimit {
        cap: 0,
        server: "github".into(),
        tool: "create_issue".into(),
        limits: Limits::default().with_calls(3),
    }]
}

fn setup(leases: &dyn Leases) {
    let exp = t0() + Duration::hours(1);
    leases.register(&id("l1"), None, exp).unwrap();
    leases.register(&id("l2"), Some(&id("l1")), exp).unwrap();
    for root in ["r1", "r2", "r3"] {
        leases.register(&id(root), None, exp).unwrap();
    }
}

/// The entry of `record` is the newest in the log, with its id.
fn newest_is(log: &dyn attenuo_audit::AuditSink, entries: &[AuditEntry], record_id: uuid::Uuid) {
    let head = log.head().unwrap().expect("an entry");
    assert_eq!(entries.last().map(|e| e.seq), Some(head.seq));
    assert_eq!(head.record.id, record_id);
}

/// Commit `record` with the writes `f` makes on a new unit; the entries.
fn commit_one(
    recorded: &dyn RecordedChanges,
    record: DecisionRecord,
    f: impl FnOnce(&dyn attenuo_audit::ChangeUnit),
) -> Vec<AuditEntry> {
    let unit = recorded.begin_change();
    f(&*unit);
    unit.commit_with(vec![record], ChainOptions::default())
        .unwrap()
}

/// Every write of a unit answers as the method it mirrors, and its record is chained after it.
pub fn commit_with_their_records(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let leases = &*db.leases;
    let recorded = &*db.recorded;
    let log = &*db.log;
    setup(leases);
    assert_eq!(recorded.atomic(), f.has(Cap::AtomicRecords), "{name}");
    assert_eq!(
        recorded.as_pending().is_some(),
        f.has(Cap::PendingRecords),
        "{name}"
    );
    let mut n = 0;
    let mut next = || {
        n += 1;
        record(n)
    };

    // An issuance and the hop's limits.
    let r = next();
    let rid = r.id;
    let e = commit_one(recorded, r, |u| {
        u.register_issued(&issued("n1", Some("l1"))).unwrap();
        u.record_hop_limits(&id("n1"), &hop_limits()).unwrap();
    });
    newest_is(log, &e, rid);
    assert!(leases.is_active(&id("n1"), t0()).unwrap(), "{name}");
    assert_eq!(
        leases.binding(&id("n1")).unwrap().as_deref(),
        Some("binding-n1")
    );
    assert_eq!(
        leases.hop_limits(&id("n1")).unwrap(),
        Some(hop_limits()),
        "{name}"
    );

    // A renewal.
    let later = t0() + Duration::hours(3);
    let r = next();
    let rid = r.id;
    let e = commit_one(recorded, r, |u| u.renew(&id("n1"), later, t0()).unwrap());
    newest_is(log, &e, rid);
    assert!(
        leases
            .is_active(&id("n1"), t0() + Duration::hours(2))
            .unwrap(),
        "{name}: renewed"
    );

    // An approval: created, granted, taken, given back, taken by id.
    let a = approval(1);
    let r = next();
    let rid = r.id;
    let mut created = None;
    let e = commit_one(recorded, r, |u| {
        created = Some(u.create_approval(&a).unwrap())
    });
    newest_is(log, &e, rid);
    let (stored, new) = created.unwrap();
    assert!(new, "{name}");
    assert_eq!(stored.state, ApprovalState::Pending);
    let r = next();
    let e = commit_one(recorded, r, |u| {
        let d = u.decide_approval(&a.id, true, &approver(), t0()).unwrap();
        assert_eq!(d.state, ApprovalState::Granted);
    });
    assert_eq!(e.len(), 1);
    assert_eq!(
        leases.approval(&a.id).unwrap().unwrap().state,
        ApprovalState::Granted,
        "{name}"
    );
    let r = next();
    commit_one(recorded, r, |u| {
        let t = u
            .take_approval(&id("l1"), &id("l2"), "h1", Holder::default(), "d1", t0())
            .unwrap();
        assert!(matches!(t, ApprovalTake::Consumed(_)), "{name}: {t:?}");
    });
    assert_eq!(
        leases.approval(&a.id).unwrap().unwrap().state,
        ApprovalState::Consumed
    );
    let r = next();
    commit_one(recorded, r, |u| u.restore_approval(&a.id, "d1").unwrap());
    assert_eq!(
        leases.approval(&a.id).unwrap().unwrap().state,
        ApprovalState::Granted,
        "{name}: given back"
    );
    let r = next();
    commit_one(recorded, r, |u| {
        let t = u
            .take_approval_by_id(
                &a.id,
                &id("l1"),
                &id("l2"),
                "h1",
                Holder::default(),
                "d2",
                t0(),
            )
            .unwrap();
        assert!(matches!(t, ApprovalTake::Consumed(_)), "{name}: {t:?}");
    });
    assert_eq!(
        leases
            .approval(&a.id)
            .unwrap()
            .unwrap()
            .consumed_by
            .as_deref(),
        Some("d2")
    );

    // A charge, then its refund.
    let r = next();
    commit_one(recorded, r, |u| {
        let (o, _) = u
            .charge_windowed("c1", &calls("l1", 5), &[], t0(), false)
            .unwrap();
        assert!(matches!(o, ChargeOutcome::Charged { .. }), "{name}: {o:?}");
    });
    assert_eq!(
        leases.budget_used(&calls("l1", 5)).unwrap(),
        vec![1],
        "{name}"
    );
    let r = next();
    commit_one(recorded, r, |u| {
        assert_eq!(u.refund("c1", t0()).unwrap(), 1)
    });
    assert_eq!(
        leases.budget_used(&calls("l1", 5)).unwrap(),
        vec![0],
        "{name}"
    );

    // A run label and its spans name the seq of their own record: chained first, then
    // written, the run held before.
    let unit = recorded.begin_change();
    unit.hold_run(&id("l1")).unwrap();
    let r = next();
    let rid = r.id;
    let e = unit.chain(vec![r], ChainOptions::default()).unwrap();
    let seq = e[0].seq;
    let label = RunLabel {
        source: "github/read_file".into(),
        decision_id: "d-label".into(),
        seq,
        at: t0(),
        left_out: false,
    };
    unit.add_label(&id("l1"), &label).unwrap();
    let span = Fingerprint::of(FingerprintKind::Leaf, "untrusted text");
    unit.add_spans(&id("l1"), seq, std::slice::from_ref(&span))
        .unwrap();
    unit.commit().unwrap();
    newest_is(log, &e, rid);
    assert_eq!(leases.labels(&id("l1")).unwrap(), vec![label], "{name}");
    let hits = leases.find_spans(&id("l1"), &[span]).unwrap();
    assert_eq!(hits.iter().map(|h| h.seq).collect::<Vec<_>>(), vec![seq]);

    // A message's spans go through the unit too, under the seq of their own record.
    let unit = recorded.begin_change();
    unit.hold_run(&id("l1")).unwrap();
    let r = next();
    let e = unit.chain(vec![r], ChainOptions::default()).unwrap();
    let message_seq = e[0].seq;
    let said = Fingerprint::of(FingerprintKind::Leaf, "text an upstream sent on its own");
    assert_eq!(
        unit.add_message_spans(&id("l1"), message_seq, std::slice::from_ref(&said))
            .unwrap(),
        1,
        "{name}"
    );
    unit.commit().unwrap();
    let hits = leases.find_spans(&id("l1"), &[said]).unwrap();
    assert_eq!(
        hits.iter().map(|h| h.seq).collect::<Vec<_>>(),
        vec![message_seq],
        "{name}"
    );
    assert!(matches!(
        recorded.begin_change().hold_run(&id("nope")),
        Err(AuditError::UnknownLease(_)) | Ok(())
    ));

    // Revocations, by id and by selector, with the slack allowed.
    let unit = recorded.begin_change();
    assert_eq!(unit.revoke(&id("r1"), "test", t0()).unwrap(), 1);
    let rec = revocation(1);
    let rid = rec.id;
    let e = unit
        .commit_with(
            vec![rec],
            ChainOptions {
                slack: true,
                synced: false,
            },
        )
        .unwrap();
    newest_is(log, &e, rid);
    assert!(!leases.is_active(&id("r1"), t0()).unwrap(), "{name}");
    let unit = recorded.begin_change();
    let out = unit
        .revoke_selected(&LeaseSelector::Chain(id("r2")), "test", t0())
        .unwrap();
    assert_eq!(out.revoked, vec![id("r2")], "{name}");
    let rec = revocation(2);
    let rid = rec.id;
    let e = unit
        .commit_with(
            vec![rec],
            ChainOptions {
                slack: false,
                synced: true,
            },
        )
        .unwrap();
    newest_is(log, &e, rid);
    assert!(!leases.is_active(&id("r2"), t0()).unwrap(), "{name}");

    // A write that fails changes nothing, and the unit goes on; two records in order.
    let unit = recorded.begin_change();
    assert!(matches!(
        unit.renew(&id("nope"), later, t0()),
        Err(AuditError::UnknownLease(_))
    ));
    assert_eq!(unit.revoke(&id("r3"), "test", t0()).unwrap(), 1);
    let (a, b) = (next(), next());
    let (ida, idb) = (a.id, b.id);
    let e = unit
        .commit_with(vec![a, b], ChainOptions::default())
        .unwrap();
    assert_eq!(e.len(), 2, "{name}");
    assert_eq!((e[0].record.id, e[1].record.id), (ida, idb));
    assert_eq!(e[1].seq, e[0].seq + 1);
    newest_is(log, &e, idb);
    assert!(!leases.is_active(&id("r3"), t0()).unwrap(), "{name}");

    // A unit with nothing in it commits nothing.
    let before = log.head().unwrap().map(|e| e.seq);
    recorded.begin_change().commit().unwrap();
    assert_eq!(log.head().unwrap().map(|e| e.seq), before, "{name}");

    // A unit given up after a write: an atomic backend applied nothing; the others applied
    // the write already, and say so.
    let unit = recorded.begin_change();
    unit.register_issued(&issued("n2", Some("l1"))).unwrap();
    let failed = unit.abandon(AuditError::Storage("given up".into()));
    assert_eq!(failed.applied, !recorded.atomic(), "{name}");
    assert_eq!(
        leases.is_active(&id("n2"), t0()).unwrap(),
        !recorded.atomic(),
        "{name}"
    );
    assert_eq!(log.head().unwrap().map(|e| e.seq), before, "{name}");
}

/// The change and its records commit together, or neither does (Postgres).
pub fn all_or_nothing(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let other = f.open_second(&db);
    let leases = &*db.leases;
    let recorded = &*db.recorded;
    setup(leases);

    // Not seen by another handle before the commit; seen whole after it.
    let unit = recorded.begin_change();
    unit.register_issued(&issued("n1", Some("l1"))).unwrap();
    unit.revoke(&id("r1"), "test", t0()).unwrap();
    assert!(!other.leases.is_active(&id("n1"), t0()).unwrap(), "{name}");
    assert!(other.leases.is_active(&id("r1"), t0()).unwrap(), "{name}");
    let r = record(1);
    let rid = r.id;
    let e = unit.chain(vec![r], ChainOptions::default()).unwrap();
    assert_eq!(other.log.head().unwrap().map(|e| e.seq), None, "{name}");
    unit.commit().unwrap();
    assert!(other.leases.is_active(&id("n1"), t0()).unwrap(), "{name}");
    assert!(!other.leases.is_active(&id("r1"), t0()).unwrap(), "{name}");
    assert_eq!(other.log.head().unwrap().unwrap().record.id, rid);
    assert_eq!(e[0].seq, 1);

    // Dropped, or given up after its records were chained: neither the change nor the record.
    let unit = recorded.begin_change();
    unit.renew(&id("l1"), t0() + Duration::hours(3), t0())
        .unwrap();
    drop(unit);
    let unit = recorded.begin_change();
    unit.revoke(&id("r2"), "test", t0()).unwrap();
    let chained = unit
        .chain(vec![record(2)], ChainOptions::default())
        .unwrap();
    let failed = unit.abandon(AuditError::Storage("given up".into()));
    assert!(!failed.applied, "{name}");
    assert!(
        !leases
            .is_active(&id("l1"), t0() + Duration::hours(2))
            .unwrap(),
        "{name}: renewal dropped"
    );
    assert!(leases.is_active(&id("r2"), t0()).unwrap(), "{name}");
    assert_eq!(db.log.head().unwrap().unwrap().seq, 1, "{name}");
    assert!(
        db.log
            .range(1, 10)
            .unwrap()
            .iter()
            .all(|e| e.record.id != chained[0].record.id),
        "{name}"
    );

    // A charge over its limit is refused inside the unit (its own rollback) and the write
    // before it stays; a second unit's charge still finds the limit as it was.
    let unit = recorded.begin_change();
    unit.revoke(&id("r3"), "test", t0()).unwrap();
    let (o, _) = unit
        .charge_windowed("c1", &calls("l1", 0), &[], t0(), false)
        .unwrap();
    assert!(
        matches!(o, ChargeOutcome::Exhausted { .. }),
        "{name}: {o:?}"
    );
    let (o, _) = unit
        .charge_windowed("c2", &calls("l1", 1), &[], t0(), false)
        .unwrap();
    assert!(matches!(o, ChargeOutcome::Charged { .. }), "{name}: {o:?}");
    unit.commit_with(vec![record(3)], ChainOptions::default())
        .unwrap();
    assert!(!leases.is_active(&id("r3"), t0()).unwrap(), "{name}");
    assert_eq!(leases.budget_used(&calls("l1", 1)).unwrap(), vec![1]);
}

/// Records the log cannot take, at its bound with the signer down, leave nothing of the unit;
/// a slack record of a revocation still gets through (Postgres).
pub fn nothing_at_the_bound(f: &dyn Factory) {
    let name = f.name();
    let (switch, _, db) = signed(f, 4);
    let log = db.audit();
    let leases = &*db.leases;
    let recorded = &*db.recorded;
    setup(leases);
    // Fill the log to its bound with the signer down: the next ordinary record is refused.
    switch.set_down(true);
    let mut i = 1000;
    while log.append(record(i)).is_ok() {
        i += 1;
        assert!(i < 1100, "{name}: the log never reached its bound");
    }
    let at = head(log);
    let unit = recorded.begin_change();
    unit.renew(&id("l1"), t0() + Duration::hours(3), t0())
        .unwrap();
    let err = unit
        .chain(vec![record(100)], ChainOptions::default())
        .expect_err("the log is at its bound");
    assert!(matches!(err, AuditError::Signer(_)), "{name}: {err:?}");
    let failed = unit.abandon(err);
    assert!(!failed.applied, "{name}");
    assert!(
        !leases
            .is_active(&id("l1"), t0() + Duration::hours(2))
            .unwrap(),
        "{name}: no renewal without its record"
    );
    assert_eq!(head(log), at, "{name}");
    // A revocation's record may take the slack: the revocation and its record go in.
    let unit = recorded.begin_change();
    assert_eq!(unit.revoke(&id("r1"), "test", t0()).unwrap(), 1);
    unit.commit_with(
        vec![revocation(100)],
        ChainOptions {
            slack: true,
            synced: false,
        },
    )
    .unwrap();
    assert!(!leases.is_active(&id("r1"), t0()).unwrap(), "{name}");
    assert_eq!(head(log), at + 1, "{name}");
    switch.set_down(false);
    fill_signed(log, 200, 201);
}
