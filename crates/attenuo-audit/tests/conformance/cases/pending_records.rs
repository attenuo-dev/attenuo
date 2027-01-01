//! Plan item 12: pending records, Postgres only (ADR-0037 section 5).
//!
//! A revocation, a refund and a grant write their record in their own transaction, pending;
//! it reaches the chain before the next batch, in id order, or by the drain timer with no
//! traffic. At the bound of unsigned entries a refund and a grant are refused and change
//! nothing, a revocation still applies, and a pending record whose revocation revoked a lease
//! (slack-eligible) passes a pending record that is not.

use attenuo_audit::{
    ordinary_tail_limit, Approval, ApprovalMethod, ApprovalState, Approver, AuditError,
    LeaseSelector,
};
use attenuo_core::{Charge, LeaseId, LimitKind};
use serde_json::json;
use time::Duration;

use crate::cases::signed_log::{checkpoint_seqs, fill, fill_signed, head, signed};
use crate::common::{chain, record, t0, wait_for};
use crate::factory::{Factory, Leases};
use crate::support::revocation;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn calls(lease: &str) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 5,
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

fn user() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

fn setup(leases: &dyn Leases) {
    let exp = t0() + Duration::hours(1);
    leases.register(&id("l1"), None, exp).unwrap();
    leases.register(&id("l2"), Some(&id("l1")), exp).unwrap();
    for root in ["r1", "r2", "r3", "r4", "r5"] {
        leases.register(&id(root), None, exp).unwrap();
    }
}

fn refused_at_the_bound<T: std::fmt::Debug>(r: &Result<T, AuditError>) -> bool {
    matches!(r, Err(AuditError::Signer(e)) if e.kind == attenuo_token::SignerErrorKind::Unavailable)
}

pub fn drained_and_refused_at_the_bound(f: &dyn Factory) {
    let name = f.name();
    let (switch, _, db) = signed(f, 4);
    let log = db.audit();
    let pending = db.pending();
    let leases = &*db.leases;
    setup(leases);
    let wait = std::time::Duration::from_secs(10);

    // Two revocations, each with its record pending, then an append: the pending records are
    // chained first, in the order they were written (by the append, or by the drain timer
    // before it).
    let a = pending
        .revoke_recorded(&id("r1"), "test", t0(), &|n| {
            assert_eq!(n, 1);
            revocation(100)
        })
        .unwrap();
    assert_eq!(a.value, 1, "{name}");
    let b = pending
        .revoke_recorded(&id("r2"), "test", t0(), &|_| revocation(101))
        .unwrap();
    let s = pending
        .revoke_selected_recorded(&LeaseSelector::Chain(id("r5")), "test", t0(), &|r| {
            assert_eq!(r.revoked, vec![id("r5")]);
            revocation(109)
        })
        .unwrap();
    assert_eq!(s.value.revoked, vec![id("r5")], "{name}");
    assert!(!leases.is_active(&id("r1"), t0()).unwrap(), "{name}");
    assert!(!leases.is_active(&id("r5"), t0()).unwrap(), "{name}");
    let appended = log.append(record(0)).unwrap();
    let ea = log
        .entry_by_record_id(&a.record_id)
        .unwrap()
        .expect("drained");
    let eb = log
        .entry_by_record_id(&b.record_id)
        .unwrap()
        .expect("drained");
    let es = log
        .entry_by_record_id(&s.record_id)
        .unwrap()
        .expect("drained");
    assert!(
        ea.seq < eb.seq && eb.seq < es.seq && es.seq < appended.seq,
        "{name}"
    );
    assert_eq!(pending.pending_records().unwrap(), 0, "{name}");

    // With no append, the drain timer chains a pending record.
    let c = pending
        .revoke_recorded(&id("r3"), "test", t0(), &|_| revocation(102))
        .unwrap();
    wait_for("the drain timer", wait, || {
        log.entry_by_record_id(&c.record_id).unwrap().is_some()
    });
    assert_eq!(head(log), 5);
    // `wait_recorded` answers the entry once it is in the chain.
    assert_eq!(
        pending
            .wait_recorded(&c.record_id, wait)
            .unwrap()
            .unwrap()
            .seq,
        5,
        "{name}"
    );
    log.settle_checkpoints().unwrap();
    let last = *checkpoint_seqs(log)
        .last()
        .expect("the boundary at 4 is signed");

    // The signer goes down; ordinary records fill the log to its bound of unsigned entries.
    leases.charge("d1", &calls("l1"), t0()).unwrap();
    leases.create_approval(&approval(1)).unwrap();
    switch.set_down(true);
    let bound = ordinary_tail_limit(4);
    let filled = usize::try_from(last + bound - 1 - head(log)).unwrap();
    fill(&*db.log, 1, 1 + filled);
    assert_eq!(head(log), last + bound - 1, "{name}");
    // A refund and a grant are refused and change nothing.
    let r = pending.refund_recorded("d1", t0(), &|_| revocation(103));
    assert!(refused_at_the_bound(&r), "{name}: {r:?}");
    assert_eq!(leases.budget_used(&calls("l1")).unwrap(), vec![1], "{name}");
    let g = pending.grant_approval_recorded(&approval(1).id, &user(), t0(), &|_| revocation(104));
    assert!(refused_at_the_bound(&g), "{name}: {g:?}");
    assert_eq!(
        leases.approval(&approval(1).id).unwrap().unwrap().state,
        ApprovalState::Pending,
        "{name}"
    );
    assert_eq!(pending.pending_records().unwrap(), 0, "{name}");
    // A revocation still applies. One that revoked nothing is not slack-eligible: its record
    // waits; one that revoked a lease passes it.
    let stuck = pending
        .revoke_recorded(&id("r1"), "again", t0(), &|n| {
            assert_eq!(n, 0);
            revocation(105)
        })
        .unwrap();
    let slack = pending
        .revoke_recorded(&id("r4"), "test", t0(), &|_| revocation(106))
        .unwrap();
    assert!(!leases.is_active(&id("r4"), t0()).unwrap(), "{name}");
    let e = pending
        .wait_recorded(&slack.record_id, wait)
        .unwrap()
        .expect("the slack record passes");
    assert_eq!(e.seq, last + bound, "{name}");
    assert_eq!(log.entry_by_record_id(&stuck.record_id).unwrap(), None);
    assert_eq!(pending.pending_records().unwrap(), 1, "{name}");
    // Ordinary appends are refused at the bound, and leave the pending record where it is.
    assert!(matches!(log.append(record(50)), Err(AuditError::Signer(_))));

    // The signer is back: the next append chains the pending record first, then its own.
    switch.set_down(false);
    log.settle_checkpoints().unwrap();
    let after = log.append(record(51)).unwrap();
    let es = log.entry_by_record_id(&stuck.record_id).unwrap().unwrap();
    assert_eq!(
        (es.seq, after.seq),
        (last + bound + 1, last + bound + 2),
        "{name}"
    );
    assert_eq!(pending.pending_records().unwrap(), 0, "{name}");
    // The refund and the grant go through now, each with its record.
    fill_signed(log, 52, 53);
    let r = pending
        .refund_recorded("d1", t0(), &|n| {
            assert_eq!(n, 1);
            revocation(107)
        })
        .unwrap();
    assert_eq!(leases.budget_used(&calls("l1")).unwrap(), vec![0], "{name}");
    assert!(pending.wait_recorded(&r.record_id, wait).unwrap().is_some());
    let g = pending
        .grant_approval_recorded(&approval(1).id, &user(), t0(), &|_| revocation(108))
        .unwrap();
    assert_eq!(g.value.state, ApprovalState::Granted, "{name}");
    assert!(pending.wait_recorded(&g.record_id, wait).unwrap().is_some());
    assert!(log.verify_chain().unwrap().ok, "{name}");
}
