//! Change units on Postgres (plan PR 7b-2c): each store change the server records commits in
//! one transaction with its audit records, or neither does. For every pair the server writes
//! (a renewal, an issuance with its hop limits, an approval's decision, creation and take, a
//! charge and a refund, labels, a revocation by id and by selector), the unit is made to fail
//! between the change and its records, in each of the ways a node meets: its term ends (the
//! lease lost, the admission withdrawn), its connection is cut, the server refuses the commit,
//! or the connection goes before the `COMMIT` is sent. After each, a fresh read finds the
//! store as it was and no new entry in the log. A last run with no fault shows the change and
//! its record both land, so that the reads would see them. No test sleeps: each fault is a
//! hook armed on the unit.

use attenuo_audit::postgres::CommitFault;
use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditError, AuditSink,
    ChainOptions, ChangeUnit, Fence, FenceScope, Holder, HopLimit, IssuedLease, LeaseRegistry,
    LeaseSelector, LeaseTree, PostgresAudit, PostgresLeaseStore, RecordedChanges, RunLabel,
    RunLimits, RunState,
};
use attenuo_core::{Charge, LeaseId, LimitKind, Limits};
use serde_json::json;
use time::Duration;

use crate::audit::{log, setup};
use crate::common::{chain, record, t0};
use crate::Schema;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

pub(crate) fn approval(n: u32) -> Approval {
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

pub(crate) fn approver() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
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
        max: 10,
        usage: false,
    }]
}

/// One way a unit fails between its change and its records.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The node's term ends while the unit runs (its lease lost: the leadership loop
    /// withdraws the admission), so the check before the commit refuses.
    TermEnds,
    /// The unit's connection is cut before its records go in.
    ConnectionCut,
    /// The server refuses the commit.
    ServerRefused,
    /// The connection goes before the `COMMIT` is sent; the lookup after it answers.
    LostBeforeCommit,
}

const FAULTS: [Fault; 4] = [
    Fault::TermEnds,
    Fault::ConnectionCut,
    Fault::ServerRefused,
    Fault::LostBeforeCommit,
];

/// A pair the server writes: what is there before (`prepare`), the change (`change`, the
/// unit's steps before its records), the steps after the records (`after`, labels), and a
/// read of everything the change touches (`observe`).
struct Pair {
    name: &'static str,
    prepare: fn(&PostgresLeaseStore),
    change: fn(&dyn ChangeUnit) -> Result<(), AuditError>,
    after: fn(&dyn ChangeUnit) -> Result<(), AuditError>,
    observe: fn(&PostgresLeaseStore) -> String,
}

fn none(_: &dyn ChangeUnit) -> Result<(), AuditError> {
    Ok(())
}

fn leases(s: &PostgresLeaseStore) {
    let exp = t0() + Duration::hours(1);
    s.register(&id("l1"), None, exp).unwrap();
    s.register(&id("l2"), Some(&id("l1")), exp).unwrap();
}

fn lease_rows(s: &PostgresLeaseStore) -> String {
    format!(
        "{:?} {:?}",
        LeaseTree::get(s, &id("l1")).unwrap(),
        LeaseTree::get(s, &id("l2")).unwrap()
    )
}

fn approvals_and_leases(s: &PostgresLeaseStore) {
    leases(s);
    s.create_approval(&approval(1)).unwrap();
}

fn approval_row(s: &PostgresLeaseStore) -> String {
    format!("{:?}", s.approval(&approval(1).id).unwrap())
}

fn pairs() -> Vec<Pair> {
    vec![
        Pair {
            name: "renewal",
            prepare: leases,
            change: |u| u.renew(&id("l1"), t0() + Duration::hours(2), t0()),
            after: none,
            observe: lease_rows,
        },
        Pair {
            name: "issuance",
            prepare: |_| {},
            change: |u| {
                u.register_issued(&IssuedLease::new(
                    id("n1"),
                    None,
                    t0() + Duration::hours(1),
                    "binding-n1",
                    "https://idp.example",
                    "alice",
                ))?;
                u.record_hop_limits(
                    &id("n1"),
                    &[HopLimit {
                        cap: 0,
                        server: "github".into(),
                        tool: "create_issue".into(),
                        limits: Limits::default().with_calls(3),
                    }],
                )
            },
            after: none,
            observe: |s| {
                format!(
                    "{:?} {:?} {:?}",
                    LeaseTree::get(s, &id("n1")).unwrap(),
                    s.hop_limits(&id("n1")).unwrap(),
                    s.binding(&id("n1")).unwrap()
                )
            },
        },
        Pair {
            name: "approval decision",
            prepare: approvals_and_leases,
            change: |u| {
                u.decide_approval(&approval(1).id, true, &approver(), t0())
                    .map(drop)
            },
            after: none,
            observe: approval_row,
        },
        Pair {
            name: "approval creation",
            prepare: leases,
            change: |u| u.create_approval(&approval(1)).map(drop),
            after: none,
            observe: approval_row,
        },
        Pair {
            name: "approval take",
            prepare: |s| {
                approvals_and_leases(s);
                s.decide_approval(&approval(1).id, true, &approver(), t0())
                    .unwrap();
            },
            change: |u| {
                let a = approval(1);
                u.take_approval(
                    &a.chain_id,
                    &a.lease,
                    &a.call_hash,
                    Holder::NONE,
                    "d-take",
                    t0(),
                )
                .map(drop)
            },
            after: none,
            observe: approval_row,
        },
        Pair {
            name: "charge",
            prepare: leases,
            change: |u| {
                u.charge_windowed("d-charge", &calls("l2"), &[], t0(), false)
                    .map(drop)
            },
            after: none,
            observe: |s| format!("{:?}", s.budget_used(&calls("l2")).unwrap()),
        },
        Pair {
            name: "refund",
            prepare: |s| {
                leases(s);
                s.charge("d-charge", &calls("l2"), t0()).unwrap();
            },
            change: |u| u.refund("d-charge", t0()).map(drop),
            after: none,
            observe: |s| format!("{:?}", s.budget_used(&calls("l2")).unwrap()),
        },
        Pair {
            name: "labels",
            prepare: leases,
            change: |u| u.hold_run(&id("l1")),
            after: |u| {
                u.add_label(
                    &id("l1"),
                    &RunLabel {
                        source: "github/read_issue".into(),
                        decision_id: "d-label".into(),
                        seq: 1,
                        at: t0(),
                        left_out: false,
                    },
                )
            },
            observe: |s| format!("{:?}", s.labels(&id("l1")).unwrap()),
        },
        Pair {
            name: "admin revoke",
            prepare: leases,
            change: |u| u.revoke(&id("l2"), "test", t0()).map(drop),
            after: none,
            observe: lease_rows,
        },
        Pair {
            name: "revoke by selector",
            prepare: leases,
            change: |u| {
                u.revoke_selected(&LeaseSelector::Chain(id("l1")), "test", t0())
                    .map(drop)
            },
            after: none,
            observe: lease_rows,
        },
    ]
}

/// Admit the schema's fence to serve `term` at epoch 1 (the server's takeover, in short).
fn admit(fence: &Fence, term: u64) {
    assert!(fence.begin_takeover(1, term, 1));
    assert!(fence.open_background(1, term, 1));
    assert!(fence.admit(1, term, 1));
}

/// The seq of the log's newest entry, 0 when empty.
fn head_seq(log: &PostgresAudit) -> u64 {
    log.head().unwrap().map_or(0, |e| e.seq)
}

/// Arm `fault` on `log`; for a cut connection, the hook ends every backend that holds a lock
/// in the test's schema (only the unit's open transaction does at that point).
fn arm(schema: &Schema, log: &PostgresAudit, fault: Fault) {
    match fault {
        Fault::TermEnds => {
            let fence = schema.fence.clone();
            log.before_next_unit_chain(move || fence.withdraw());
        }
        Fault::ConnectionCut => {
            let config = schema.config.clone();
            log.before_next_unit_chain(move || {
                let admin =
                    PostgresLeaseStore::open(&config, &Fence::new()).expect("an admin handle");
                let ended = admin
                    .with_raw_tx(|tx| {
                        tx.value_i64(&format!(
                            "SELECT count(pg_terminate_backend(p.pid))::bigint FROM \
                             (SELECT DISTINCT l.pid FROM pg_locks l \
                             JOIN pg_class c ON c.oid = l.relation \
                             JOIN pg_namespace n ON n.oid = c.relnamespace \
                             WHERE n.nspname = '{}' AND l.pid <> pg_backend_pid()) p",
                            config.schema
                        ))
                    })
                    .expect("end the unit's backend");
                assert_eq!(ended, 1, "one backend holds the schema's locks");
            });
        }
        Fault::ServerRefused => log.fail_next_commit(CommitFault::ServerRefused, true),
        Fault::LostBeforeCommit => log.fail_next_commit(CommitFault::LostBeforeCommit, true),
    }
}

/// Run `pair` as one unit with record `n`. A unit whose commit was lost before it was sent
/// cannot know it did not commit: it answers that the outcome is unknown and that the change
/// may be applied (the documented "a 503 can hide an effect" case); every other failure
/// answers that nothing was applied.
fn run_unit(
    log: &PostgresAudit,
    pair: &Pair,
    n: usize,
    fault: Option<Fault>,
) -> Result<(), AuditError> {
    let unit = log.begin_change();
    (pair.change)(&*unit)?;
    unit.chain(vec![record(n)], ChainOptions::default())?;
    (pair.after)(&*unit)?;
    unit.commit().map_err(|f| {
        if matches!(fault, Some(Fault::LostBeforeCommit)) {
            assert!(f.applied, "{}: {}", pair.name, f.error);
            assert!(
                matches!(f.error, AuditError::OutcomeUnknown { found: false }),
                "{}: {}",
                pair.name,
                f.error
            );
        } else {
            assert!(!f.applied, "{}: {}", pair.name, f.error);
        }
        f.error
    })
}

/// Every pair, failed in each way between its change and its records, leaves neither; with
/// no fault both land.
#[test]
fn a_change_and_its_records_commit_together_or_not_at_all() {
    for pair in pairs() {
        let Some(schema) = setup("a_change_and_its_records_commit_together_or_not_at_all") else {
            return;
        };
        let log = log(&schema);
        let fence = &schema.fence;
        fence.require_admission();
        let mut term = 10;
        admit(fence, term);
        let scope = |term| FenceScope::Term { term, epoch: 1 };
        scope(term).run(|| {
            (pair.prepare)(&schema.admin);
            log.append(record(0)).unwrap();
        });
        let (before, seq) = scope(term).run(|| ((pair.observe)(&schema.admin), head_seq(&log)));
        for (i, fault) in FAULTS.into_iter().enumerate() {
            arm(&schema, &log, fault);
            let r = scope(term).run(|| run_unit(&log, &pair, 10 + i, Some(fault)));
            assert!(r.is_err(), "{} under {fault:?}: {r:?}", pair.name);
            if matches!(fault, Fault::TermEnds) {
                term += 1;
                admit(fence, term);
            }
            let (after, now) = scope(term).run(|| ((pair.observe)(&schema.admin), head_seq(&log)));
            assert_eq!(
                after, before,
                "{} under {fault:?}: the change stayed",
                pair.name
            );
            assert_eq!(now, seq, "{} under {fault:?}: a record stayed", pair.name);
        }
        // No fault: both land.
        scope(term).run(|| run_unit(&log, &pair, 99, None)).unwrap();
        let (after, now) = scope(term).run(|| ((pair.observe)(&schema.admin), head_seq(&log)));
        assert_ne!(after, before, "{}: the change is not seen", pair.name);
        assert_eq!(now, seq + 1, "{}: the record is not in the log", pair.name);
        scope(term).run(|| log.verify_chain()).unwrap();
    }
}

/// A decision's unit begins its transaction at its first write, not at the approval read
/// before the policy runs: a call with no granted approval reads in a snapshot of its own,
/// so while its policy runs the unit holds no lock (not the epoch's share lock a takeover
/// waits for, nor a row lock) and no connection. A call that takes an approval holds its
/// transaction from the take to its commit or end.
#[test]
fn a_unit_that_takes_no_approval_holds_no_lock_before_its_first_write() {
    let Some(schema) = setup("a_unit_that_takes_no_approval_holds_no_lock_before_its_first_write")
    else {
        return;
    };
    let log = log(&schema);
    approvals_and_leases(&schema.admin);
    // The backends, other than the reader's own, that hold a lock in the test's schema.
    let holders = || {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT count(DISTINCT l.pid)::bigint FROM pg_locks l \
                     JOIN pg_class c ON c.oid = l.relation \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE n.nspname = '{}' AND l.pid <> pg_backend_pid()",
                    schema.config.schema
                ))
            })
            .unwrap()
    };
    let take = |unit: &dyn ChangeUnit| {
        let a = approval(1);
        unit.take_approval(
            &a.chain_id,
            &a.lease,
            &a.call_hash,
            Holder::NONE,
            "d-take",
            t0(),
        )
        .unwrap()
    };
    // Pending, not granted: nothing to take, and nothing held after the read.
    let unit = log.begin_change();
    assert!(matches!(take(&*unit), attenuo_audit::ApprovalTake::Nothing));
    assert_eq!(holders(), 0, "a unit with no write holds a lock");
    drop(unit.abandon(AuditError::Storage("given up".into())));
    // Granted: the take opens the transaction, which holds its locks until the unit ends.
    schema
        .admin
        .decide_approval(&approval(1).id, true, &approver(), t0())
        .unwrap();
    let unit = log.begin_change();
    assert!(!matches!(
        take(&*unit),
        attenuo_audit::ApprovalTake::Nothing
    ));
    assert_eq!(holders(), 1);
    drop(unit.abandon(AuditError::Storage("given up".into())));
    assert_eq!(holders(), 0);
}
