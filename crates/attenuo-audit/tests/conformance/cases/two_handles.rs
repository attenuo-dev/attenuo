//! Plan item 13: concurrency, with two handles on one database where the backend has them
//! (one handle shared by two threads where it does not; see `skips.rs`). Each round starts its
//! threads on a barrier and asserts what must hold whatever the interleaving: one charge of a
//! counter with room for one, one winner of two decisions, one approval for one call, one
//! winner of two takes, one recording of one key, one chain from both. The cross-handle case
//! runs its steps one after the other, so its order is fixed.

use std::sync::{Arc, Barrier};

use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalTake, Approver, AuditError, ChargeOutcome,
    Holder, ReplayOutcome,
};
use attenuo_core::{Charge, LeaseId, LimitKind};
use serde_json::json;
use time::Duration;

use crate::common::{chain, record, t0};
use crate::factory::{Db, Factory};
use crate::harness::other_handle;

const ROUNDS: usize = 20;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// Run `a_side` on handle `a` and `b_side` on handle `b`, released together.
fn race<A: Send, B: Send>(
    a: &Db,
    b: &Db,
    a_side: impl FnOnce(&Db) -> A + Send,
    b_side: impl FnOnce(&Db) -> B + Send,
) -> (A, B) {
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let x = scope.spawn(|| {
            barrier.wait();
            a_side(a)
        });
        let y = scope.spawn(|| {
            barrier.wait();
            b_side(b)
        });
        (x.join().unwrap(), y.join().unwrap())
    })
}

fn calls(lease: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }
}

fn approval(round: usize, n: usize, call_hash: &str) -> Approval {
    let (root, hop) = (format!("r{round}"), format!("h{round}"));
    Approval {
        id: format!("00000000-0000-4000-8000-{:06}{n:06}", round),
        chain_id: id(&root),
        lease: id(&hop),
        call_hash: call_hash.into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{round}-{n}"),
        chain: chain("alice", (&root, &hop)),
        created_at: t0(),
        expires_at: t0() + Duration::minutes(2),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn run_of(db: &Db, round: usize) {
    let exp = t0() + Duration::hours(1);
    let root = id(&format!("r{round}"));
    db.leases.register(&root, None, exp).unwrap();
    db.leases
        .register(&id(&format!("h{round}")), Some(&root), exp)
        .unwrap();
}

fn approver(who: &str) -> Approver {
    Approver {
        subject: who.into(),
        method: ApprovalMethod::AdminToken,
    }
}

/// Two charges of a counter with room for one: one is charged, the other refused naming
/// the counter, and both handles read 1.
pub fn charges_never_pass_the_limit(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..ROUNDS {
        let lease = format!("root{round}");
        let call = [calls(&lease, 1)];
        let (x, y) = race(
            &a,
            &b,
            |db| db.leases.charge(&format!("a{round}"), &call, t0()).unwrap(),
            |db| db.leases.charge(&format!("b{round}"), &call, t0()).unwrap(),
        );
        let refused = ChargeOutcome::Exhausted {
            index: 0,
            used: 1,
            before: 1,
            requested: 1,
        };
        let charged = ChargeOutcome::Charged {
            used_after: vec![1],
        };
        assert!(
            (x == charged && y == refused) || (x == refused && y == charged),
            "round {round}: {x:?} {y:?}"
        );
        for db in [&a, &b] {
            assert_eq!(db.leases.budget_used(&call).unwrap(), [1], "round {round}");
        }
    }
}

/// Two decisions of one approval, a grant and a decline: one wins, the other is refused as
/// not pending, and both handles read the winner's state.
pub fn decides_have_one_winner(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..ROUNDS {
        run_of(&a, round);
        let (made, _) = a.leases.create_approval(&approval(round, 1, "h")).unwrap();
        let (x, y) = race(
            &a,
            &b,
            |db| {
                db.leases
                    .decide_approval(&made.id, true, &approver("alice"), t0())
            },
            |db| {
                db.leases
                    .decide_approval(&made.id, false, &approver("bob"), t0())
            },
        );
        let state = match (&x, &y) {
            (Ok(g), Err(AuditError::ApprovalNotPending { .. })) => g.state,
            (Err(AuditError::ApprovalNotPending { .. }), Ok(d)) => d.state,
            other => panic!("round {round}: {other:?}"),
        };
        for db in [&a, &b] {
            assert_eq!(
                db.leases.approval(&made.id).unwrap().unwrap().state,
                state,
                "round {round}"
            );
        }
    }
}

/// Two gated calls with the same call hash at once: one approval is made, and both get it.
pub fn creates_make_one_approval(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..ROUNDS {
        run_of(&a, round);
        let (x, y) = race(
            &a,
            &b,
            |db| {
                db.leases
                    .create_approval(&approval(round, 1, "same"))
                    .unwrap()
            },
            |db| {
                db.leases
                    .create_approval(&approval(round, 2, "same"))
                    .unwrap()
            },
        );
        assert!(
            x.1 ^ y.1,
            "round {round}: exactly one is new: {} {}",
            x.1,
            y.1
        );
        assert_eq!(x.0, y.0, "round {round}");
        let chain_id = id(&format!("r{round}"));
        for db in [&a, &b] {
            assert_eq!(
                db.leases
                    .approvals(Some(&chain_id), None, None, 10)
                    .unwrap()
                    .len(),
                1,
                "round {round}"
            );
        }
    }
}

/// Two retries take one granted approval at once: one consumes it, the other gets nothing.
pub fn takes_have_one_winner(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..ROUNDS {
        run_of(&a, round);
        let (made, _) = a.leases.create_approval(&approval(round, 1, "h")).unwrap();
        a.leases
            .decide_approval(&made.id, true, &approver("alice"), t0())
            .unwrap();
        let (root, hop) = (id(&format!("r{round}")), id(&format!("h{round}")));
        let take = |db: &Db, decision: &str| {
            db.leases
                .take_approval(&root, &hop, "h", Holder::NONE, decision, t0())
                .unwrap()
        };
        let (x, y) = race(&a, &b, |db| take(db, "dx"), |db| take(db, "dy"));
        let winner = match (&x, &y) {
            (ApprovalTake::Consumed(w), ApprovalTake::Nothing)
            | (ApprovalTake::Nothing, ApprovalTake::Consumed(w)) => w.consumed_by.clone(),
            other => panic!("round {round}: {other:?}"),
        };
        let stored = b.leases.approval(&made.id).unwrap().unwrap();
        assert_eq!(stored.state, ApprovalState::Consumed, "round {round}");
        assert_eq!(stored.consumed_by, winner, "round {round}");
    }
}

/// Two calls with one key at once: one records it, the other is a replay.
pub fn use_all_once_records_one(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    let now = 1_800_000_000;
    for round in 0..ROUNDS {
        let key = format!("k{round}");
        let other = format!("o{round}");
        let (x, y) = race(
            &a,
            &b,
            |db| {
                db.leases
                    .use_all_once(&[(&key, now + 60)], now, 1000)
                    .unwrap()
            },
            |db| {
                db.leases
                    .use_all_once(&[(&other, now + 60), (&key, now + 60)], now, 1000)
                    .unwrap()
            },
        );
        match (x, y) {
            (ReplayOutcome::Recorded, ReplayOutcome::Replayed) => {
                assert!(!a.leases.is_used(&other, now).unwrap(), "round {round}");
            }
            (ReplayOutcome::Replayed, ReplayOutcome::Recorded) => {
                assert!(a.leases.is_used(&other, now).unwrap(), "round {round}");
            }
            other => panic!("round {round}: {other:?}"),
        }
        assert!(b.leases.is_used(&key, now).unwrap(), "round {round}");
    }
}

/// Appends from both handles at once make one chain: every seq once, in order, no two
/// entries with one hash, and both handles see the same head.
pub fn concurrent_appends_make_one_chain(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    let (threads, each) = (4, 25);
    let barrier = Arc::new(Barrier::new(2 * threads));
    std::thread::scope(|scope| {
        for t in 0..2 * threads {
            let (db, barrier) = (if t % 2 == 0 { &a } else { &b }, &barrier);
            scope.spawn(move || {
                barrier.wait();
                for i in 0..each {
                    db.log.append(record(t * each + i)).unwrap();
                }
            });
        }
    });
    let n = (2 * threads * each) as u64;
    for db in [&a, &b] {
        let report = db.log.verify_chain().unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.entries, n);
        let all = db.log.range(1, usize::MAX).unwrap();
        let seqs: Vec<u64> = all.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, (1..=n).collect::<Vec<_>>());
        let mut hashes: Vec<&str> = all.iter().map(|e| e.entry_hash.as_str()).collect();
        hashes.sort_unstable();
        hashes.dedup();
        assert_eq!(hashes.len(), all.len(), "no two entries share a hash");
        assert_eq!(db.log.head().unwrap().unwrap().seq, n);
    }
}

/// Each step on one handle, the next on the other: what the first wrote binds the second.
/// A charge that filled the counter refuses the other handle's; a decided approval cannot be
/// decided there; a recorded key is a replay there; an append continues the other's chain.
pub fn one_after_the_other(f: &dyn Factory) {
    let a = f.open();
    let b = f.open_second(&a);
    let call = [calls("root", 1)];
    assert!(matches!(
        a.leases.charge("d1", &call, t0()).unwrap(),
        ChargeOutcome::Charged { .. }
    ));
    assert_eq!(
        b.leases.charge("d2", &call, t0()).unwrap(),
        ChargeOutcome::Exhausted {
            index: 0,
            used: 1,
            before: 1,
            requested: 1
        }
    );
    assert!(matches!(
        b.leases.charge("d1", &[calls("other", 5)], t0()),
        Err(AuditError::Storage(_))
    ));
    assert_eq!(b.leases.refund("d1", t0()).unwrap(), 1);
    assert!(matches!(
        a.leases.refund("d1", t0()),
        Err(AuditError::ChargeRefunded(_))
    ));

    run_of(&a, 0);
    let (made, _) = a.leases.create_approval(&approval(0, 1, "h")).unwrap();
    let (twin, created) = b.leases.create_approval(&approval(0, 2, "h")).unwrap();
    assert!(!created);
    assert_eq!(twin.id, made.id);
    b.leases
        .decide_approval(&made.id, true, &approver("alice"), t0())
        .unwrap();
    assert!(matches!(
        a.leases
            .decide_approval(&made.id, false, &approver("bob"), t0()),
        Err(AuditError::ApprovalNotPending { .. })
    ));

    let now = 1_800_000_000;
    assert_eq!(
        a.leases.use_all_once(&[("k", now + 60)], now, 10).unwrap(),
        ReplayOutcome::Recorded
    );
    assert_eq!(
        b.leases.use_all_once(&[("k", now + 60)], now, 10).unwrap(),
        ReplayOutcome::Replayed
    );

    let first = a.log.append(record(0)).unwrap();
    let second = b.log.append(record(1)).unwrap();
    assert_eq!(second.seq, first.seq + 1);
    assert_eq!(second.prev_hash, first.entry_hash);
    assert!(a.log.verify_chain().unwrap().ok);
}
