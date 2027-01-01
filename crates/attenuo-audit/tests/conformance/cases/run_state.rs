//! Plan item 14 (run state): run-state retention never deletes the state of a run still in
//! the registry, and its passes are bounded and resume. Moved here from `tests/run_state.rs`,
//! unchanged but for the store they open.

use attenuo_audit::{Approval, ApprovalMethod, ApprovalState, Approver, RunStatePrune};
use attenuo_core::{Charge, LeaseId, LimitKind};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::common::{chain, t0};
use crate::factory::{Factory, Leases};
use crate::harness::stores;

/// The run-state retention under test (the server default).
const RETAIN: Duration = Duration::days(30);

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn calls(lease: &str) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 100,
        usage: false,
    }
}

fn sum(lease: &str, amount: u64) -> Charge {
    Charge {
        hop: 1,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Sum,
        arg: Some("amount".into()),
        value: None,
        amount,
        max: 1000,
        usage: false,
    }
}

fn approval(n: u32, chain_id: &str, lease: &str) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id(chain_id),
        lease: id(lease),
        call_hash: format!("h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", (chain_id, lease)),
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

fn operator() -> Approver {
    Approver {
        subject: "ops".into(),
        method: ApprovalMethod::AdminToken,
    }
}

/// Run passes of `batch` until one wraps; what they deleted in total.
fn prune_all(s: &dyn Leases, now: OffsetDateTime, batch: usize) -> RunStatePrune {
    let mut total = RunStatePrune::default();
    for _ in 0..10_000 {
        let p = s.prune_run_state(now, RETAIN, batch).unwrap();
        assert!(p.examined <= batch as u64, "{p:?}");
        total.examined += p.examined;
        total.pruned_counters += p.pruned_counters;
        total.pruned_charges += p.pruned_charges;
        total.pruned_approvals += p.pruned_approvals;
        if p.wrapped {
            total.wrapped = true;
            return total;
        }
    }
    panic!("no pass wrapped");
}

/// (counters, charges, approvals) deleted by a full sweep.
fn sweep(s: &dyn Leases, now: OffsetDateTime) -> (u64, u64, u64) {
    let p = prune_all(s, now, 1000);
    (p.pruned_counters, p.pruned_charges, p.pruned_approvals)
}

/// alice's run `r` -> `c` (expiring an hour after t0): two charged decisions, `d1` at t0 on
/// both hops and `d2` ten minutes later on `c`; three approvals made by `c`, granted then
/// consumed, declined, and granted but never used.
fn alice_run(s: &dyn Leases) {
    let exp = t0() + Duration::hours(1);
    s.register(&id("r"), None, exp).unwrap();
    s.register(&id("c"), Some(&id("r")), exp).unwrap();
    s.charge("d1", &[calls("r"), calls("c")], t0()).unwrap();
    s.charge("d2", &[sum("c", 5)], t0() + Duration::minutes(10))
        .unwrap();
    let decided = t0() + Duration::seconds(5);
    for (n, grant) in [(1, true), (2, false), (3, true)] {
        let (a, _) = s.create_approval(&approval(n, "r", "c")).unwrap();
        s.decide_approval(&a.id, grant, &operator(), decided)
            .unwrap();
    }
    let used = s
        .take_approval(
            &id("r"),
            &id("c"),
            "h1",
            attenuo_audit::Holder::NONE,
            "d-retry",
            t0() + Duration::seconds(10),
        )
        .unwrap();
    assert!(used.consumed().is_some());
}

fn approval_ids(s: &dyn Leases, ns: &[u32]) -> Vec<u32> {
    ns.iter()
        .copied()
        .filter(|n| {
            s.approval(&format!("00000000-0000-4000-8000-{n:012}"))
                .unwrap()
                .is_some()
        })
        .collect()
}

/// Nothing of a run whose leases are still in the registry is deleted, however old it is:
/// live, revoked or long expired, its counters, charge log and approvals stay, and its
/// charges can still be refunded.
pub fn state_of_a_run_still_in_the_registry_is_kept_whatever_its_age(f: &dyn Factory) {
    for (name, s) in stores(f) {
        let s = s.as_ref();
        alice_run(s);
        // Live (as of t0), then revoked, then far past everything: never touched.
        assert_eq!(sweep(s, t0()), (0, 0, 0), "{name}");
        s.revoke(&id("r"), "done", t0() + Duration::minutes(20))
            .unwrap();
        assert_eq!(sweep(s, t0() + Duration::weeks(1000)), (0, 0, 0), "{name}");
        assert_eq!(approval_ids(s, &[1, 2, 3]), [1, 2, 3], "{name}");
        assert_eq!(
            s.budget_used(&[calls("r"), calls("c"), sum("c", 0)])
                .unwrap(),
            [1, 1, 5],
            "{name}"
        );
        assert_eq!(
            s.refund("d2", t0() + Duration::weeks(1000)).unwrap(),
            1,
            "{name}"
        );
    }
}

/// Passes look at no more than their batch, resume where the previous one stopped, walk the
/// charge log, the counters and the approvals in turn, and report `wrapped` only after the
/// approvals; a full sweep reaches every row.
pub fn run_state_passes_are_bounded_and_resume(f: &dyn Factory) {
    for (name, s) in stores(f) {
        let s = s.as_ref();
        for i in 0..40 {
            s.charge(&format!("d{i:02}"), &[calls(&format!("g{i:02}"))], t0())
                .unwrap();
        }
        let now = t0() + RETAIN + Duration::seconds(1);
        let mut passes = 0;
        let mut total = RunStatePrune::default();
        loop {
            let p = s.prune_run_state(now, RETAIN, 7).unwrap();
            passes += 1;
            assert!(p.examined <= 7, "{name}: {p:?}");
            total.examined += p.examined;
            total.pruned_charges += p.pruned_charges;
            total.pruned_counters += p.pruned_counters;
            if p.wrapped {
                break;
            }
            assert_eq!(p.examined, 7, "{name}: only the last pass is short");
        }
        // 40 log entries and 40 counters: eleven full passes and a short twelfth.
        assert_eq!(passes, 12, "{name}");
        assert_eq!(total.examined, 80, "{name}");
        assert_eq!(
            (total.pruned_charges, total.pruned_counters),
            (40, 40),
            "{name}"
        );
        let next = s.prune_run_state(now, RETAIN, 7).unwrap();
        assert_eq!(
            next,
            RunStatePrune {
                wrapped: true,
                ..Default::default()
            },
            "{name}"
        );
    }
}
