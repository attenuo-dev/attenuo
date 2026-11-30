//! Plan items 6 (windows charge and refund) and 14 (window retention): per-user windows. Moved
//! here from `tests/user_windows.rs`, unchanged but for the store they open.

use attenuo_audit::{window_prunable, AuditError, ChargeOutcome, LeaseStore};
use attenuo_core::limits::{usage_charges, MAX_LIMIT};
use attenuo_core::windows::window_charges;
use attenuo_core::{Charge, LeaseId, ToolCall, WindowCharge, WindowKind};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::common::{t0, user};
use crate::factory::Factory;
use crate::harness::stores;

fn pay(amount: u64) -> ToolCall {
    ToolCall::new("bank", "send_money", json!({"amount": amount}))
}

/// The day and hour windows of `subject` for one payment, at `at`.
fn windows(subject: &str, amount: u64, at: OffsetDateTime) -> Vec<WindowCharge> {
    window_charges(
        &user(subject),
        &pay(amount),
        Some("amount"),
        &WindowKind::ALL,
        at,
    )
}

fn usage(run: &str, amount: u64) -> Vec<Charge> {
    usage_charges(&LeaseId::new(run), &pay(amount), Some("amount"), None)
}

fn charge(
    store: &dyn LeaseStore,
    decision: &str,
    charges: &[Charge],
    windows: &[WindowCharge],
) -> ChargeOutcome {
    store
        .charge_windowed(decision, charges, windows, t0(), false)
        .unwrap()
        .0
}

pub fn a_refund_returns_window_charges_once_to_their_window(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        charge(
            store,
            "d1",
            &usage("run-a", 300),
            &windows("alice", 300, t0()),
        );
        charge(
            store,
            "d2",
            &usage("run-b", MAX_LIMIT),
            &windows("alice", MAX_LIMIT, t0()),
        );
        // Window charges only (the run's usage was ended by a revocation, say).
        charge(store, "d3", &[], &windows("alice", 5, t0()));
        assert_eq!(
            store.refund("d2", t0()).unwrap(),
            0,
            "{name}: windows are not counted"
        );
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![2, 305, 2, 305],
            "{name}: recomputed from the charges left, not MAX - MAX"
        );
        assert!(matches!(
            store.refund("d2", t0()),
            Err(AuditError::ChargeRefunded(_))
        ));
        assert_eq!(store.refund("d3", t0()).unwrap(), 0, "{name}");
        assert!(matches!(
            store.refund("d3", t0()),
            Err(AuditError::ChargeRefunded(_))
        ));
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![1, 300, 1, 300],
            "{name}"
        );
        assert!(matches!(
            store.refund("nothing", t0()),
            Err(AuditError::UnknownCharge(_))
        ));
    }
}

pub fn revoking_a_run_does_not_reset_the_window(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        let root = LeaseId::new("run-a");
        store
            .register(&root, None, t0() + Duration::hours(1))
            .unwrap();
        charge(
            store,
            "d1",
            &usage("run-a", 900),
            &windows("alice", 900, t0()),
        );
        store.revoke(&root, "test", t0()).unwrap();
        assert_eq!(
            store.budget_used(&usage("run-a", 0)).unwrap(),
            vec![0, 0],
            "{name}: the run's usage ends with it"
        );
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![1, 900, 1, 900],
            "{name}: the user's window does not"
        );
        // The decision's window part can still be refunded.
        assert_eq!(store.refund("d1", t0()).unwrap(), 0, "{name}");
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![0, 0, 0, 0],
            "{name}"
        );
    }
}

pub fn windows_are_pruned_by_their_end_never_while_open(f: &dyn Factory) {
    let retention = Duration::days(35);
    for (name, store) in stores(f) {
        let store = store.as_ref();
        let old = t0() - Duration::days(40);
        store
            .charge_windowed("old", &[], &windows("alice", 1, old), old, false)
            .unwrap();
        charge(store, "new", &[], &windows("alice", 2, t0()));
        // With a zero retention, only ended windows go: the hour ended, the day did not.
        let p = store
            .prune_user_windows(t0() + Duration::minutes(61), Duration::ZERO, 1000)
            .unwrap();
        assert_eq!(
            p.pruned_windows, 6,
            "{name}: both old windows and the new hour"
        );
        assert_eq!(p.pruned_charges, 6, "{name}");
        assert!(p.wrapped, "{name}");
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![0, 0, 1, 2],
            "{name}: the open day is kept"
        );
        // Under the real retention, the open day is kept for 35 days after it ends.
        let p = store
            .prune_user_windows(t0() + Duration::days(30), retention, 1000)
            .unwrap();
        assert_eq!(p.pruned_windows, 0, "{name}");
        let p = store
            .prune_user_windows(t0() + Duration::days(37), retention, 1)
            .unwrap();
        assert_eq!(
            (p.pruned_windows, p.wrapped),
            (1, false),
            "{name}: a bounded pass"
        );
        let p = store
            .prune_user_windows(t0() + Duration::days(37), retention, 1)
            .unwrap();
        assert_eq!(p.pruned_windows, 1, "{name}");
        assert!(matches!(
            store.refund("new", t0()),
            Err(AuditError::UnknownCharge(_))
        ));
    }
    assert!(!window_prunable(
        100,
        OffsetDateTime::from_unix_timestamp(150).unwrap(),
        Duration::seconds(50)
    ));
    assert!(window_prunable(
        100,
        OffsetDateTime::from_unix_timestamp(151).unwrap(),
        Duration::seconds(50)
    ));
}
