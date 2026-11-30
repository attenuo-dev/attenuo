//! Per-user windows in the lease store (run limits phase 3, design note section 3): charged in
//! the same transaction as limits and run usage, shared by every run of one user (issuer and
//! subject), never refusing, refunded once with their decision, untouched by revocation, kept
//! in the SQLite file only under a keyed digest of the user, and pruned by the window's end.
//! The behaviour every backend shares is asserted once per backend in the conformance suite
//! (`tests/conformance/`); these are the rest, most against both stores.

mod common;

use attenuo_audit::{
    AuditError, ChargeOutcome, LeaseStore, MemoryLeaseStore, RunLimits, SqliteLeaseStore,
};
use attenuo_core::limits::{usage_charges, MAX_LIMIT};
use attenuo_core::windows::window_charges;
use attenuo_core::{Charge, LeaseId, LimitKind, ToolCall, WindowCharge, WindowKind};
use common::{t0, user};
use serde_json::json;
use time::{Duration, OffsetDateTime};

fn stores() -> Vec<(&'static str, Box<dyn LeaseStore>)> {
    vec![
        ("memory", Box::new(MemoryLeaseStore::new())),
        (
            "sqlite",
            Box::new(SqliteLeaseStore::open_in_memory().unwrap()),
        ),
    ]
}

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

#[test]
fn every_run_of_one_user_shares_the_window_and_other_users_do_not() {
    let mut seen = Vec::new();
    for (name, store) in stores() {
        let store = store.as_ref();
        // Two runs of alice, one of bob, and alice under another issuer.
        charge(
            store,
            "d1",
            &usage("run-a", 300),
            &windows("alice", 300, t0()),
        );
        charge(
            store,
            "d2",
            &usage("run-b", 200),
            &windows("alice", 200, t0()),
        );
        charge(store, "d3", &usage("run-c", 50), &windows("bob", 50, t0()));
        let mut other = windows("alice", 7, t0());
        for w in &mut other {
            w.issuer = "https://other-idp.example".into();
        }
        charge(store, "d4", &usage("run-d", 7), &other);
        let alice = store.window_used(&windows("alice", 0, t0())).unwrap();
        assert_eq!(
            alice,
            vec![2, 500, 2, 500],
            "{name}: hour calls/amount, day calls/amount"
        );
        assert_eq!(
            store.window_used(&windows("bob", 0, t0())).unwrap(),
            vec![1, 50, 1, 50],
            "{name}"
        );
        assert_eq!(
            store.window_used(&other).unwrap(),
            vec![1, 7, 1, 7],
            "{name}"
        );
        // The next hour is a new hour window, the same day window.
        let later = t0() + Duration::hours(1);
        assert_eq!(
            store.window_used(&windows("alice", 0, later)).unwrap(),
            vec![0, 0, 2, 500],
            "{name}"
        );
        // And the next UTC day a new day window.
        let tomorrow = t0() + Duration::days(1);
        assert_eq!(
            store.window_used(&windows("alice", 0, tomorrow)).unwrap(),
            vec![0, 0, 0, 0],
            "{name}"
        );
        seen.push(alice);
    }
    assert_eq!(seen[0], seen[1], "the stores agree");
}

#[test]
fn an_exhausted_limit_charges_no_window_and_a_window_never_refuses() {
    for (name, store) in stores() {
        let store = store.as_ref();
        let limit = Charge {
            hop: 0,
            cap: 0,
            lease: LeaseId::new("root"),
            kind: LimitKind::Calls,
            arg: None,
            value: None,
            amount: 1,
            max: 1,
            usage: false,
        };
        let mut charges = vec![limit];
        charges.extend(usage("root", 10));
        charge(store, "d1", &charges, &windows("alice", 10, t0()));
        assert_eq!(
            charge(store, "d2", &charges, &windows("alice", 10, t0())),
            ChargeOutcome::Exhausted {
                index: 0,
                used: 1,
                before: 1,
                requested: 1
            },
            "{name}"
        );
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![1, 10, 1, 10],
            "{name}: the refused call charged no window"
        );
        // Saturates at MAX_LIMIT instead of refusing.
        charge(store, "d3", &[], &windows("alice", MAX_LIMIT, t0()));
        assert_eq!(
            store.window_used(&windows("alice", 0, t0())).unwrap(),
            vec![2, MAX_LIMIT, 2, MAX_LIMIT],
            "{name}"
        );
        // A decision is charged once, whatever it charged.
        let again = store.charge_windowed("d3", &[], &windows("alice", 1, t0()), t0(), false);
        assert!(
            matches!(again, Err(AuditError::Storage(_))),
            "{name}: {again:?}"
        );
        let again = store.charge_windowed("d1", &[], &windows("alice", 1, t0()), t0(), false);
        assert!(
            matches!(again, Err(AuditError::Storage(_))),
            "{name}: {again:?}"
        );
    }
}

#[test]
fn sqlite_windows_survive_reopen_and_hold_no_subject_in_clear() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        charge(
            &store,
            "d1",
            &usage("run-a", 40),
            &windows("alice-SECRET", 40, t0()),
        );
    }
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        store
            .window_used(&windows("alice-SECRET", 0, t0()))
            .unwrap(),
        vec![1, 40, 1, 40]
    );
    let dump: Vec<String> = store
        .with_connection(|c| {
            let mut stmt = c.prepare(
                "SELECT user || window_kind || tool FROM user_windows \
                 UNION ALL SELECT user || window_kind || tool FROM user_window_charges",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(dump.len(), 8);
    assert!(
        dump.iter()
            .all(|r| !r.contains("SECRET") && !r.contains("idp")),
        "{dump:?}"
    );
}
