//! Run-limit counters in the lease store (ADR-0010): all-or-nothing charges across hops,
//! concurrent charges against a budget of one, refunds at most once, and counters that stay
//! readable after a revocation; and run-usage counters (run-limits design section 3.5), which
//! never refuse, are refunded with their decision and end with their run. The behaviour every
//! backend shares is asserted once per backend in the conformance suite
//! (`tests/conformance/`); these are the rest, most against both stores.

mod common;

use std::sync::{Arc, Barrier};

use attenuo_audit::{ChargeOutcome, LeaseStore, MemoryLeaseStore, RunLimits, SqliteLeaseStore};
use attenuo_core::limits::{usage_charges, MAX_LIMIT};
use attenuo_core::{Charge, LeaseId, LimitKind, ToolCall};
use common::t0;
use serde_json::json;
use time::Duration;

fn stores() -> Vec<(&'static str, Box<dyn LeaseStore>)> {
    vec![
        ("memory", Box::new(MemoryLeaseStore::new())),
        (
            "sqlite",
            Box::new(SqliteLeaseStore::open_in_memory().unwrap()),
        ),
    ]
}

fn charge(hop: usize, lease: &str, kind: LimitKind, amount: u64, max: u64) -> Charge {
    Charge {
        hop,
        cap: 0,
        lease: LeaseId::new(lease),
        kind,
        arg: (kind != LimitKind::Calls).then(|| "amount".to_string()),
        value: None,
        amount,
        max,
        usage: false,
    }
}

fn per(lease: &str, value: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 1,
        lease: LeaseId::new(lease),
        kind: LimitKind::CallsPer,
        arg: Some("recipient".into()),
        value: Some(format!("\"{value}\"").into_bytes()),
        amount: 1,
        max,
        usage: false,
    }
}

fn charged(outcome: ChargeOutcome) -> Vec<u64> {
    match outcome {
        ChargeOutcome::Charged { used_after } => used_after,
        other => panic!("expected a charge, got {other:?}"),
    }
}

#[test]
fn revoking_a_lease_does_not_break_reading_counters() {
    for (name, store) in stores() {
        let exp = t0() + Duration::hours(1);
        store.register(&LeaseId::new("root"), None, exp).unwrap();
        store
            .register(&LeaseId::new("helper"), Some(&LeaseId::new("root")), exp)
            .unwrap();
        let call = vec![
            charge(0, "root", LimitKind::Calls, 1, 3),
            charge(1, "helper", LimitKind::Calls, 1, 3),
        ];
        charged(store.charge("d1", &call, t0()).unwrap());
        store.revoke(&LeaseId::new("root"), "test", t0()).unwrap();
        assert_eq!(store.budget_used(&call).unwrap(), vec![1, 1], "{name}");
        // An operator refund still works on a revoked run.
        assert_eq!(store.refund("d1", t0()).unwrap(), 2, "{name}");
    }
}

/// Two calls race for a budget of one, through two connections to one SQLite file (as two
/// server processes would): the `IMMEDIATE` transaction lets exactly one through.
#[test]
fn concurrent_siblings_cannot_overspend_parent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    for round in 0..10 {
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|i| {
                let (barrier, path) = (barrier.clone(), path.clone());
                std::thread::spawn(move || {
                    let store = SqliteLeaseStore::open(&path).unwrap();
                    let call = vec![
                        charge(0, &format!("root{round}"), LimitKind::Calls, 1, 1),
                        charge(1, &format!("child{round}-{i}"), LimitKind::Calls, 1, 1),
                    ];
                    barrier.wait();
                    store.charge(&format!("d{round}-{i}"), &call, t0()).unwrap()
                })
            })
            .collect();
        let outcomes: Vec<ChargeOutcome> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let wins = outcomes
            .iter()
            .filter(|o| matches!(o, ChargeOutcome::Charged { .. }))
            .count();
        assert_eq!(wins, 1, "round {round}: {outcomes:?}");
    }
    // The same through one store shared by threads (the server's case).
    for (name, store) in stores() {
        let store: Arc<dyn LeaseStore> = Arc::from(store);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let (store, barrier) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    store
                        .charge(
                            &format!("d{i}"),
                            &[charge(0, "root", LimitKind::Calls, 1, 1)],
                            t0(),
                        )
                        .unwrap()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|o| matches!(o, ChargeOutcome::Charged { .. }))
            .count();
        assert_eq!(wins, 1, "{name}");
    }
}

/// Counters, charges and the value key survive reopening the file; `calls_per` values are
/// stored as hashes, not in clear.
#[test]
fn sqlite_counters_survive_reopen_and_hold_no_values_in_clear() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leases.db");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        charged(
            store
                .charge(
                    "d1",
                    &[
                        per("root", "FR00EMMA", 1),
                        charge(0, "root", LimitKind::Sum, 7, 9),
                    ],
                    t0(),
                )
                .unwrap(),
        );
    }
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        store
            .charge("d2", &[per("root", "FR00EMMA", 1)], t0())
            .unwrap(),
        ChargeOutcome::Exhausted {
            index: 0,
            used: 1,
            before: 1,
            requested: 1
        }
    );
    let dump: Vec<String> = store
        .with_connection(|c| {
            let mut stmt = c.prepare(
                "SELECT lease || kind || arg || value FROM budget_counters \
                 UNION ALL SELECT lease || kind || arg || value FROM budget_charges",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert!(!dump.is_empty());
    assert!(dump.iter().all(|r| !r.contains("EMMA")), "{dump:?}");
}

/// Run usage shares the counters' transaction and refund but not their rules: it never
/// refuses (it saturates), it is keyed apart from any token limit on the same lease, a refund
/// returns it without counting it, and revoking the run's root lease deletes it while limit
/// counters stay readable.
#[test]
fn run_usage_saturates_is_refunded_and_ends_with_the_run() {
    for (name, store) in stores() {
        let exp = t0() + Duration::hours(1);
        let root = LeaseId::new("root");
        store.register(&root, None, exp).unwrap();
        let call = ToolCall::new(
            "bank",
            "send_money",
            json!({"recipient": "FR00EMMA", "amount": 40}),
        );
        let usage = usage_charges(&root, &call, Some("amount"), Some("recipient"));
        let limit = charge(0, "root", LimitKind::Calls, 1, 5);
        let mut both = vec![limit.clone()];
        both.extend(usage.clone());
        assert_eq!(
            charged(store.charge("d1", &both, t0()).unwrap()),
            vec![1, 1, 40, 1],
            "{name}: the usage `calls` counter is not the limit's, though both are on `root`"
        );
        assert_eq!(
            charged(store.charge("d2", &usage, t0()).unwrap()),
            vec![2, 80, 2],
            "{name}"
        );
        // A refund returns the usage too, but counts only token-limit counters.
        assert_eq!(store.refund("d2", t0()).unwrap(), 0, "{name}");
        assert_eq!(store.refund("d1", t0()).unwrap(), 1, "{name}");
        assert_eq!(
            store.budget_used(&both).unwrap(),
            vec![0, 0, 0, 0],
            "{name}"
        );

        // Saturates instead of refusing.
        let mut huge = usage.clone();
        huge[1].amount = MAX_LIMIT;
        charged(store.charge("d3", &huge, t0()).unwrap());
        assert_eq!(
            charged(store.charge("d4", &huge, t0()).unwrap())[1],
            MAX_LIMIT,
            "{name}"
        );

        charged(store.charge("d5", &both, t0()).unwrap());
        store.revoke(&root, "test", t0()).unwrap();
        assert_eq!(
            store.budget_used(&both).unwrap(),
            vec![1, 0, 0, 0],
            "{name}: usage ends with the run, the limit counter stays"
        );
    }
}

fn distinct(lease: &str, value: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 2,
        lease: LeaseId::new(lease),
        kind: LimitKind::Distinct,
        arg: Some("url#host".into()),
        value: Some(format!("\"{value}\"").into_bytes()),
        amount: 1,
        max,
        usage: false,
    }
}

/// The count of a `distinct` limit, as the pipeline reads it: a probe with no value.
fn distinct_count(lease: &str, max: u64) -> Charge {
    Charge {
        value: None,
        ..distinct(lease, "", max)
    }
}

/// Concurrent calls with new values never take a `distinct` count past `max`.
#[test]
fn concurrent_new_values_cannot_overspend_distinct() {
    for (name, store) in stores() {
        let store: Arc<dyn LeaseStore> = Arc::from(store);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let (store, barrier) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let host = format!("h{i}.example");
                    store
                        .charge(&format!("d{i}"), &[distinct("root", &host, 3)], t0())
                        .unwrap()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|o| matches!(o, ChargeOutcome::Charged { .. }))
            .count();
        assert_eq!(wins, 3, "{name}");
        assert_eq!(
            store.budget_used(&[distinct_count("root", 3)]).unwrap(),
            vec![3],
            "{name}"
        );
    }
}

/// What the console reads: the limits a hop was issued with, and its counters grouped, with
/// no value hashes.
#[test]
fn hop_limits_and_counter_summaries_for_the_console() {
    use attenuo_audit::{CounterSummary, HopLimit};
    use attenuo_core::Limits;
    for (name, store) in stores() {
        let lease = LeaseId::new("root");
        assert_eq!(store.hop_limits(&lease).unwrap(), None, "{name}");
        assert!(store.budget_summary(&lease).unwrap().is_empty(), "{name}");
        let hop = vec![HopLimit {
            cap: 0,
            server: "banking".into(),
            tool: "send_money".into(),
            limits: Limits::default()
                .with_calls(3)
                .with_distinct("recipient", 2),
        }];
        store.record_hop_limits(&lease, &hop).unwrap();
        assert_eq!(store.hop_limits(&lease).unwrap(), Some(hop), "{name}");
        charged(
            store
                .charge(
                    "d1",
                    &[
                        charge(0, "root", LimitKind::Calls, 1, 3),
                        per("root", "A", 5),
                        distinct("root", "a.example", 2),
                    ],
                    t0(),
                )
                .unwrap(),
        );
        charged(
            store
                .charge("d2", &[per("root", "A", 5), per("root", "B", 5)], t0())
                .unwrap(),
        );
        let row = |cap, kind: &str, arg: &str, used, values| CounterSummary {
            cap,
            kind: kind.into(),
            arg: arg.into(),
            used,
            values,
        };
        assert_eq!(
            store.budget_summary(&lease).unwrap(),
            vec![
                row(0, "calls", "", 1, 0),
                row(1, "calls_per", "recipient", 2, 2),
                row(2, "distinct", "url#host", 1, 0),
            ],
            "{name}"
        );
        assert!(store
            .budget_summary(&LeaseId::new("other"))
            .unwrap()
            .is_empty());
    }
}

fn usage_amount(amount: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: LeaseId::new("run"),
        kind: LimitKind::Sum,
        arg: Some("bank/send".into()),
        value: None,
        amount,
        max: MAX_LIMIT,
        usage: true,
    }
}

/// FZ2-4 (fuzzing round 2): a run-usage counter saturates at `MAX_LIMIT`, so refunding one
/// decision by the amount it logged took the counter below what the decisions left had
/// charged (or kept it below `MAX_LIMIT` when the refunded one was charged after the counter
/// was full). A refund now recomputes a usage counter from the unrefunded charges.
#[test]
fn usage_refund_after_saturation_keeps_the_rest_fz2_4() {
    for (name, store) in stores() {
        let probe = [usage_amount(0)];
        charged(
            store
                .charge("big", &[usage_amount(MAX_LIMIT)], t0())
                .unwrap(),
        );
        charged(store.charge("small", &[usage_amount(5)], t0()).unwrap());
        assert_eq!(
            store.budget_used(&probe).unwrap(),
            vec![MAX_LIMIT],
            "{name}"
        );
        // The later, smaller call: the first still fills the counter.
        store.refund("small", t0()).unwrap();
        assert_eq!(
            store.budget_used(&probe).unwrap(),
            vec![MAX_LIMIT],
            "{name}"
        );
        charged(store.charge("small2", &[usage_amount(5)], t0()).unwrap());
        // The big one: the 5 left must still count, not 0.
        store.refund("big", t0()).unwrap();
        assert_eq!(store.budget_used(&probe).unwrap(), vec![5], "{name}");
        store.refund("small2", t0()).unwrap();
        assert_eq!(store.budget_used(&probe).unwrap(), vec![0], "{name}");
    }
}

/// FZ2-3 (fuzzing round 2): the SQLite refund summed a decision's rows per counter with an
/// integer `SUM`, which overflowed (and failed the refund) for two usage rows near
/// `MAX_LIMIT` on one counter; the memory store refunded them. Both refund it now.
#[test]
fn refund_of_two_large_rows_on_one_counter_fz2_3() {
    for (name, store) in stores() {
        let call = [usage_amount(1), usage_amount(MAX_LIMIT)];
        assert_eq!(
            charged(store.charge("d", &call, t0()).unwrap()),
            vec![1, MAX_LIMIT],
            "{name}"
        );
        assert_eq!(store.refund("d", t0()).unwrap(), 0, "{name}");
        assert_eq!(store.budget_used(&call[..1]).unwrap(), vec![0], "{name}");
    }
}

/// SR-62 at full list size: two decisions with `MAX_COUNTED_VALUES`-value lists in two hops
/// share some values; a refund frees exactly the values no other unrefunded decision used, in
/// both hops, and the counts follow.
#[test]
fn a_refund_after_a_wide_list_charge_frees_only_unshared_values_sr62() {
    use attenuo_core::limits::MAX_COUNTED_VALUES;
    let max = 10_000;
    // Both hops of a 2-hop chain, as `charges_for` orders a list: every value in hop 0, then
    // every value in hop 1.
    let list = |values: &[String]| -> Vec<Charge> {
        ["root", "helper"]
            .into_iter()
            .enumerate()
            .flat_map(|(hop, lease)| {
                values.iter().map(move |v| Charge {
                    hop,
                    ..distinct(lease, v, max)
                })
            })
            .collect()
    };
    let v = |range: std::ops::Range<usize>| -> Vec<String> {
        range.map(|i| format!("v{i}.example")).collect()
    };
    let counts = |s: &dyn LeaseStore| {
        s.budget_used(&[distinct_count("root", max), distinct_count("helper", max)])
            .unwrap()
    };
    for (name, store) in stores() {
        let n = MAX_COUNTED_VALUES;
        let up_to_n: Vec<u64> = (1..=n as u64).collect();
        // d1: v0..v255, all new. d2: v200..v255 (seen) and w0..w199 (new).
        assert_eq!(
            charged(store.charge("d1", &list(&v(0..n)), t0()).unwrap()),
            [up_to_n.clone(), up_to_n].concat(),
            "{name}"
        );
        let mut d2 = v(200..n);
        d2.extend((0..200).map(|i| format!("w{i}.example")));
        let after_d2 = charged(store.charge("d2", &list(&d2), t0()).unwrap());
        assert_eq!(after_d2.len(), 2 * n, "{name}");
        assert_eq!(
            after_d2[55], n as u64,
            "{name}: v255 was seen, the count stays"
        );
        assert_eq!(after_d2[n - 1], (n + 200) as u64, "{name}");
        assert_eq!(counts(store.as_ref()), vec![456, 456], "{name}");
        // Refunding d1 frees v0..v199 in both hops; v200..v255 stay, d2 used them.
        assert_eq!(store.refund("d1", t0()).unwrap(), 400, "{name}");
        assert_eq!(counts(store.as_ref()), vec![256, 256], "{name}");
        assert_eq!(
            store.budget_used(&list(&v(199..201))).unwrap(),
            vec![0, 1, 0, 1],
            "{name}: v199 freed, v200 kept, in both hops"
        );
        // d3 uses v0 again (new) and v200 (seen), so v200 outlives d2's refund.
        let d3 = vec!["v0.example".to_string(), "v200.example".to_string()];
        assert_eq!(
            charged(store.charge("d3", &list(&d3), t0()).unwrap()),
            vec![257, 257, 257, 257],
            "{name}"
        );
        // Refunding d2 frees v201..v255 and w0..w199 (255 values per hop), not v200.
        assert_eq!(store.refund("d2", t0()).unwrap(), 2 * 255, "{name}");
        assert_eq!(counts(store.as_ref()), vec![2, 2], "{name}");
        assert_eq!(
            store.budget_used(&list(&v(200..202))).unwrap(),
            vec![1, 0, 1, 0],
            "{name}"
        );
        assert_eq!(store.refund("d3", t0()).unwrap(), 4, "{name}");
        assert_eq!(counts(store.as_ref()), vec![0, 0], "{name}");
    }
}
