//! Plan item 6: run limits. `calls`, `sum`, `calls_per`, `distinct`; all or none over several
//! hops; exhausted names the limit; refund once; a `distinct` refund keeps the values other
//! decisions used (SR-62). Moved here from `tests/budgets.rs`, unchanged but for the store
//! they open.

use attenuo_audit::{AuditError, ChargeOutcome, LeaseStore};
use attenuo_core::{Charge, LeaseId, LimitKind};

use crate::common::t0;
use crate::factory::Factory;
use crate::harness::stores;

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

pub fn call_is_charged_to_every_ancestor_hop_all_or_nothing(f: &dyn Factory) {
    for (name, store) in stores(f) {
        // Root: 2 calls; sub-agent: 1 call, sum 40.
        let call = vec![
            charge(0, "root", LimitKind::Calls, 1, 2),
            charge(1, "helper", LimitKind::Calls, 1, 1),
            charge(1, "helper", LimitKind::Sum, 40, 40),
        ];
        assert_eq!(store.budget_used(&call).unwrap(), vec![0, 0, 0], "{name}");
        assert_eq!(
            charged(store.charge("d1", &call, t0()).unwrap()),
            vec![1, 1, 40],
            "{name}"
        );
        // The second identical call would take the sub-agent past both its limits: nothing
        // is charged, not even the root's counter, which still has room.
        assert_eq!(
            store.charge("d2", &call, t0()).unwrap(),
            ChargeOutcome::Exhausted {
                index: 1,
                used: 1,
                before: 1,
                requested: 1
            },
            "{name}"
        );
        assert_eq!(store.budget_used(&call).unwrap(), vec![1, 1, 40], "{name}");
        // A sibling under the same root (another lease) spends the root's second call ...
        let sibling = vec![
            charge(0, "root", LimitKind::Calls, 1, 2),
            charge(1, "sibling", LimitKind::Calls, 1, 5),
        ];
        assert_eq!(
            charged(store.charge("d3", &sibling, t0()).unwrap()),
            vec![2, 1]
        );
        // ... and then the root's counter refuses the sibling's next one.
        assert_eq!(
            store.charge("d4", &sibling, t0()).unwrap(),
            ChargeOutcome::Exhausted {
                index: 0,
                used: 2,
                before: 2,
                requested: 1
            },
            "{name}"
        );
    }
}

pub fn calls_per_counts_each_value_separately_and_a_call_cannot_double_count(f: &dyn Factory) {
    for (name, store) in stores(f) {
        assert_eq!(
            charged(store.charge("d1", &[per("root", "emma", 1)], t0()).unwrap()),
            vec![1]
        );
        assert_eq!(
            charged(store.charge("d2", &[per("root", "bob", 1)], t0()).unwrap()),
            vec![1],
            "{name}: another payee has its own counter"
        );
        assert_eq!(
            store.charge("d3", &[per("root", "emma", 1)], t0()).unwrap(),
            ChargeOutcome::Exhausted {
                index: 0,
                used: 1,
                before: 1,
                requested: 1
            },
            "{name}"
        );
        // Two charges of one counter in one call add up.
        let twice = [per("root", "carol", 2), per("root", "carol", 2)];
        assert_eq!(
            charged(store.charge("d4", &twice, t0()).unwrap()),
            vec![1, 2]
        );
        let thrice = [
            per("root", "dave", 2),
            per("root", "dave", 2),
            per("root", "dave", 2),
        ];
        assert_eq!(
            store.charge("d5", &thrice, t0()).unwrap(),
            // The counter held 0 before the call, whose three charges asked for 3.
            ChargeOutcome::Exhausted {
                index: 2,
                used: 2,
                before: 0,
                requested: 3
            },
            "{name}"
        );
        assert_eq!(
            store.budget_used(&[per("root", "dave", 2)]).unwrap(),
            vec![0]
        );
    }
}

pub fn refund_restores_what_one_decision_charged_once(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let call = vec![
            charge(0, "root", LimitKind::Sum, 30, 100),
            charge(0, "root", LimitKind::Calls, 1, 5),
        ];
        charged(store.charge("d1", &call, t0()).unwrap());
        charged(store.charge("d2", &call, t0()).unwrap());
        assert_eq!(store.budget_used(&call).unwrap(), vec![60, 2], "{name}");
        assert_eq!(store.refund("d1", t0()).unwrap(), 2, "{name}");
        assert_eq!(store.budget_used(&call).unwrap(), vec![30, 1], "{name}");
        assert!(
            matches!(store.refund("d1", t0()), Err(AuditError::ChargeRefunded(_))),
            "{name}"
        );
        assert!(
            matches!(
                store.refund("nope", t0()),
                Err(AuditError::UnknownCharge(_))
            ),
            "{name}"
        );
        // A decision is charged once.
        assert!(store.charge("d2", &call, t0()).is_err(), "{name}");
        // An empty charge writes nothing (and leaves nothing to refund).
        assert_eq!(
            charged(store.charge("d9", &[], t0()).unwrap()),
            Vec::<u64>::new()
        );
        assert!(matches!(
            store.refund("d9", t0()),
            Err(AuditError::UnknownCharge(_))
        ));
    }
}

/// `distinct` (run-limits phase 2): a new value adds one to the limit's count, a value already
/// seen costs nothing, a value past `max` is refused with the count as `used`, values new in
/// one call add up, and a refund takes the decision's values back so they count as new again.
pub fn distinct_counts_new_values_once_and_refunds_them(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let count = |s: &dyn LeaseStore| s.budget_used(&[distinct_count("root", 2)]).unwrap()[0];
        assert_eq!(
            charged(
                store
                    .charge("d1", &[distinct("root", "a.example", 2)], t0())
                    .unwrap()
            ),
            vec![1],
            "{name}"
        );
        // The same host again: allowed, nothing added.
        assert_eq!(
            charged(
                store
                    .charge("d2", &[distinct("root", "a.example", 2)], t0())
                    .unwrap()
            ),
            vec![1],
            "{name}"
        );
        assert_eq!(
            store
                .budget_used(&[distinct("root", "a.example", 2)])
                .unwrap(),
            vec![1],
            "{name}: the value's own row says it was seen"
        );
        // Two new hosts in one call would take the count to 3: nothing is charged.
        assert_eq!(
            store
                .charge(
                    "d3",
                    &[
                        distinct("root", "b.example", 2),
                        distinct("root", "c.example", 2)
                    ],
                    t0()
                )
                .unwrap(),
            // `used` counts b.example, new earlier in the call; the limit held 1 before the
            // call, which brought 2 new values.
            ChargeOutcome::Exhausted {
                index: 1,
                used: 2,
                before: 1,
                requested: 2
            },
            "{name}"
        );
        assert_eq!(count(store.as_ref()), 1, "{name}");
        assert_eq!(
            charged(
                store
                    .charge("d4", &[distinct("root", "b.example", 2)], t0())
                    .unwrap()
            ),
            vec![2],
            "{name}"
        );
        // A third host is refused; a seen one still passes.
        assert_eq!(
            store
                .charge("d5", &[distinct("root", "c.example", 2)], t0())
                .unwrap(),
            ChargeOutcome::Exhausted {
                index: 0,
                used: 2,
                before: 2,
                requested: 1
            },
            "{name}"
        );
        assert_eq!(
            charged(
                store
                    .charge("d6", &[distinct("root", "a.example", 2)], t0())
                    .unwrap()
            ),
            vec![2],
            "{name}"
        );
        // A refund of d4 returns b.example: the count drops and c.example fits. The value
        // row is not a token-limit counter of its own, so `refunded` counts 1.
        assert_eq!(store.refund("d4", t0()).unwrap(), 1, "{name}");
        assert_eq!(count(store.as_ref()), 1, "{name}");
        assert_eq!(
            charged(
                store
                    .charge("d7", &[distinct("root", "c.example", 2)], t0())
                    .unwrap()
            ),
            vec![2],
            "{name}"
        );
        // A decision whose values were all seen logged them (SR-62), so it can be refunded,
        // once; a.example is still d1's, so nothing is freed.
        assert_eq!(store.refund("d6", t0()).unwrap(), 0, "{name}");
        assert!(
            matches!(store.refund("d6", t0()), Err(AuditError::ChargeRefunded(_))),
            "{name}"
        );
        assert!(
            matches!(
                store.refund("d-none", t0()),
                Err(AuditError::UnknownCharge(_))
            ),
            "{name}"
        );
    }
}

/// SR-62: a refund frees a `distinct` value only when no other unrefunded decision used it.
/// Two calls send to the same value; refunding the first leaves the value counted (the second
/// reached it), refunding both frees it.
pub fn a_distinct_refund_keeps_a_value_a_later_call_used_sr62(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let count = |s: &dyn LeaseStore| s.budget_used(&[distinct_count("root", 1)]).unwrap()[0];
        let x = || [distinct("root", "x.example", 1)];
        let y = || [distinct("root", "y.example", 1)];
        assert_eq!(charged(store.charge("a", &x(), t0()).unwrap()), vec![1]);
        assert_eq!(charged(store.charge("b", &x(), t0()).unwrap()), vec![1]);
        // A's effect did not happen, B's did: x stays counted, so y is still a second value.
        assert_eq!(store.refund("a", t0()).unwrap(), 0, "{name}");
        assert_eq!(count(store.as_ref()), 1, "{name}");
        assert_eq!(
            store.charge("c", &y(), t0()).unwrap(),
            ChargeOutcome::Exhausted {
                index: 0,
                used: 1,
                before: 1,
                requested: 1
            },
            "{name}: y must not fit while b's x counts"
        );
        // A repeat of x after A's refund still passes and is logged too.
        assert_eq!(charged(store.charge("d", &x(), t0()).unwrap()), vec![1]);
        assert_eq!(store.refund("b", t0()).unwrap(), 0, "{name}");
        assert_eq!(count(store.as_ref()), 1, "{name}");
        // The last decision that used x is refunded: x is freed and y fits.
        assert_eq!(store.refund("d", t0()).unwrap(), 1, "{name}");
        assert_eq!(count(store.as_ref()), 0, "{name}");
        assert_eq!(
            store.budget_used(&x()).unwrap(),
            vec![0],
            "{name}: x no longer counts"
        );
        assert!(
            matches!(store.refund("d", t0()), Err(AuditError::ChargeRefunded(_))),
            "{name}"
        );
        assert_eq!(charged(store.charge("e", &y(), t0()).unwrap()), vec![1]);
    }
}

/// What the console reads: the limits a hop was issued with, and its counters grouped, with
/// no value hashes.
pub fn hop_limits_and_counter_summaries_for_the_console(f: &dyn Factory) {
    use attenuo_audit::{CounterSummary, HopLimit};
    use attenuo_core::Limits;
    for (name, store) in stores(f) {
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

/// The audit sink's `sync_file` names the database file it appends to, and the lease store of
/// the same database names the same one: the pipeline leaves a `sum` charge's sync to the
/// decision's append only when the two match. A sink with no file names none. A named file is
/// the canonical path of a file that exists.
pub fn the_sink_names_the_file_its_store_does(f: &dyn Factory) {
    let db = f.open();
    let sink = db.log.sync_file();
    assert_eq!(sink, db.leases.sync_file(), "{}", f.name());
    if let Some(path) = sink {
        assert!(path.is_file(), "{}: {}", f.name(), path.display());
        assert_eq!(path, path.canonicalize().unwrap(), "{}", f.name());
    }
    // An append does not change the answer.
    db.log.append(crate::common::record(0)).unwrap();
    assert_eq!(db.log.sync_file(), sink, "{}", f.name());
}

/// `charge_sync_deferred` charges as `charge` does; it may leave the sync to the caller only
/// on a store that names the file whose sync covers it (`sync_file`).
pub fn a_deferred_sync_charges_as_charge_does(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let calls = |d: &str| {
            store.charge_sync_deferred(d, &[charge(0, "root", LimitKind::Sum, 40, 100)], t0())
        };
        let (out, deferred) = calls("d1").unwrap();
        assert_eq!(charged(out), [40], "{name}");
        assert!(
            !deferred || store.sync_file().is_some(),
            "{name}: a deferred sync needs a file whose sync covers it"
        );
        let (out, _) = calls("d2").unwrap();
        assert_eq!(charged(out), [80], "{name}");
        match calls("d3").unwrap().0 {
            ChargeOutcome::Exhausted { index, used, .. } => {
                assert_eq!((index, used), (0, 80), "{name}")
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(
            store
                .budget_used(&[charge(0, "root", LimitKind::Sum, 0, 100)])
                .unwrap(),
            [80]
        );
        store.refund("d1", t0()).unwrap();
        assert_eq!(
            store
                .budget_used(&[charge(0, "root", LimitKind::Sum, 0, 100)])
                .unwrap(),
            [40]
        );
    }
}
