//! Plan item 4 (spans): the span index of a run. Spans found by run, at most the lowest seqs
//! per probe, an unknown run refused, the per-run cap evicting the oldest results first, and
//! the index ending with a revoked run. Moved here from `tests/spans.rs`, unchanged but for
//! the store they open.

use attenuo_audit::{AuditError, LeaseStore, SpanHit, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::Factory;
use crate::harness::stores;

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

fn run(store: &dyn LeaseStore, id: &str) -> LeaseId {
    let lease = LeaseId::new(id);
    store
        .register(&lease, None, t0() + Duration::hours(1))
        .unwrap();
    lease
}

pub fn spans_are_found_by_run_and_name_their_result(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let r1 = run(store.as_ref(), "run-1");
        let r2 = run(store.as_ref(), "run-2");
        store
            .add_spans(&r1, 7, &[fp("pay xx00evil"), fp("shared value")])
            .unwrap();
        store.add_spans(&r1, 9, &[fp("shared value")]).unwrap();
        store.add_spans(&r2, 11, &[fp("other run only")]).unwrap();

        let hits = store
            .find_spans(
                &r1,
                &[fp("nothing"), fp("shared value"), fp("pay xx00evil")],
            )
            .unwrap();
        assert_eq!(
            hits,
            vec![
                SpanHit { probe: 1, seq: 7 },
                SpanHit { probe: 1, seq: 9 },
                SpanHit { probe: 2, seq: 7 },
            ],
            "{name}"
        );
        assert!(
            store
                .find_spans(&r1, &[fp("other run only")])
                .unwrap()
                .is_empty(),
            "{name}: another run's index"
        );
        assert!(
            store
                .find_spans(&LeaseId::new("no-such-run"), &[fp("shared value")])
                .unwrap()
                .is_empty(),
            "{name}"
        );
        // The kind is part of the fingerprint.
        let entity = Fingerprint::of(FingerprintKind::Entity, "shared value");
        assert!(
            store.find_spans(&r1, &[entity]).unwrap().is_empty(),
            "{name}"
        );
    }
}

/// SR-91: a fingerprint that many results share returns only the lowest `seq`s, so one probe
/// cannot make a lookup return a hit per result.
pub fn a_probe_returns_at_most_the_lowest_seqs_sr91(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let r = run(store.as_ref(), "run-many");
        // 1,000 results that all hold the same string, stored out of `seq` order.
        for i in 0..1_000u64 {
            let seq = (i * 7_919) % 1_000 + 1;
            store
                .add_spans(&r, seq, &[fp("xxxxxxxx"), fp(&format!("own-{seq}"))])
                .unwrap();
        }
        let hits = store
            .find_spans(&r, &[fp("own-500"), fp("xxxxxxxx"), fp("nothing")])
            .unwrap();
        let mut expected = vec![SpanHit { probe: 0, seq: 500 }];
        expected.extend((1..=MAX_SEQS_PER_PROBE as u64).map(|seq| SpanHit { probe: 1, seq }));
        assert_eq!(hits, expected, "{name}");
    }
}

pub fn unknown_run_is_refused(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let err = store
            .add_spans(&LeaseId::new("ghost"), 1, &[fp("abc defgh")])
            .unwrap_err();
        assert!(
            matches!(err, AuditError::UnknownLease(_)),
            "{name}: {err:?}"
        );
    }
}

pub fn run_is_capped_and_oldest_results_go_first(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let r = run(store.as_ref(), "run-cap");
        let set = |prefix: &str, n: usize| -> Vec<Fingerprint> {
            (0..n).map(|i| fp(&format!("{prefix}-{i}"))).collect()
        };
        let half = MAX_SPANS_PER_RUN / 2;
        store.add_spans(&r, 1, &set("a", half)).unwrap();
        store.add_spans(&r, 2, &set("b", half)).unwrap();
        // Full: one more result pushes out the whole oldest set, and only that one.
        store.add_spans(&r, 3, &set("c", 10)).unwrap();
        assert!(
            store.find_spans(&r, &[fp("a-0")]).unwrap().is_empty(),
            "{name}"
        );
        assert!(
            store.find_spans(&r, &[fp("a-17")]).unwrap().is_empty(),
            "{name}"
        );
        assert_eq!(
            store.find_spans(&r, &[fp("b-0"), fp("c-9")]).unwrap().len(),
            2,
            "{name}"
        );
    }
}

pub fn revoking_the_run_ends_its_index_and_a_child_does_not(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let root = run(store.as_ref(), "root");
        let child = LeaseId::new("child");
        store
            .register(&child, Some(&root), t0() + Duration::hours(1))
            .unwrap();
        store.add_spans(&root, 3, &[fp("from a result")]).unwrap();
        store.revoke(&child, "test", t0()).unwrap();
        assert_eq!(
            store
                .find_spans(&root, &[fp("from a result")])
                .unwrap()
                .len(),
            1,
            "{name}: revoking a hop below the root keeps the run's index"
        );
        store.revoke(&root, "test", t0()).unwrap();
        assert!(
            store
                .find_spans(&root, &[fp("from a result")])
                .unwrap()
                .is_empty(),
            "{name}"
        );
    }
}

/// What the stores write keeps the run's span count equal to its index: no mismatch after
/// adds, evictions past the cap and a revocation.
pub fn span_counts_match_their_index(f: &dyn Factory) {
    for (name, store) in stores(f) {
        assert!(store.span_count_mismatches().unwrap().is_empty(), "{name}");
        let r1 = run(store.as_ref(), "run-1");
        let r2 = run(store.as_ref(), "run-2");
        let many: Vec<Fingerprint> = (0..MAX_SPANS_PER_RUN + 5)
            .map(|i| fp(&format!("v{i}")))
            .collect();
        store.add_spans(&r1, 1, &many[..10]).unwrap();
        store.add_spans(&r1, 2, &many[10..]).unwrap();
        store.add_spans(&r2, 3, &[fp("x")]).unwrap();
        assert!(store.span_count_mismatches().unwrap().is_empty(), "{name}");
        store.revoke(&r1, "done", t0()).unwrap();
        assert!(store.span_count_mismatches().unwrap().is_empty(), "{name}");
    }
}
