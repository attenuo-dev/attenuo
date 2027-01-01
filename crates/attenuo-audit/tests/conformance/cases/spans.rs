//! Plan item 4 (spans): the span index of a run. Spans found by run, at most the lowest seqs
//! per probe, an unknown run refused, the per-run cap evicting the oldest results first, and
//! the index ending with a revoked run. Moved here from `tests/spans.rs`, unchanged but for
//! the store they open.

use attenuo_audit::{
    AuditError, RunLabel, SpanHit, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN, MESSAGE_SPAN_ROOM,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use time::Duration;

use crate::common::t0;
use crate::factory::{Factory, Leases};
use crate::harness::stores;

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

fn run(store: &dyn Leases, id: &str) -> LeaseId {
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

/// The spans of a message an upstream sent on its own evict nothing: they are kept only while
/// the run holds at most `MESSAGE_SPAN_ROOM`, the first that fit, so a result's spans are
/// never pushed out by messages. A result still evicts the oldest sets, a message's among
/// them, and the count stays right.
pub fn message_spans_evict_nothing_and_keep_to_their_room(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let r = run(store.as_ref(), "run-messages");
        let set = |prefix: &str, n: usize| -> Vec<Fingerprint> {
            (0..n).map(|i| fp(&format!("{prefix}-{i}"))).collect()
        };
        // An unknown run is refused, and nothing is kept of no spans.
        assert!(
            matches!(
                store.add_message_spans(&LeaseId::new("ghost"), 1, &set("g", 1)),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        assert_eq!(store.add_message_spans(&r, 1, &[]).unwrap(), 0, "{name}");
        // A result, then messages up to the room: the last message is cut to what is left.
        store.add_spans(&r, 1, &set("result", 100)).unwrap();
        assert_eq!(
            store
                .add_message_spans(&r, 2, &set("m2", MESSAGE_SPAN_ROOM - 150))
                .unwrap(),
            MESSAGE_SPAN_ROOM - 150,
            "{name}"
        );
        assert_eq!(
            store.add_message_spans(&r, 3, &set("m3", 80)).unwrap(),
            50,
            "{name}: only what is left of the room"
        );
        assert_eq!(
            store.find_spans(&r, &[fp("m3-49"), fp("m3-50")]).unwrap(),
            vec![SpanHit { probe: 0, seq: 3 }],
            "{name}"
        );
        // Full room: nothing more of a message is kept, and nothing is evicted for it.
        assert_eq!(
            store.add_message_spans(&r, 4, &set("m4", 10)).unwrap(),
            0,
            "{name}"
        );
        assert!(store.find_spans(&r, &[fp("m4-0")]).unwrap().is_empty());
        assert_eq!(
            store
                .find_spans(&r, &[fp("result-0"), fp("result-99")])
                .unwrap()
                .len(),
            2,
            "{name}: the result's spans stay"
        );
        // Results fill the rest; then the next result evicts the oldest set, the result
        // stored first, and later the messages' sets, as for any result.
        store
            .add_spans(&r, 5, &set("r5", MAX_SPANS_PER_RUN - MESSAGE_SPAN_ROOM))
            .unwrap();
        assert_eq!(
            store.find_spans(&r, &[fp("result-0")]).unwrap().len(),
            1,
            "{name}: the run is full and nothing was evicted yet"
        );
        assert!(store.span_count_mismatches().unwrap().is_empty(), "{name}");
        store.add_spans(&r, 6, &set("r6", 10)).unwrap();
        assert!(
            store.find_spans(&r, &[fp("result-0")]).unwrap().is_empty(),
            "{name}"
        );
        assert!(store.span_count_mismatches().unwrap().is_empty(), "{name}");
    }
}

/// The index of a run says when it does not hold all: every label of the run gets `left_out`
/// with the write that takes an older result out, keeps only the first of a result's
/// fingerprints, or has no room for all of a message. Nothing else sets it: not a run filled to
/// the cap, not a result written again at its own `seq`, not another run's full index.
pub fn a_run_says_when_its_index_does_not_hold_all(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let fps = |p: &str, n: usize| -> Vec<Fingerprint> {
            (0..n).map(|i| fp(&format!("{p}-{i}"))).collect()
        };
        let start = |id: &str| {
            let r = run(store.as_ref(), id);
            for (i, source) in ["web/read", "mail/read"].into_iter().enumerate() {
                let label = RunLabel {
                    source: source.into(),
                    decision_id: format!("d-{i}"),
                    seq: i as u64 + 1,
                    at: t0(),
                    left_out: false,
                };
                store.add_label(&r, &label).unwrap();
            }
            r
        };
        let marks = |r: &LeaseId| -> Vec<bool> {
            let labels = store.labels(r).unwrap();
            labels.iter().map(|l| l.left_out).collect()
        };
        let (none, all) = (vec![false, false], vec![true, true]);
        let quiet = start("quiet");

        // Full to the last fingerprint, duplicates counted once: all of it is held.
        let evicted = start("evicted");
        let mut first = fps("a", MAX_SPANS_PER_RUN - 5);
        first.extend(fps("a", 7));
        store.add_spans(&evicted, 1, &first).unwrap();
        store.add_spans(&evicted, 2, &fps("b", 5)).unwrap();
        assert_eq!(marks(&evicted), none, "{name}: at the cap");
        // One more: the oldest result goes.
        store.add_spans(&evicted, 3, &fps("c", 1)).unwrap();
        assert_eq!(marks(&evicted), all, "{name}: one over");
        store.add_spans(&evicted, 4, &fps("d", 1)).unwrap();
        assert_eq!(marks(&evicted), all, "{name}: stays");

        // The only result that goes is the one written again.
        let again = start("again");
        store
            .add_spans(&again, 1, &fps("e", MAX_SPANS_PER_RUN))
            .unwrap();
        store
            .add_spans(&again, 1, &fps("f", MAX_SPANS_PER_RUN))
            .unwrap();
        assert_eq!(marks(&again), none, "{name}: written again");

        // One result over the cap by itself.
        let wide = start("wide");
        store
            .add_spans(&wide, 1, &fps("g", MAX_SPANS_PER_RUN + 1))
            .unwrap();
        assert_eq!(marks(&wide), all, "{name}: a result over the cap");

        // A message with room for all, then one with room for some, and one with none.
        for (id, extra) in [("some", 1), ("no-room", 0)] {
            let r = start(id);
            let fill = MESSAGE_SPAN_ROOM - extra;
            assert_eq!(
                store.add_message_spans(&r, 1, &fps("h", fill)).unwrap(),
                fill,
                "{name}"
            );
            assert_eq!(marks(&r), none, "{name} {id}: a message that fits");
            assert_eq!(store.add_message_spans(&r, 2, &[]).unwrap(), 0, "{name}");
            assert_eq!(
                marks(&r),
                none,
                "{name} {id}: a message with nothing to keep"
            );
            assert_eq!(
                store.add_message_spans(&r, 2, &fps("i", 2)).unwrap(),
                extra,
                "{name}"
            );
            assert_eq!(marks(&r), all, "{name} {id}: a message without room");
        }
        assert_eq!(marks(&quiet), none, "{name}: another run");
    }
}
