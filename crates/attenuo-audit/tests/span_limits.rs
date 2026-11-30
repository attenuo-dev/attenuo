//! The limits of a run's span index at their boundaries, for both stores: the per-run cap
//! ([`MAX_SPANS_PER_RUN`]), oldest-`seq`-first eviction of whole results, a result's own
//! earlier set counted toward the cap when the same `seq` is added again, duplicates counted
//! once, an oversized result cut to its first fingerprints, an empty result a no-op, and the
//! same behaviour across a restart and on a file whose index an older schema wrote.
//!
//! Every test compares the store with a small model of the rule written out here, so a change
//! to how the store counts or evicts (not just whether it stays under the cap) fails a test.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use attenuo_audit::{
    AuditError, LeaseRegistry, LeaseStore, MemoryLeaseStore, RunState, SpanHit, SqliteLeaseStore,
    StoreRetention, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use common::t0;
use time::Duration;

const MAX: usize = MAX_SPANS_PER_RUN;

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

fn texts(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}-{i}")).collect()
}

fn run(store: &dyn LeaseStore, id: &str) -> LeaseId {
    let lease = LeaseId::new(id);
    store
        .register(&lease, None, t0() + Duration::hours(1))
        .unwrap();
    lease
}

fn stores() -> Vec<(&'static str, Box<dyn LeaseStore>)> {
    vec![
        ("memory", Box::new(MemoryLeaseStore::new())),
        (
            "sqlite",
            Box::new(SqliteLeaseStore::open_in_memory().unwrap()),
        ),
    ]
}

/// The rule of `RunState::add_spans`, written out: distinct fingerprints in first-seen order,
/// cut to the cap; nothing for an empty set; otherwise, with every stored result counted
/// (the one at `seq` too), drop the oldest results whole while the run plus the new set would
/// pass the cap, then replace the set at `seq`.
#[derive(Default)]
struct Model {
    by_seq: BTreeMap<u64, Vec<String>>,
    /// Every text ever added, so absence is checked too.
    seen: BTreeSet<String>,
}

impl Model {
    fn add(&mut self, seq: u64, spans: &[String]) {
        let mut distinct = BTreeSet::new();
        let mut set: Vec<String> = spans
            .iter()
            .filter(|t| distinct.insert((*t).clone()))
            .cloned()
            .collect();
        set.truncate(MAX);
        self.seen.extend(set.iter().cloned());
        if set.is_empty() {
            return;
        }
        let mut total: usize = self.by_seq.values().map(Vec::len).sum();
        let mut evict = Vec::new();
        for (s, v) in &self.by_seq {
            if total + set.len() <= MAX {
                break;
            }
            total -= v.len();
            evict.push(*s);
        }
        for s in evict {
            self.by_seq.remove(&s);
        }
        self.by_seq.insert(seq, set);
    }

    fn total(&self) -> usize {
        self.by_seq.values().map(Vec::len).sum()
    }

    fn seqs(&self) -> Vec<u64> {
        self.by_seq.keys().copied().collect()
    }

    /// What `find_spans` must return for `probes`.
    fn hits(&self, probes: &[&String]) -> Vec<SpanHit> {
        // Text to the seqs that hold it, ascending (`by_seq` is walked in order).
        let mut holders: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for (s, v) in &self.by_seq {
            for t in v {
                holders.entry(t.as_str()).or_default().push(*s);
            }
        }
        let mut out = Vec::new();
        for (probe, t) in probes.iter().enumerate() {
            if let Some(seqs) = holders.get(t.as_str()) {
                out.extend(
                    seqs.iter()
                        .take(MAX_SEQS_PER_PROBE)
                        .map(|&seq| SpanHit { probe, seq }),
                );
            }
        }
        out
    }
}

fn add(store: &dyn LeaseStore, model: &mut Model, r: &LeaseId, seq: u64, spans: &[String]) {
    let fps: Vec<Fingerprint> = spans.iter().map(|t| fp(t)).collect();
    store.add_spans(r, seq, &fps).unwrap();
    model.add(seq, spans);
}

/// The store's index of `r` is the model's: every text ever added is found under exactly the
/// results the model holds it in (lowest `seq`s first, at most [`MAX_SEQS_PER_PROBE`]).
fn check(store: &dyn LeaseStore, model: &Model, r: &LeaseId, what: &str) {
    let probes: Vec<&String> = model.seen.iter().collect();
    let mut found = Vec::new();
    for (i, chunk) in probes.chunks(20_000).enumerate() {
        let fps: Vec<Fingerprint> = chunk.iter().map(|t| fp(t)).collect();
        found.extend(
            store
                .find_spans(r, &fps)
                .unwrap()
                .into_iter()
                .map(|h| SpanHit {
                    probe: h.probe + i * 20_000,
                    seq: h.seq,
                }),
        );
    }
    let expected = model.hits(&probes);
    if found != expected {
        let at = found
            .iter()
            .zip(&expected)
            .position(|(a, b)| a != b)
            .unwrap_or(found.len().min(expected.len()));
        panic!(
            "{what}: the index is not the model's: {} hits, {} expected, first difference at \
             {at}: {:?} against {:?}",
            found.len(),
            expected.len(),
            found.get(at),
            expected.get(at).map(|h| (h, probes[h.probe])),
        );
    }
}

/// The rows of `r` in a SQLite store, per `seq`: `(seq, rows)`.
fn sqlite_counts(store: &SqliteLeaseStore, r: &LeaseId) -> Vec<(u64, usize)> {
    store
        .with_connection(|c| {
            let mut stmt = c.prepare(
                "SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 GROUP BY seq ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([&r.0], |row| {
                    Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as usize))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn model_counts(model: &Model) -> Vec<(u64, usize)> {
    model.by_seq.iter().map(|(s, v)| (*s, v.len())).collect()
}

#[test]
fn exactly_at_the_cap_nothing_goes_and_one_over_drops_the_oldest_result() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        add(s, &mut m, &r, 10, &texts("a", MAX - 5));
        add(s, &mut m, &r, 20, &texts("b", 5));
        assert_eq!((m.total(), m.seqs()), (MAX, vec![10, 20]), "{name}");
        check(s, &m, &r, &format!("{name}: exactly at the cap"));

        // One over: the oldest result goes, whole, and only that one.
        add(s, &mut m, &r, 30, &texts("c", 1));
        assert_eq!(m.seqs(), vec![20, 30], "{name}");
        check(s, &m, &r, &format!("{name}: one over"));

        // Up to the cap again with room left: nothing goes.
        add(s, &mut m, &r, 40, &texts("d", MAX - 6));
        assert_eq!((m.total(), m.seqs()), (MAX, vec![20, 30, 40]), "{name}");
        check(s, &m, &r, &format!("{name}: refilled"));
    }
}

#[test]
fn a_new_result_at_the_cap_drops_the_lowest_seq_not_the_first_added() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        // Added newest first.
        add(s, &mut m, &r, 300, &texts("c", MAX / 2));
        add(s, &mut m, &r, 200, &texts("b", MAX / 4));
        add(s, &mut m, &r, 100, &texts("a", MAX / 4));
        add(s, &mut m, &r, 50, &texts("z", 1));
        // The new result has the lowest seq, but the stored result with the lowest seq goes.
        assert_eq!(m.seqs(), vec![50, 200, 300], "{name}");
        check(s, &m, &r, name);
    }
}

/// Adding a `seq` that is stored already counts its old set toward the cap, so the eviction
/// can take more than replacing the set alone would need, and can take the set itself.
#[test]
fn adding_a_stored_seq_again_counts_its_old_set() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        add(s, &mut m, &r, 1, &texts("a", 10));
        add(s, &mut m, &r, 2, &texts("b", MAX - 10));
        // Replacing seq 2 by a set of the same size would fit, but its old set counts: seq 1
        // goes, then seq 2's old set, then the new one is written.
        add(s, &mut m, &r, 2, &texts("b2", MAX - 10));
        assert_eq!(m.seqs(), vec![2], "{name}");
        check(s, &m, &r, &format!("{name}: replaced the newest"));

        // The oldest set is the one being replaced: it goes first, and the rest stay.
        let r = run(s, "run-2");
        let mut m = Model::default();
        add(s, &mut m, &r, 1, &texts("p", MAX / 2));
        add(s, &mut m, &r, 2, &texts("q", MAX / 2));
        add(s, &mut m, &r, 1, &texts("p2", 3));
        assert_eq!(m.seqs(), vec![1, 2], "{name}");
        check(s, &m, &r, &format!("{name}: replaced the oldest"));

        // Under the cap, a replacement just replaces.
        add(s, &mut m, &r, 2, &texts("q2", 7));
        assert_eq!(m.total(), 10, "{name}");
        check(s, &m, &r, &format!("{name}: replaced under the cap"));
    }
}

#[test]
fn duplicates_count_once_and_an_oversized_result_keeps_its_first_fingerprints() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        // Each of MAX - 2 texts twice: MAX - 2 distinct, so a 2 more fill the run exactly.
        let mut doubled = texts("d", MAX - 2);
        doubled.extend(texts("d", MAX - 2));
        add(s, &mut m, &r, 1, &doubled);
        add(s, &mut m, &r, 2, &texts("e", 2));
        assert_eq!((m.total(), m.seqs()), (MAX, vec![1, 2]), "{name}");
        check(s, &m, &r, &format!("{name}: duplicates"));

        // More distinct fingerprints than the cap: the first MAX are kept, every other
        // result goes.
        let mut big = texts("big", MAX + 5);
        big.insert(3, "big-0".into());
        add(s, &mut m, &r, 3, &big);
        assert_eq!((m.total(), m.seqs()), (MAX, vec![3]), "{name}");
        check(s, &m, &r, &format!("{name}: oversized"));
        assert!(
            s.find_spans(&r, &[fp(&format!("big-{}", MAX))])
                .unwrap()
                .is_empty(),
            "{name}: past the cap"
        );
    }
}

#[test]
fn an_empty_result_changes_nothing_and_an_unknown_run_is_refused_first() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        add(s, &mut m, &r, 1, &texts("a", MAX));
        // An empty set at a stored seq and at a new one: nothing goes, nothing changes.
        add(s, &mut m, &r, 1, &[]);
        add(s, &mut m, &r, 2, &[]);
        assert_eq!(m.seqs(), vec![1], "{name}");
        check(s, &m, &r, name);
        for spans in [Vec::new(), vec![fp("x y z w v")]] {
            let err = s.add_spans(&LeaseId::new("ghost"), 1, &spans).unwrap_err();
            assert!(
                matches!(err, AuditError::UnknownLease(_)),
                "{name}: {err:?}"
            );
        }
        check(s, &m, &r, &format!("{name}: after the refusals"));
    }
}

/// Ten thousand two-fingerprint results fill a run exactly; then each new result drops just
/// enough of the lowest seqs, and a result that fits drops none.
#[test]
fn a_run_of_many_small_results_drops_just_enough_of_the_lowest_seqs() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let other = run(s, "other");
        let mut m = Model::default();
        let mut o = Model::default();
        add(s, &mut o, &other, 1, &texts("other", 3));
        // Out of order: odd seqs rising, then even seqs falling.
        let n = (MAX / 2) as u64;
        let order: Vec<u64> = (1..=n)
            .filter(|q| q % 2 == 1)
            .chain((1..=n).rev().filter(|q| q % 2 == 0))
            .collect();
        for q in order {
            add(s, &mut m, &r, q, &[format!("x{q}"), format!("y{q}")]);
        }
        assert_eq!(m.total(), MAX, "{name}");
        add(s, &mut m, &r, n + 1, &texts("three", 3));
        assert_eq!(m.seqs()[..2], [3, 4], "{name}: seqs 1 and 2 went");
        add(s, &mut m, &r, n + 2, &texts("one", 1));
        assert_eq!(m.seqs()[0], 3, "{name}: a result that fits drops none");
        add(s, &mut m, &r, n + 3, &texts("wide", 5));
        assert_eq!(m.seqs()[0], 6, "{name}");
        check(s, &m, &r, name);
        check(s, &o, &other, &format!("{name}: another run is untouched"));
    }
}

/// A long run of mixed results (sizes from 0 to past the per-result cap of real results, some
/// seqs added again, some fingerprints shared between results) stays equal to the model.
#[test]
fn a_long_mixed_run_matches_the_rule() {
    for (name, store) in stores() {
        let s = store.as_ref();
        let r = run(s, "run");
        let mut m = Model::default();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for i in 0..400u64 {
            let size = match next() % 10 {
                0 => 0,
                1 => 1_500 + (next() % 2_500) as usize,
                _ => 1 + (next() % 60) as usize,
            };
            let seq = if next() % 7 == 0 && i > 0 {
                1 + next() % i
            } else {
                i + 1
            };
            let mut spans = texts(&format!("r{i}"), size);
            if size > 0 && next() % 3 == 0 {
                spans.push(format!("shared-{}", next() % 5));
            }
            add(s, &mut m, &r, seq, &spans);
            if i % 50 == 49 {
                check(s, &m, &r, &format!("{name}: after {i}"));
            }
        }
        check(s, &m, &r, &format!("{name}: at the end"));
    }
}

#[test]
fn sqlite_stores_exactly_the_rows_of_the_rule() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let r = run(&store, "run");
    let mut m = Model::default();
    add(&store, &mut m, &r, 5, &texts("a", MAX - 1));
    add(&store, &mut m, &r, 6, &texts("b", 1));
    assert_eq!(sqlite_counts(&store, &r), model_counts(&m));
    add(&store, &mut m, &r, 4, &texts("c", 2));
    assert_eq!(sqlite_counts(&store, &r), vec![(4, 2), (6, 1)]);
    for q in 7..2_000 {
        add(
            &store,
            &mut m,
            &r,
            q,
            &texts(&format!("n{q}"), 1 + (q as usize % 23)),
        );
    }
    assert_eq!(sqlite_counts(&store, &r), model_counts(&m));
    let total: usize = store
        .with_connection(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM run_spans", [], |r| r.get::<_, i64>(0))?)
        })
        .unwrap() as usize;
    assert_eq!(total, m.total());
}

/// Run `steps` against a file store, reopening it between every two; the index after each
/// reopen is the model's.
fn across_reopens(path: &Path, rewind: impl Fn(&Path)) {
    let mut m = Model::default();
    let r = LeaseId::new("run");
    {
        let store = SqliteLeaseStore::open(path).unwrap();
        run(&store, "run");
        add(&store, &mut m, &r, 1, &texts("a", MAX / 2));
        add(&store, &mut m, &r, 2, &texts("b", MAX / 2 - 3));
    }
    rewind(path);
    {
        let store = SqliteLeaseStore::open(path).unwrap();
        check(&store, &m, &r, "after the first reopen");
        // Exactly full, then one over.
        add(&store, &mut m, &r, 3, &texts("c", 3));
        assert_eq!(m.total(), MAX);
        assert_eq!(sqlite_counts(&store, &r), model_counts(&m));
    }
    rewind(path);
    {
        let store = SqliteLeaseStore::open(path).unwrap();
        add(&store, &mut m, &r, 4, &texts("d", 1));
        assert_eq!(m.seqs(), vec![2, 3, 4]);
        assert_eq!(sqlite_counts(&store, &r), model_counts(&m));
        check(&store, &m, &r, "after the second reopen");
        // Revoking ends the index; a new run starts empty, under the same rule.
        store.revoke(&r, "test", t0()).unwrap();
        assert!(sqlite_counts(&store, &r).is_empty());
    }
    rewind(path);
    {
        let store = SqliteLeaseStore::open(path).unwrap();
        let r2 = run(&store, "run-2");
        let mut m2 = Model::default();
        add(&store, &mut m2, &r2, 1, &texts("e", MAX));
        add(&store, &mut m2, &r2, 2, &texts("f", 1));
        assert_eq!(m2.seqs(), vec![2]);
        assert_eq!(sqlite_counts(&store, &r2), model_counts(&m2));
        check(&store, &m2, &r2, "a new run after the revocation");
    }
}

#[test]
fn the_limits_hold_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    across_reopens(&dir.path().join("a.sqlite"), |_| {});
}

/// The same, with the file put back into the shape of schema version 9 (no span counts) before
/// every reopen: the index rows an older build wrote are counted as they are.
#[test]
fn the_limits_hold_on_a_file_whose_index_an_older_schema_wrote() {
    let dir = tempfile::tempdir().unwrap();
    across_reopens(&dir.path().join("a.sqlite"), |path| {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS run_spans_count_insert;
             DROP TRIGGER IF EXISTS run_spans_count_delete;
             DROP TRIGGER IF EXISTS run_spans_no_update;
             DROP TABLE IF EXISTS run_span_counts;
             PRAGMA user_version = 9;",
        )
        .unwrap();
    });
}

/// SQLite virtual machine steps one `add_spans` call takes, counted with a progress handler
/// that fires on every step, so the count is the same on every machine and every run.
fn vm_steps(store: &SqliteLeaseStore, r: &LeaseId, seq: u64, spans: &[Fingerprint]) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    let steps = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&steps);
    store
        .with_connection(move |c| {
            c.progress_handler(
                1,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )?;
            Ok(())
        })
        .unwrap();
    store.add_spans(r, seq, spans).unwrap();
    store
        .with_connection(|c| {
            c.progress_handler(0, None::<fn() -> bool>)?;
            Ok(())
        })
        .unwrap();
    steps.load(Ordering::Relaxed)
}

/// The work of one tool result's `add_spans` does not grow with the run. Adding a ten-span
/// result to a run of 1,000 results takes the steps it takes on a run of ten (nothing goes
/// in either); on a run at the cap (2,000 results) it also deletes the oldest result's ten
/// rows, which is the only extra. Before the span counts the steps grew with the run's rows:
/// about 1,300, 93,000 and 186,000 for these three runs, because the eviction check read
/// every stored span.
#[test]
fn adding_a_result_costs_the_same_on_a_full_run_as_on_a_small_one() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let fps = |prefix: &str, n: usize| -> Vec<Fingerprint> {
        texts(prefix, n).iter().map(|t| fp(t)).collect()
    };
    let per = 10;
    let measure = |id: &str, results: u64| -> u64 {
        let r = run(&store, id);
        for q in 1..=results {
            store
                .add_spans(&r, q, &fps(&format!("{id}-{q}"), per))
                .unwrap();
        }
        // The median of three calls, each adding one more result.
        let mut steps: Vec<u64> = (1..=3)
            .map(|k| vm_steps(&store, &r, results + k, &fps(&format!("{id}-new{k}"), per)))
            .collect();
        steps.sort_unstable();
        steps[1]
    };
    let small = measure("small", 10);
    let half = measure("half", (MAX / per / 2) as u64);
    let full = measure("full", (MAX / per) as u64);
    assert!(small > 0, "the progress handler counted nothing");
    println!("vm steps per add_spans: small {small}, half {half}, full {full}");
    // Within a tenth for the same work; the full run's deletes take about as much again.
    assert!(
        half <= small + small / 10 && full <= 3 * small,
        "steps grow with the run: small {small}, half {half}, full {full}"
    );
}

/// `(chain_id, spans)` rows, ordered by `chain_id`.
type Counts = Vec<(String, i64)>;

/// `(chain_id, spans)` of `run_span_counts`, and the same counted from `run_spans`.
fn counts_and_rows(store: &SqliteLeaseStore) -> (Counts, Counts) {
    let read = |sql: &str| {
        store
            .with_connection(|c| {
                let mut stmt = c.prepare(sql)?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    };
    (
        read("SELECT chain_id, spans FROM run_span_counts ORDER BY chain_id"),
        read("SELECT chain_id, COUNT(*) FROM run_spans GROUP BY chain_id ORDER BY chain_id"),
    )
}

fn assert_counts_match(store: &SqliteLeaseStore, what: &str) {
    let (counts, rows) = counts_and_rows(store);
    assert_eq!(counts, rows, "{what}");
}

/// Every writer of `run_spans` keeps `run_span_counts` equal to it: adds with and without
/// eviction, a seq added again, revocation, the registry's prune, and plain SQL; an update of
/// an index row is refused, and a failed write leaves both as they were.
#[test]
fn sqlite_span_counts_follow_every_write() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    let b = run(&store, "run-b");
    let mut ma = Model::default();
    let mut mb = Model::default();
    add(&store, &mut ma, &a, 1, &texts("a1", MAX - 3));
    add(&store, &mut mb, &b, 1, &texts("b1", 40));
    assert_counts_match(&store, "two runs");
    add(&store, &mut ma, &a, 2, &texts("a2", 5));
    add(&store, &mut ma, &a, 2, &texts("a2b", 7));
    add(&store, &mut mb, &b, 1, &texts("b1b", 4));
    assert_counts_match(&store, "evicted and replaced");
    assert_eq!(
        counts_and_rows(&store).0,
        vec![("run-a".to_string(), 7), ("run-b".to_string(), 4)]
    );

    // Plain SQL, as a restore or an operator's repair would write.
    store
        .with_connection(|c| {
            c.execute_batch(
                "INSERT INTO run_spans VALUES ('run-b', x'00', 9), ('run-c', x'01', 1);
                 DELETE FROM run_spans WHERE chain_id = 'run-c';",
            )?;
            Ok(())
        })
        .unwrap();
    assert_counts_match(&store, "plain SQL");
    let update = store.with_connection(|c| {
        Ok(c.execute("UPDATE run_spans SET chain_id = 'run-a' WHERE seq = 9", [])?)
    });
    assert!(update.is_err(), "{update:?}");
    assert_counts_match(&store, "a refused update");

    store.revoke(&a, "test", t0()).unwrap();
    assert_counts_match(&store, "revoked");
    assert_eq!(counts_and_rows(&store).0, vec![("run-b".to_string(), 5)]);

    // The registry's prune deletes the expired run with its index.
    let after = t0() + Duration::hours(3);
    while !store
        .prune_leases(after, Duration::seconds(1), 100)
        .unwrap()
        .wrapped
    {}
    assert_counts_match(&store, "pruned");
    assert!(counts_and_rows(&store).0.is_empty());
}

/// The plans of the two reads: the run's size by its primary key, and the oldest results in
/// `seq` order from the `(chain_id, seq)` index with no sort or temporary table, so the rows
/// come one result at a time and the read stops where the drop does.
#[test]
fn sqlite_reads_the_count_by_key_and_the_oldest_results_in_index_order() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let plan = |sql: &str| -> Vec<String> {
        store
            .with_connection(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = stmt
                    .query_map(["run"], |r| r.get::<_, String>(3))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    };
    assert_eq!(
        plan("SELECT spans FROM run_span_counts WHERE chain_id = ?1"),
        ["SEARCH run_span_counts USING PRIMARY KEY (chain_id=?)"]
    );
    assert_eq!(
        plan("SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 GROUP BY seq ORDER BY seq"),
        ["SEARCH run_spans USING COVERING INDEX run_spans_seq_idx (chain_id=?)"]
    );
}
