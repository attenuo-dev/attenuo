//! The span count of each run in the SQLite store (`run_span_counts`, schema version 10): each
//! of the three writers of `run_spans` keeps it equal to the rows (so forgetting the count in
//! any one of them fails a test here), and a count that is wrong is found, not trusted
//! silently: by `add_spans` where that costs nothing (repaired and logged), by the whole-file
//! comparison (`span_count_mismatches`, reported by `audit verify` and `audit backup`), and at
//! open (repaired and logged).

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use attenuo_audit::{
    backup, LeaseRegistry, RunState, SpanCountMismatch, SqliteLeaseStore, StoreRetention,
    MAX_SPANS_PER_RUN,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use common::t0;
use time::Duration;

const MAX: usize = MAX_SPANS_PER_RUN;

fn fps(prefix: &str, n: usize) -> Vec<Fingerprint> {
    (0..n)
        .map(|i| Fingerprint::of(FingerprintKind::Leaf, &format!("{prefix}-{i}")))
        .collect()
}

fn run(store: &SqliteLeaseStore, id: &str) -> LeaseId {
    let lease = LeaseId::new(id);
    store
        .register(&lease, None, t0() + Duration::hours(1))
        .unwrap();
    lease
}

fn sql(store: &SqliteLeaseStore, batch: &str) {
    store
        .with_connection(|c| Ok(c.execute_batch(batch)?))
        .unwrap();
}

/// `(chain_id, count)` rows, ordered by `chain_id`.
type Counts = Vec<(String, i64)>;

/// What `run_span_counts` records, and the same counted from `run_spans`.
fn recorded_and_counted(store: &SqliteLeaseStore) -> (Counts, Counts) {
    let read = |q: &str| {
        store
            .with_connection(|c| {
                let mut stmt = c.prepare(q)?;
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

#[track_caller]
fn assert_counts_right(store: &SqliteLeaseStore, what: &str) {
    let (recorded, counted) = recorded_and_counted(store);
    assert_eq!(recorded, counted, "{what}");
    assert_eq!(
        store.span_count_mismatches().unwrap(),
        Vec::new(),
        "{what}: the whole-file check"
    );
}

fn seqs(store: &SqliteLeaseStore, r: &LeaseId) -> Vec<i64> {
    store
        .with_connection(|c| {
            let mut stmt =
                c.prepare("SELECT DISTINCT seq FROM run_spans WHERE chain_id = ?1 ORDER BY seq")?;
            let rows = stmt
                .query_map([&r.0], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
}

/// The text the code under `f` logged, at every level.
fn logged<R>(f: impl FnOnce() -> R) -> (R, String) {
    #[derive(Clone)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf(Arc::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

// --- each writer keeps the count ---------------------------------------------------------

/// `add_spans`: a first result, a second, an eviction, the same seq again, a set with
/// duplicates and the same set again. Without the count write in `add_spans` the first check
/// fails.
#[test]
fn add_spans_writes_the_count() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    let b = run(&store, "run-b");
    store.add_spans(&a, 1, &fps("a1", 40)).unwrap();
    assert_counts_right(&store, "a first result");
    store.add_spans(&b, 1, &fps("b1", 3)).unwrap();
    store.add_spans(&a, 2, &fps("a2", MAX - 50)).unwrap();
    assert_counts_right(&store, "a second result");
    store.add_spans(&a, 3, &fps("a3", 20)).unwrap();
    assert_eq!(seqs(&store, &a), [2, 3]);
    assert_counts_right(&store, "an eviction");
    store.add_spans(&a, 3, &fps("a3b", 5)).unwrap();
    assert_counts_right(&store, "a seq replaced");
    // Each fingerprint twice: counted once, and the same set again changes nothing.
    let mut twice = fps("d", 7);
    twice.extend(fps("d", 7));
    store.add_spans(&b, 2, &twice).unwrap();
    store.add_spans(&b, 2, &twice).unwrap();
    let (recorded, _) = recorded_and_counted(&store);
    assert_eq!(recorded[1], ("run-b".to_string(), 10));
    assert_counts_right(&store, "duplicates");
    // An empty set writes nothing.
    store.add_spans(&a, 9, &[]).unwrap();
    assert_counts_right(&store, "an empty set");
}

/// Revocation: the revoked run's count goes with its rows, another run's stays. Without the
/// count delete in `revoke_subtree` this fails.
#[test]
fn revocation_deletes_the_runs_counts() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    let b = run(&store, "run-b");
    let child = LeaseId::new("child");
    store
        .register(&child, Some(&a), t0() + Duration::hours(1))
        .unwrap();
    store.add_spans(&a, 1, &fps("a", 12)).unwrap();
    store.add_spans(&b, 1, &fps("b", 4)).unwrap();
    store.revoke(&child, "test", t0()).unwrap();
    assert_counts_right(&store, "a child revoked");
    store.revoke(&a, "test", t0()).unwrap();
    assert_counts_right(&store, "the run revoked");
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-b".to_string(), 4)]
    );
}

/// The registry's prune: an expired run goes with its index and its count. Without the count
/// delete in the prune this fails.
#[test]
fn the_prune_deletes_the_runs_counts() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 12)).unwrap();
    let later = LeaseId::new("run-later");
    store
        .register(&later, None, t0() + Duration::days(30))
        .unwrap();
    store.add_spans(&later, 1, &fps("l", 2)).unwrap();
    while !store
        .prune_leases(t0() + Duration::hours(3), Duration::seconds(1), 100)
        .unwrap()
        .wrapped
    {}
    assert_counts_right(&store, "pruned");
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-later".to_string(), 2)]
    );
}

/// An index row is never updated: the trigger refuses it, and nothing changes.
#[test]
fn an_update_of_an_index_row_is_refused() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 3)).unwrap();
    let err = store
        .with_connection(|c| {
            Ok(c.execute(
                "UPDATE run_spans SET chain_id = 'run-b' WHERE chain_id = 'run-a'",
                [],
            )?)
        })
        .unwrap_err();
    assert!(err.to_string().contains("never updated"), "{err}");
    assert_counts_right(&store, "after the refused update");
}

// --- a wrong count is found ----------------------------------------------------------------

/// No count row for a run with rows: `add_spans` sees it, counts the run, logs an error, and
/// decides with the right total (a run at the cap still drops its oldest result).
#[test]
fn a_missing_count_row_is_recounted_by_add_spans() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", MAX / 2)).unwrap();
    store.add_spans(&a, 2, &fps("b", MAX / 2)).unwrap();
    sql(&store, "DELETE FROM run_span_counts");
    assert_eq!(
        store.span_count_mismatches().unwrap(),
        vec![SpanCountMismatch {
            chain_id: "run-a".into(),
            counted: MAX as u64,
            recorded: 0
        }]
    );
    let ((), log) = logged(|| store.add_spans(&a, 3, &fps("c", 1)).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("chain_id=run-a"), "{log}");
    assert!(log.contains("recorded=None"), "{log}");
    assert!(log.contains(&format!("counted={MAX}")), "{log}");
    assert!(log.contains("no count row"), "{log}");
    assert_eq!(
        seqs(&store, &a),
        [2, 3],
        "the oldest result went, as at the cap"
    );
    assert_counts_right(&store, "repaired");
}

/// A count higher than the run's rows, by more than the eviction can explain: the eviction
/// runs out of results, `add_spans` recounts, logs, and drops nothing that fits.
#[test]
fn a_count_too_high_is_recounted_when_the_eviction_runs_out() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 100)).unwrap();
    store.add_spans(&a, 2, &fps("b", 100)).unwrap();
    sql(
        &store,
        &format!(
            "UPDATE run_span_counts SET spans = {} WHERE chain_id = 'run-a'",
            MAX * 3
        ),
    );
    let ((), log) = logged(|| store.add_spans(&a, 3, &fps("c", 5)).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(
        log.contains(&format!("recorded=Some({})", MAX * 3)),
        "{log}"
    );
    assert!(log.contains("counted=200"), "{log}");
    assert!(log.contains("higher than the run's rows"), "{log}");
    assert_eq!(seqs(&store, &a), [1, 2, 3], "nothing was dropped");
    assert_counts_right(&store, "repaired");
}

/// A count lower than what one call deletes (here a seq added again): `add_spans` recounts,
/// logs, and redoes the call with the right total.
#[test]
fn a_count_too_low_is_recounted_when_a_call_deletes_more() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", MAX / 2)).unwrap();
    store.add_spans(&a, 2, &fps("b", MAX / 2)).unwrap();
    sql(
        &store,
        "UPDATE run_span_counts SET spans = 5 WHERE chain_id = 'run-a'",
    );
    // Adding seq 2 again deletes its 10,000 rows, more than the 5 recorded. With the right
    // total (20,000 + 6 over the cap) seq 1 goes first, as before the count was wrong.
    let ((), log) = logged(|| store.add_spans(&a, 2, &fps("b2", 6)).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("recorded=Some(5)"), "{log}");
    assert!(log.contains(&format!("counted={MAX}")), "{log}");
    assert!(log.contains("lower than the rows deleted"), "{log}");
    assert_eq!(seqs(&store, &a), [2]);
    assert_counts_right(&store, "repaired");
}

/// A count that is wrong in a way `add_spans` cannot see for free (a little low, or a little
/// high) is reported by the whole-file check and repaired, with an error logged, at the next
/// open. Two runs wrong by the same amount in opposite directions keep the sums equal: the
/// open does not see them, the whole-file check does.
#[test]
fn counts_add_spans_cannot_see_are_found_by_the_file_check_and_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let a = run(&store, "run-a");
        let b = run(&store, "run-b");
        store.add_spans(&a, 1, &fps("a", 50)).unwrap();
        store.add_spans(&b, 1, &fps("b", 50)).unwrap();
        sql(
            &store,
            "UPDATE run_span_counts SET spans = 47 WHERE chain_id = 'run-a';
             UPDATE run_span_counts SET spans = 53 WHERE chain_id = 'run-b';",
        );
        // A call that fits and deletes nothing does not look further.
        store.add_spans(&a, 2, &fps("a2", 1)).unwrap();
        let wrong = store.span_count_mismatches().unwrap();
        assert_eq!(
            wrong,
            vec![
                SpanCountMismatch {
                    chain_id: "run-a".into(),
                    counted: 51,
                    recorded: 48
                },
                SpanCountMismatch {
                    chain_id: "run-b".into(),
                    counted: 50,
                    recorded: 53
                },
            ]
        );
        // The copy check of `audit backup` reports the same runs.
        let report = backup(&path, &dir.path().join("copy.sqlite")).unwrap();
        assert!(!report.consistent());
        assert_eq!(report.span_count_problems, wrong);
    }
    // Equal sums: the open leaves them, and the whole-file check still reports them.
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(!log.contains("ERROR"), "{log}");
    assert_eq!(store.span_count_mismatches().unwrap().len(), 2);
    drop(store);

    // Unequal sums: the open recounts every run that differs, in one go, and logs each.
    sql_file(
        &path,
        "UPDATE run_span_counts SET spans = 40 WHERE chain_id = 'run-b'",
    );
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("chain_id=run-a"), "{log}");
    assert!(log.contains("recorded=48"), "{log}");
    assert!(log.contains("counted=51"), "{log}");
    assert!(log.contains("chain_id=run-b"), "{log}");
    assert_counts_right(&store, "repaired at open");
    // And the copy of a repaired file is consistent.
    let report = backup(&path, &dir.path().join("copy2.sqlite")).unwrap();
    assert!(report.consistent());
    assert!(report.span_count_problems.is_empty());
}

/// A count row for a run with no rows left, and rows of a run with no count row, both seen by
/// the whole-file check; the open repairs both (deleting the first).
#[test]
fn orphan_counts_and_uncounted_runs_are_found_and_repaired_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let a = run(&store, "run-a");
        store.add_spans(&a, 1, &fps("a", 3)).unwrap();
        sql(
            &store,
            "INSERT INTO run_span_counts VALUES ('run-gone', 9);
             DELETE FROM run_span_counts WHERE chain_id = 'run-a';",
        );
        assert_eq!(
            store.span_count_mismatches().unwrap(),
            vec![
                SpanCountMismatch {
                    chain_id: "run-a".into(),
                    counted: 3,
                    recorded: 0
                },
                SpanCountMismatch {
                    chain_id: "run-gone".into(),
                    counted: 0,
                    recorded: 9
                },
            ]
        );
    }
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(log.contains("chain_id=run-gone"), "{log}");
    assert_counts_right(&store, "repaired at open");
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-a".to_string(), 3)]
    );
}

/// A file whose counts agree opens without logging anything about them.
#[test]
fn a_file_whose_counts_agree_opens_quietly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let a = run(&store, "run-a");
        store.add_spans(&a, 1, &fps("a", 30)).unwrap();
    }
    let (_store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(!log.contains("span count"), "{log}");
}

fn sql_file(path: &Path, batch: &str) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(batch)
        .unwrap();
}
