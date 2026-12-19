//! The span count of each run in the SQLite store (`run_span_counts`, schema version 10): each
//! of the three writers of `run_spans` keeps it equal to the rows (so forgetting the count in
//! any one of them fails a test here), and a count that is wrong is found, not trusted
//! silently: by `add_spans` where that costs nothing (repaired and logged), by the whole-file
//! comparison (`span_count_mismatches`, reported by `audit verify` and `audit backup`), and at
//! open (repaired and logged).

mod common;
mod logs;

use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration as StdDuration;

use attenuo_audit::{
    backup, AuditError, LeaseRegistry, LeaseTree, RunState, SpanCountMismatch, SqliteLeaseStore,
    StoreRetention, MAX_SPANS_PER_RUN,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use common::t0;
use logs::logged;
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

/// `add_message_spans` goes through the same statements as `add_spans` and keeps the count: a
/// message on a run with no row yet, one that fills the messages' room, one past it (nothing
/// kept), the same seq again, and a result after them.
#[test]
fn add_message_spans_writes_the_count() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    assert_eq!(store.add_message_spans(&a, 1, &fps("m1", 30)).unwrap(), 30);
    assert_counts_right(&store, "a first message");
    let room = attenuo_audit::MESSAGE_SPAN_ROOM;
    assert_eq!(
        store.add_message_spans(&a, 2, &fps("m2", room)).unwrap(),
        room - 30
    );
    assert_counts_right(&store, "a message that fills the room");
    assert_eq!(store.add_message_spans(&a, 3, &fps("m3", 5)).unwrap(), 0);
    assert_counts_right(&store, "a message past the room");
    store.add_message_spans(&a, 1, &fps("m1b", 4)).unwrap();
    assert_counts_right(&store, "a seq replaced");
    store.add_spans(&a, 4, &fps("r4", 50)).unwrap();
    assert_counts_right(&store, "a result after the messages");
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
        .prune_leases(
            &common::dt(),
            t0() + Duration::hours(3),
            Duration::seconds(1),
            100,
        )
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
        vec![mismatch("run-a", MAX as u64, 0)]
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
/// high) is reported by the whole-file check and the backup check, and repaired, with an error
/// logged for each run, at the next open. That holds for two runs wrong by the same amount in
/// opposite directions too, whose counts still add up to the number of rows.
#[test]
fn counts_add_spans_cannot_see_are_found_by_the_file_check_and_repaired_at_open() {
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
            vec![mismatch("run-a", 51, 48), mismatch("run-b", 50, 53),]
        );
        // The sums agree (101 rows, 48 + 53 recorded): only a per-run check sees these.
        // The copy check of `audit backup` reports the same runs.
        let report = backup(&path, &dir.path().join("copy.sqlite")).unwrap();
        assert!(!report.consistent());
        assert_eq!(report.span_count_problems, wrong);
    }
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("chain_id=run-a"), "{log}");
    assert!(log.contains("recorded=48"), "{log}");
    assert!(log.contains("counted=51"), "{log}");
    assert!(log.contains("chain_id=run-b"), "{log}");
    assert!(log.contains("recorded=53"), "{log}");
    assert_counts_right(&store, "repaired at open");
    // And the copy of a repaired file is consistent.
    let report = backup(&path, &dir.path().join("copy2.sqlite")).unwrap();
    assert!(report.consistent());
    assert!(report.span_count_problems.is_empty());
}

fn mismatch(chain_id: &str, counted: u64, recorded: u64) -> SpanCountMismatch {
    SpanCountMismatch {
        chain_id: chain_id.into(),
        counted,
        recorded,
        recorded_unreadable: false,
    }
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
            "INSERT INTO run_span_counts (chain_id, spans) VALUES ('run-gone', 9);
             DELETE FROM run_span_counts WHERE chain_id = 'run-a';",
        );
        assert_eq!(
            store.span_count_mismatches().unwrap(),
            vec![mismatch("run-a", 3, 0), mismatch("run-gone", 0, 9)]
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

/// `n` index rows of `run` at `seq`, written straight with SQL (random hashes).
fn rows_sql(run: &str, seq: i64, n: usize) -> String {
    format!(
        "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n}) \
         INSERT INTO run_spans (chain_id, hash, seq) SELECT '{run}', randomblob(32), {seq} FROM k"
    )
}

// --- revocation of a subtree --------------------------------------------------------------

/// Spans stored under a descendant's id (the store takes any registered lease as a chain id;
/// the server only ever passes the root): revoking the root deletes that run's rows and count
/// too, and revoking only the child deletes only its own. Without the subtree in the count
/// delete of `revoke_subtree` this fails.
#[test]
fn revocation_deletes_the_counts_of_runs_keyed_by_a_descendant() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    let child = LeaseId::new("child");
    let grandchild = LeaseId::new("grandchild");
    store
        .register(&child, Some(&a), t0() + Duration::hours(1))
        .unwrap();
    store
        .register(&grandchild, Some(&child), t0() + Duration::hours(1))
        .unwrap();
    store.add_spans(&a, 1, &fps("a", 5)).unwrap();
    store.add_spans(&child, 1, &fps("c", 4)).unwrap();
    store.add_spans(&grandchild, 1, &fps("g", 3)).unwrap();
    store.revoke(&grandchild, "test", t0()).unwrap();
    assert_counts_right(&store, "the grandchild revoked");
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("child".to_string(), 4), ("run-a".to_string(), 5)]
    );
    store.revoke(&a, "test", t0()).unwrap();
    assert_counts_right(&store, "the root revoked");
    assert_eq!(recorded_and_counted(&store).0, Vec::new());
}

// --- the redo of add_spans ----------------------------------------------------------------

/// The redo counts the run inside its own transaction: rows that appear after the first try
/// was rolled back (here written in the redo's transaction, before its count) are in the
/// count it writes. A redo that used a count made before (outside its transaction) would write
/// 7 too few.
#[test]
fn the_redo_writes_from_the_count_made_in_its_own_transaction() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 100)).unwrap();
    store.add_spans(&a, 2, &fps("b", 100)).unwrap();
    sql(
        &store,
        "UPDATE run_span_counts SET spans = 5 WHERE chain_id = 'run-a'",
    );
    let extra = rows_sql("run-a", 3, 7);
    store.in_next_span_redo(true, move |c| c.execute_batch(&extra).unwrap());
    // Seq 2 again: deletes its 100 rows, more than the 5 recorded, so the call is redone.
    let ((), log) = logged(|| store.add_spans(&a, 2, &fps("b2", 6)).unwrap());
    assert!(log.contains("counted=207"), "{log}");
    assert_eq!(seqs(&store, &a), [1, 2, 3]);
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-a".to_string(), 100 + 6 + 7)]
    );
    assert_counts_right(&store, "redone");
}

/// A count still wrong after the redo's recount (here the rows change inside the redo, after
/// its count) fails the call with a storage error and writes nothing: neither try commits.
#[test]
fn a_second_disagreement_fails_closed() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 100)).unwrap();
    store.add_spans(&a, 2, &fps("b", 100)).unwrap();
    sql(
        &store,
        "UPDATE run_span_counts SET spans = 5 WHERE chain_id = 'run-a'",
    );
    // After the redo counts 200 rows, seq 2 grows to 250: adding seq 2 again deletes more
    // rows than the count just made.
    let extra = rows_sql("run-a", 2, 150);
    store.in_next_span_redo(false, move |c| c.execute_batch(&extra).unwrap());
    let (res, log) = logged(|| store.add_spans(&a, 2, &fps("b2", 6)));
    match res {
        Err(AuditError::Storage(m)) => {
            assert!(m.contains("run-a"), "{m}");
            assert!(m.contains("after a recount"), "{m}");
            assert!(m.contains("lower than the rows deleted"), "{m}");
        }
        other => panic!("expected a storage error, got {other:?}"),
    }
    assert!(log.contains("ERROR"), "{log}");
    // Nothing of either try stayed: the rows and the wrong count are as they were.
    assert_eq!(
        recorded_and_counted(&store),
        (
            vec![("run-a".to_string(), 5)],
            vec![("run-a".to_string(), 200)]
        )
    );
}

// --- values the table cannot hold ---------------------------------------------------------

/// The table refuses a count that is not a positive integer, though it is not `STRICT`: text,
/// a real, zero and a negative number.
#[test]
fn the_table_refuses_a_count_that_is_not_a_positive_integer() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    for v in ["'abc'", "99.5", "0", "-3", "NULL", "x'01'"] {
        let err = store
            .with_connection(|c| {
                Ok(c.execute(
                    &format!("INSERT INTO run_span_counts (chain_id, spans) VALUES ('run-x', {v})"),
                    [],
                )?)
            })
            .unwrap_err();
        assert!(err.to_string().contains("constraint failed"), "{v}: {err}");
    }
    // A text that is a whole number takes the column's integer affinity, and is kept.
    sql(
        &store,
        "INSERT INTO run_span_counts (chain_id, spans) VALUES ('run-x', '7')",
    );
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-x".to_string(), 7)]
    );
}

/// Counts written with the checks off (a file edited by hand): the whole-file check reports
/// each as a mismatch with no valid count, never as an error; `add_spans` recounts such a run;
/// and the open repairs the rest, logging each, instead of refusing to start.
#[test]
fn unreadable_counts_are_mismatches_repaired_not_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        for (i, id) in ["run-a", "run-b", "run-c", "run-d", "run-e"]
            .iter()
            .enumerate()
        {
            let r = run(&store, id);
            store.add_spans(&r, 1, &fps(id, i + 1)).unwrap();
        }
        sql(
            &store,
            "PRAGMA ignore_check_constraints = ON;
             UPDATE run_span_counts SET spans = 'abc' WHERE chain_id = 'run-a';
             UPDATE run_span_counts SET spans = 99.5 WHERE chain_id = 'run-b';
             UPDATE run_span_counts SET spans = 0 WHERE chain_id = 'run-c';
             UPDATE run_span_counts SET spans = -4 WHERE chain_id = 'run-d';
             UPDATE run_span_counts SET spans = 5.0 WHERE chain_id = 'run-e';
             PRAGMA ignore_check_constraints = OFF;",
        );
        let unreadable = |id: &str, counted| SpanCountMismatch {
            chain_id: id.into(),
            counted,
            recorded: 0,
            recorded_unreadable: true,
        };
        let wrong = store.span_count_mismatches().unwrap();
        // 5.0 is stored as the integer 5 (the column's affinity), which is run-e's true count
        // and so no mismatch.
        assert_eq!(
            wrong,
            vec![
                unreadable("run-a", 1),
                unreadable("run-b", 2),
                unreadable("run-c", 3),
                unreadable("run-d", 4),
            ]
        );
        // The backup's integrity check of the copy already refuses values that break the
        // table's check.
        let err = backup(&path, &dir.path().join("copy.sqlite")).unwrap_err();
        assert!(err.to_string().contains("CHECK constraint failed"), "{err}");
        // add_spans sees run-a's row holds no count, recounts and goes on.
        let ((), log) = logged(|| {
            store
                .add_spans(&LeaseId::new("run-a"), 2, &fps("a2", 2))
                .unwrap()
        });
        assert!(log.contains("holds no valid count"), "{log}");
        assert!(log.contains("counted=1"), "{log}");
        assert_eq!(store.span_count_mismatches().unwrap().len(), 3);
    }
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    for id in ["run-b", "run-c", "run-d"] {
        assert!(log.contains(&format!("chain_id={id}")), "{log}");
    }
    assert!(log.contains("recorded_unreadable=true"), "{log}");
    assert_counts_right(&store, "repaired at open");
    let report = backup(&path, &dir.path().join("copy2.sqlite")).unwrap();
    assert!(report.consistent());
}

/// A file whose count table was dropped (by hand: the schema version still says 10) opens:
/// the table is made again and filled from the index, the trigger too, and an error is
/// logged. Choice: the counts can always be rebuilt from the index, so the store repairs
/// rather than refusing to start.
#[test]
fn a_dropped_count_table_is_made_again_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let a = run(&store, "run-a");
        let b = run(&store, "run-b");
        store.add_spans(&a, 1, &fps("a", 12)).unwrap();
        store.add_spans(&b, 1, &fps("b", 3)).unwrap();
    }
    sql_file(
        &path,
        "DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update;",
    );
    let (store, log) = logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("run_span_counts was missing at open"), "{log}");
    assert!(
        log.contains("run_spans_no_update was missing at open"),
        "{log}"
    );
    // Filled from the index, so no run is reported as wrong.
    assert!(!log.contains("differed from its span index"), "{log}");
    assert_eq!(
        recorded_and_counted(&store).0,
        vec![("run-a".to_string(), 12), ("run-b".to_string(), 3)]
    );
    assert_counts_right(&store, "made again");
    let err = store
        .with_connection(|c| Ok(c.execute("UPDATE run_spans SET seq = 9", [])?))
        .unwrap_err();
    assert!(err.to_string().contains("never updated"), "{err}");
    // And the check is back too.
    let err = store
        .with_connection(|c| {
            Ok(c.execute(
                "INSERT INTO run_span_counts (chain_id, spans) VALUES ('z', 'abc')",
                [],
            )?)
        })
        .unwrap_err();
    assert!(err.to_string().contains("constraint failed"), "{err}");
}

// --- the comparison does not hold the store ----------------------------------------------

/// On a file store the whole-file comparison reads on a connection of its own: while it is in
/// the middle of its read (held there by the hook), a `get` and an `add_spans` on the same
/// store finish. With the comparison on the store's connection they would wait for it, and the
/// hook would never be released.
#[test]
fn a_span_count_check_on_a_file_does_not_hold_up_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLeaseStore::open(dir.path().join("a.sqlite")).unwrap());
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 3)).unwrap();
    let (inside, entered) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    store.during_next_span_count_check(move || {
        inside.send(()).unwrap();
        released.recv().unwrap();
    });
    let checking = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || store.span_count_mismatches().unwrap())
    };
    entered.recv().unwrap();
    // The comparison is mid-read. Store calls on another thread must finish meanwhile.
    let (done, finished) = mpsc::channel();
    let working = {
        let store = Arc::clone(&store);
        let a = a.clone();
        std::thread::spawn(move || {
            let got = store.get(&a).unwrap().is_some();
            store.add_spans(&a, 2, &fps("b", 2)).unwrap();
            done.send(got).unwrap();
        })
    };
    let got = finished.recv_timeout(StdDuration::from_secs(30));
    release.send(()).unwrap();
    assert_eq!(
        got,
        Ok(true),
        "a get and an add_spans waited for the span count check"
    );
    // The comparison read its snapshot from before the write: nothing is wrong either way.
    assert_eq!(checking.join().unwrap(), Vec::new());
    working.join().unwrap();
    assert_counts_right(&store, "after the check");
}

/// In memory there is no second connection: the comparison runs on the store's own, hook
/// included, and answers as on a file.
#[test]
fn a_span_count_check_in_memory_runs_on_the_stores_connection() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let a = run(&store, "run-a");
    store.add_spans(&a, 1, &fps("a", 3)).unwrap();
    let ran = Arc::new(Mutex::new(false));
    let seen = Arc::clone(&ran);
    store.during_next_span_count_check(move || *seen.lock().unwrap() = true);
    assert_eq!(store.span_count_mismatches().unwrap(), Vec::new());
    assert!(*ran.lock().unwrap());
}
