//! Commits whose outcome is unknown (ADR-0037 section 10): the `COMMIT` of an append batch
//! fails in a way that leaves open whether the batch is durable. The store looks up the
//! batch's first record id, and the batch is never written again.
//!
//! The failures are injected at the `COMMIT` ([`SqliteAudit::fail_next_commit`]), so each
//! run is the same: the batch committed and the commit then reported an I/O error, SQLite
//! rolled the batch back itself and reported one (as when the WAL sync fails, with the frames
//! already written), or the commit reported `SQLITE_BUSY` with its transaction left open, as
//! SQLite does. Only the last can be confirmed absent.

use std::cell::Cell;

use attenuo_core::DecisionRecord;

use super::log::{CommitFault, SqliteAudit};
use super::schema::RECORD_ID_EXPR;
use super::tests::{checkpoint_keys, issuer, record};
use crate::audit_store::AuditLog;
use crate::chain_engine::{self, CommitFailure, Outcome, Uncertain};
use crate::error::AuditError;
use crate::log::{AuditEntry, AuditSink};

/// How many rows hold the record id of `r`, whatever the retention.
fn stored(log: &SqliteAudit, r: &DecisionRecord) -> i64 {
    let id = r.id.to_string();
    log.with_connection(|c| {
        Ok(c.query_row(
            &format!("SELECT COUNT(*) FROM audit WHERE {RECORD_ID_EXPR} = ?1"),
            [&id],
            |row| row.get(0),
        )?)
    })
    .unwrap()
}

fn records(from: i64, n: i64) -> Vec<DecisionRecord> {
    (from..from + n).map(record).collect()
}

fn is_found(r: &Result<AuditEntry, AuditError>, found: bool) -> bool {
    matches!(r, Err(AuditError::OutcomeUnknown { found: f }) if *f == found)
}

/// A record that is confirmed absent: an ordinary error, which its caller may undo.
fn is_absent(r: &Result<AuditEntry, AuditError>) -> bool {
    matches!(r, Err(e) if !e.may_be_in_log() && matches!(e, AuditError::Storage(_)))
}

/// An I/O error at the commit of a batch that did commit: every record of the batch fails
/// with `OutcomeUnknown { found: true }`, each record id is stored once (the batch is not
/// written again, whole or record by record), and the log goes on from it.
#[test]
fn a_committed_batch_whose_commit_failed_is_found_and_never_written_twice() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let batch = records(0, 3);
    log.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let out = log.inner.append_batch(batch.clone(), false);
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|r| is_found(r, true)), "{out:?}");
    for r in &batch {
        assert_eq!(stored(&log, r), 1, "record {} stored once", r.id);
    }
    // The log goes on from the batch.
    assert_eq!(log.append(record(9)).unwrap().seq, 4);
    assert!(log.verify_chain().unwrap().ok);
}

/// An I/O error at the commit of a batch that SQLite rolled back itself: the lookup finds no
/// row, but that says nothing about the disk (the WAL frames may be there, to come back at the
/// next recovery). Every record fails with `OutcomeUnknown { found: false }`, so no caller
/// refunds, and the batch is not tried again record by record.
#[test]
fn a_batch_sqlite_rolled_back_itself_stays_unknown_and_is_not_retried() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let batch = records(0, 3);
    log.fail_next_commit(CommitFault::AutoRolledBack, true);
    let out = log.inner.append_batch(batch.clone(), false);
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|r| is_found(r, false)), "{out:?}");
    for r in &batch {
        assert_eq!(stored(&log, r), 0, "record {} not stored", r.id);
    }
    assert_eq!(log.append(record(9)).unwrap().seq, 1);
    assert!(log.verify_chain().unwrap().ok);
}

/// A lookup that gives no answer: every record fails with `OutcomeUnknown { found: false }`,
/// whether the batch committed or not, and even when the transaction was left open and rolled
/// back, so no caller refunds.
#[test]
fn no_answer_from_the_lookup_fails_every_record_as_unknown() {
    for fault in [
        CommitFault::ErrorAfterCommit,
        CommitFault::AutoRolledBack,
        CommitFault::BusyLeftOpen,
    ] {
        let log = SqliteAudit::open_in_memory().unwrap();
        let batch = records(0, 4);
        log.fail_next_commit(fault, false);
        let out = log.inner.append_batch(batch.clone(), false);
        assert_eq!(out.len(), 4, "{fault:?}");
        assert!(out.iter().all(|r| is_found(r, false)), "{fault:?}: {out:?}");
        let want = i64::from(fault == CommitFault::ErrorAfterCommit);
        for r in &batch {
            assert_eq!(stored(&log, r), want, "{fault:?}: {}", r.id);
        }
    }
}

/// A commit that fails with `SQLITE_BUSY` leaves its transaction open, with its rows: the
/// lookup rolls it back first, so it does not read its own uncommitted rows, and the batch is
/// confirmed absent, the one case where it is: an ordinary error, which its caller may undo.
#[test]
fn a_commit_left_open_is_rolled_back_before_the_lookup() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let batch = records(0, 2);
    log.fail_next_commit(CommitFault::BusyLeftOpen, true);
    let out = log.inner.append_batch(batch.clone(), false);
    assert!(out.iter().all(is_absent), "{out:?}");
    assert!(log.with_connection(|c| Ok(c.is_autocommit())).unwrap());
    for r in &batch {
        assert_eq!(stored(&log, r), 0);
    }
    assert_eq!(log.append(record(9)).unwrap().seq, 1);
}

/// One record through the inline path (an ordinary append): the same answers.
#[test]
fn a_single_append_gets_the_same_answers() {
    let log = SqliteAudit::open_in_memory().unwrap();
    log.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let r = record(0);
    assert!(is_found(&log.append(r.clone()), true));
    assert_eq!(stored(&log, &r), 1);
    log.fail_next_commit(CommitFault::AutoRolledBack, true);
    let r = record(1);
    assert!(is_found(&log.append(r.clone()), false));
    assert_eq!(stored(&log, &r), 0);
    log.fail_next_commit(CommitFault::BusyLeftOpen, true);
    let r = record(2);
    assert!(is_absent(&log.append(r.clone())));
    assert_eq!(stored(&log, &r), 0);
    assert_eq!(log.append(record(3)).unwrap().seq, 2);
}

/// A writer thread that stops after it took a record (it panics after the commit) leaves
/// that record's outcome open: its caller gets `OutcomeUnknown`, not an ordinary error that
/// would be refunded, and the record is in the log.
#[test]
fn a_writer_that_stops_after_taking_a_record_answers_outcome_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let log = SqliteAudit::open(dir.path().join("audit.db")).unwrap();
    log.never_inline();
    log.fail_next_commit(CommitFault::PanicAfterCommit, true);
    let r = record(0);
    let got = log.append(r.clone());
    assert!(is_found(&got, false), "{got:?}");
    // Read through the reader connection: the writer's lock is poisoned by the panic.
    let entry = log.entry_by_record_id(&r.id.to_string()).unwrap();
    assert_eq!(entry.map(|e| e.seq), Some(1));
}

/// After an uncertain commit the remembered head is right in every outcome: no later append
/// latches the signer, whether the batch committed, may have, or did not. Only a batch found
/// committed is handed over; one whose outcome stays unknown, or that is absent, is not.
#[test]
fn uncertain_commits_never_latch_the_signer() {
    for fault in [
        CommitFault::ErrorAfterCommit,
        CommitFault::AutoRolledBack,
        CommitFault::BusyLeftOpen,
    ] {
        let signer = issuer();
        let log = SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(signer.detached_signer(), 4)
            .with_inline_signer();
        for i in 0..2 {
            log.append(record(i)).unwrap();
        }
        log.fail_next_commit(fault, true);
        let out = log.inner.append_batch(records(2, 3), false);
        assert!(out.iter().all(Result::is_err), "{fault:?}");
        // Then appends go on, past a boundary, and are checkpointed.
        let base = if fault == CommitFault::ErrorAfterCommit {
            5
        } else {
            2
        };
        for (i, n) in (10..16).zip(1u64..) {
            let e = log.append(record(i)).unwrap();
            assert_eq!(e.seq, base + n, "{fault:?}");
        }
        log.settle_checkpoints().unwrap();
        let stats = log.signer_stats();
        assert_eq!(stats.latched_at, None, "{fault:?}: {stats:?}");
        assert_eq!(stats.refused_rows, 0, "{fault:?}: {stats:?}");
        let keys = checkpoint_keys(&[&signer]);
        assert!(log.verify_chain_signed(&keys).unwrap().ok, "{fault:?}");
    }
}

/// A batch found committed is handed over to the signer like any commit: a change to its
/// rows made afterwards is still caught by the next append (the latch is not hidden).
#[test]
fn a_batch_found_committed_is_handed_over_so_a_change_to_it_still_latches() {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 100)
        .with_inline_signer();
    for i in 0..2 {
        log.append(record(i)).unwrap();
    }
    log.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let out = log.inner.append_batch(records(2, 2), false);
    assert!(out.iter().all(|r| is_found(r, true)), "{out:?}");
    // The batch's head (seq 4) is changed behind the store.
    let changed = "0".repeat(64);
    log.with_connection(|c| {
        c.execute("UPDATE audit SET entry_hash = ?1 WHERE seq = 4", [&changed])?;
        Ok(())
    })
    .unwrap();
    let got = log.append(record(9));
    assert!(
        matches!(got, Err(AuditError::SignerLatched { seq: 4 })),
        "{got:?}"
    );
}

fn entry(seq: u64, r: DecisionRecord) -> AuditEntry {
    AuditEntry::clear(seq, crate::log::GENESIS_HASH.into(), r, format!("h{seq}"))
}

fn uncertain(outcome: Outcome, written: usize, rest: usize) -> CommitFailure {
    CommitFailure::Uncertain(Uncertain {
        outcome,
        error: AuditError::Storage("disk I/O error".into()),
        written,
        rest,
    })
}

fn items(from: i64, n: i64) -> Vec<chain_engine::Item> {
    records(from, n).into_iter().map(Into::into).collect()
}

/// The engine, for every store: a transaction whose commit was uncertain is committed once
/// only, and each outcome gives its records the right answer, on the first commit, at the
/// bound, and record by record.
#[test]
fn the_engine_never_commits_an_uncertain_transaction_again() {
    let never = || -> Result<(), AuditError> { panic!("no wait expected") };
    // 1. The whole batch, each outcome.
    for (outcome, check) in [
        (
            Outcome::Committed { ours: true },
            (|r: &Result<AuditEntry, AuditError>| is_found(r, true))
                as fn(&Result<AuditEntry, AuditError>) -> bool,
        ),
        (Outcome::Committed { ours: false }, |r| is_found(r, true)),
        (Outcome::Unknown, |r| is_found(r, false)),
        (Outcome::Absent, is_absent),
    ] {
        let calls = Cell::new(0);
        let out = chain_engine::append_batch(
            items(0, 3),
            &[false; 3],
            |_, _| {
                calls.set(calls.get() + 1);
                Err(uncertain(outcome, 3, 0))
            },
            never,
        );
        assert_eq!(calls.get(), 1, "{outcome:?}");
        assert_eq!(out.len(), 3, "{outcome:?}");
        assert!(out.iter().all(check), "{outcome:?}: {out:?}");
    }
    // 2. The records past the bound were never in the transaction: not committed.
    let out = chain_engine::append_batch(
        items(0, 3),
        &[false; 3],
        |_, _| Err(uncertain(Outcome::Committed { ours: true }, 1, 2)),
        never,
    );
    assert!(is_found(&out[0], true) && is_absent(&out[1]) && is_absent(&out[2]));
    // 3. At the bound: the first prefix commits, the rest's commit is uncertain.
    let calls = Cell::new(0);
    let out = chain_engine::append_batch(
        items(0, 3),
        &[false; 3],
        |mut rs, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                let first = rs.remove(0);
                Ok((vec![entry(1, first.record)], rs))
            } else {
                Err(uncertain(Outcome::Unknown, rs.len(), 0))
            }
        },
        || Ok(()),
    );
    assert_eq!(calls.get(), 2);
    assert!(out[0].is_ok() && is_found(&out[1], false) && is_found(&out[2], false));
    // 4. Record by record after a batch that failed before its commit: the first record's
    // commit is uncertain, and the records after it are not tried.
    let calls = Cell::new(0);
    let out = chain_engine::append_batch(
        items(0, 3),
        &[false; 3],
        |rs, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err(CommitFailure::NotCommitted(
                    AuditError::Storage("constraint".into()),
                    rs,
                ))
            } else {
                Err(uncertain(Outcome::Committed { ours: true }, 1, 0))
            }
        },
        never,
    );
    assert_eq!(
        calls.get(),
        2,
        "nothing after the uncertain commit is tried"
    );
    assert_eq!(out.len(), 3);
    assert!(is_found(&out[0], true) && is_absent(&out[1]) && is_absent(&out[2]));
}

/// The rule of section 10 itself: a row means committed; no row means absent only when the
/// transaction was left open (and rolled back), and unknown when the store ended it itself;
/// no answer means unknown.
#[test]
fn settle_commit_reads_the_lookup() {
    let entries = vec![entry(3, record(0)), entry(4, record(1))];
    for left_open in [false, true] {
        let ours = Ok(Some((3, "h3".to_string())));
        assert_eq!(
            chain_engine::settle_commit(&entries, left_open, ours),
            Outcome::Committed { ours: true }
        );
        assert_eq!(
            chain_engine::settle_commit(&entries, left_open, Ok(Some((7, "h3".to_string())))),
            Outcome::Committed { ours: false }
        );
        assert_eq!(
            chain_engine::settle_commit(&entries, left_open, Err(AuditError::Poisoned)),
            Outcome::Unknown
        );
        assert_eq!(
            chain_engine::settle_commit(&[], left_open, Err(AuditError::Poisoned)),
            Outcome::Absent
        );
    }
    assert_eq!(
        chain_engine::settle_commit(&entries, true, Ok(None)),
        Outcome::Absent
    );
    assert_eq!(
        chain_engine::settle_commit(&entries, false, Ok(None)),
        Outcome::Unknown
    );
}

/// A failed commit left its transaction open, and the lookup's `ROLLBACK` did not end it: the
/// lookup does not run inside it (it would read the batch's own uncommitted rows and call them
/// committed). Every record fails with `OutcomeUnknown { found: false }` and nothing is handed
/// over. The next append first rolls the stale transaction back: while that fails too, the
/// append fails as not committed and commits nothing (it would commit the stale rows with
/// its own); once it works, appends go on from the head before the batch.
#[test]
fn a_transaction_the_rollback_left_open_gets_no_lookup() {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 4)
        .with_inline_signer();
    let batch = records(0, 2);
    log.fail_next_commit(CommitFault::BusyRollbackStaysOpen, true);
    let out = log.inner.append_batch(batch.clone(), false);
    assert!(out.iter().all(|r| is_found(r, false)), "{out:?}");
    assert!(!log.with_connection(|c| Ok(c.is_autocommit())).unwrap());

    log.keep_next_rollback_open();
    let r = record(9);
    let next = log.append(r.clone());
    assert!(matches!(&next, Err(e) if !e.may_be_in_log()), "{next:?}");
    assert!(!log.with_connection(|c| Ok(c.is_autocommit())).unwrap());

    assert_eq!(log.append(record(10)).unwrap().seq, 1);
    assert!(log.with_connection(|c| Ok(c.is_autocommit())).unwrap());
    for r in batch.iter().chain([&r]) {
        assert_eq!(stored(&log, r), 0);
    }
    assert_eq!(log.signer_stats().latched_at, None);
    assert!(log.verify_chain().unwrap().ok);
}

/// The lookup finds the batch's first record id in a row that is not the batch's own (an
/// earlier entry with the same record id): the record is in the log, so its caller keeps what
/// it charged, but the batch's own rows are not handed over to the signer as committed. Were
/// they, the signer would remember a head that is not in the log and the next appends would
/// latch it. Since schema 21 a record id is in a chain once, so only a file changed outside
/// attenuo holds such a row: the test makes one, with the record id index made again not
/// unique.
#[test]
fn a_row_found_that_is_not_the_batch_own_is_not_handed_over() {
    let signer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(signer.detached_signer(), 4)
        .with_inline_signer();
    log.with_connection(|c| {
        c.execute_batch(&format!(
            "DROP INDEX audit_record_id_idx; \
             CREATE INDEX audit_record_id_idx ON audit({RECORD_ID_EXPR});"
        ))?;
        Ok(())
    })
    .unwrap();
    let first = record(0);
    log.append(first.clone()).unwrap();
    log.append(record(1)).unwrap();
    let mut batch = vec![first.clone()];
    batch.extend(records(2, 2));
    log.fail_next_commit(CommitFault::AutoRolledBack, true);
    let out = log.inner.append_batch(batch, false);
    assert!(out.iter().all(|r| is_found(r, true)), "{out:?}");
    assert_eq!(stored(&log, &first), 1);
    for (i, n) in (10..16).zip(1u64..) {
        assert_eq!(log.append(record(i)).unwrap().seq, 2 + n);
    }
    log.settle_checkpoints().unwrap();
    let stats = log.signer_stats();
    assert_eq!(stats.latched_at, None, "{stats:?}");
    assert_eq!(stats.refused_rows, 0, "{stats:?}");
    assert!(
        log.verify_chain_signed(&checkpoint_keys(&[&signer]))
            .unwrap()
            .ok
    );
}

/// An error before the `COMMIT` (here every insert fails, as on a full disk) rolls the
/// transaction back: an ordinary error for every record, which its caller may undo, and no
/// lookup is needed.
#[test]
fn an_error_before_the_commit_is_not_committed() {
    let log = SqliteAudit::open_in_memory().unwrap();
    log.with_connection(|c| {
        c.execute_batch(
            "CREATE TRIGGER full_disk BEFORE INSERT ON audit \
             BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;",
        )?;
        Ok(())
    })
    .unwrap();
    // The lookup would give no answer: it is not reached.
    log.fail_next_commit(CommitFault::ErrorAfterCommit, false);
    let batch = records(0, 3);
    let out = log.inner.append_batch(batch.clone(), false);
    assert_eq!(out.len(), 3);
    assert!(
        out.iter()
            .all(|r| matches!(r, Err(e) if !e.may_be_in_log())),
        "{out:?}"
    );
    for r in &batch {
        assert_eq!(stored(&log, r), 0);
    }
}

/// The left-open path against SQLite itself, no injected fault: in rollback-journal mode a
/// reader holding `SHARED` makes the writer's `COMMIT` answer a real `SQLITE_BUSY`, and SQLite
/// leaves the transaction open. The store rolls it back and finds no row: confirmed absent,
/// an ordinary "not in the log" error. Nothing is stored, the next append takes the next seq,
/// and the chain verifies. (In WAL mode `BEGIN IMMEDIATE` takes the write lock and the
/// `COMMIT` waits on no lock, so this path is for rollback-journal files.)
#[test]
fn a_real_busy_commit_in_rollback_journal_mode_is_confirmed_absent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    // No wait in the busy handler: the `COMMIT` answers `SQLITE_BUSY` at once.
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let log = SqliteAudit::from_connection(conn).unwrap();
    assert_eq!(log.append(record(1)).unwrap().seq, 1);

    // A reader mid-statement holds `SHARED` on the file.
    let reader = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = reader.prepare("SELECT seq FROM audit").unwrap();
    let mut rows = stmt.query([]).unwrap();
    assert!(rows.next().unwrap().is_some());

    let r = record(2);
    let got = log.append(r.clone());
    assert!(is_absent(&got), "{got:?}");
    let msg = got.unwrap_err().to_string();
    assert!(msg.contains("not in the log"), "{msg}");
    assert!(log.with_connection(|c| Ok(c.is_autocommit())).unwrap());
    drop(rows);
    drop(stmt);
    drop(reader);

    assert_eq!(stored(&log, &r), 0);
    assert_eq!(log.append(record(3)).unwrap().seq, 2);
    assert!(log.verify_chain().unwrap().ok);
}

/// A batch refused by the leader fence is not tried again record by record: every record
/// gets the refusal, after one try.
#[test]
fn a_fenced_batch_is_not_retried() {
    let calls = Cell::new(0);
    let out = chain_engine::append_batch(
        items(0, 3),
        &[false; 3],
        |rs, _| {
            calls.set(calls.get() + 1);
            Err(CommitFailure::NotCommitted(
                AuditError::LeaderFenced { epoch: Some(1) },
                rs,
            ))
        },
        || Ok(()),
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(out.len(), 3);
    assert!(out
        .iter()
        .all(|r| matches!(r, Err(AuditError::LeaderFenced { epoch: Some(1) }))));
}
