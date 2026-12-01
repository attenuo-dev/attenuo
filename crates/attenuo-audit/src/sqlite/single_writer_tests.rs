//! The single-writer latch (ADR-0038): a store that remembers the head it wrote last refuses
//! to write once another process has appended to its log.
//!
//! The other process is a second store on the same file: its own connection, as another
//! server would have. Every step runs on the test's thread (the signer runs inline), so a run
//! is the same every time.

use std::path::Path;

use time::macros::datetime;

use super::log::{CommitFault, SqliteAudit};
use super::signer_tests::{limits, prune_record};
use super::tests::{issuer, record};
use super::SingleWriterLatch;
use crate::audit_store::{AuditLog, AuditRetention};
use crate::error::AuditError;
use crate::log::{AuditEntry, AuditSink};

/// The server's store: the latch on.
fn ours(path: &Path) -> SqliteAudit {
    SqliteAudit::open(path)
        .unwrap()
        .with_single_writer()
        .unwrap()
}

/// Another writer on the same file: no latch.
fn theirs(path: &Path) -> SqliteAudit {
    SqliteAudit::open(path).unwrap()
}

/// Read through `log`'s own connection. On the latched store's own handle this checks the
/// head too, so the tests read through the other writer's handle until the step under test
/// has run.
fn rows(log: &SqliteAudit) -> i64 {
    log.with_connection(|c| Ok(c.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))?))
        .unwrap()
}

/// `(seq, entry_hash)` of every row, in seq order.
fn links(log: &SqliteAudit) -> Vec<(i64, String)> {
    log.with_connection(|c| {
        let mut stmt = c.prepare("SELECT seq, entry_hash FROM audit ORDER BY seq")?;
        let out = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(out)
    })
    .unwrap()
}

fn is_latched<T: std::fmt::Debug>(r: &Result<T, AuditError>, expected: u64, found: u64) -> bool {
    matches!(
        r,
        Err(AuditError::SingleWriterLatched { expected: e, found: f })
            if *e == expected && *f == found
    )
}

/// The next append after another writer's finds it, in its transaction: nothing of its batch
/// is written, the other writer's row is left as it is, and the chain does not fork. Every
/// later append, alone or in a batch, is refused before it writes anything, and the stats say
/// where the latch closed.
#[test]
fn a_foreign_append_latches_the_next_append_with_nothing_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    a.append(record(1)).unwrap();
    assert_eq!(a.append_stats().single_writer_latched, None);
    let b = theirs(&path);
    assert_eq!(b.append(record(2)).unwrap().seq, 3);
    let before = links(&b);

    let r = a.append(record(3));
    assert!(is_latched(&r, 2, 3), "{r:?}");
    assert_eq!(links(&b), before, "nothing written, nothing changed");
    // Held for every later append: one alone, and a batch (not retried record by record).
    assert!(is_latched(&a.append(record(4)), 2, 3));
    assert!(is_latched(&a.append_synced(record(5)), 2, 3));
    let out = a
        .inner
        .append_batch(vec![record(6), record(7), record(8)], false);
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|r| is_latched(r, 2, 3)), "{out:?}");
    assert_eq!(links(&a), before);
    assert_eq!(
        a.append_stats().single_writer_latched,
        Some(SingleWriterLatch {
            expected: 2,
            found: 3
        })
    );
    // One chain: the other writer's row links onto this store's.
    assert!(a.verify_chain().unwrap().ok);
    // The latch is not a pause: the head back where this store left it (impossible without
    // deleting rows, but it must not matter) changes nothing.
    b.with_connection(|c| Ok(c.execute("DELETE FROM audit WHERE seq = 3", [])?))
        .unwrap();
    assert!(is_latched(&a.append(record(9)), 2, 3));
    assert_eq!(rows(&a), 2);
}

/// The writer thread commits the same way: a batch it takes after another writer's append is
/// refused whole.
#[test]
fn the_writer_thread_is_latched_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.sqlite");
    let a = std::sync::Arc::new(ours(&path));
    a.append(record(0)).unwrap();
    theirs(&path).append(record(1)).unwrap();
    // Hold the connection so the appends below go to the writer thread, then let it go.
    let held = a.inner.conn.lock().unwrap();
    let handles: Vec<_> = (2..5)
        .map(|i| {
            let a = std::sync::Arc::clone(&a);
            std::thread::spawn(move || a.append(record(i)))
        })
        .collect();
    // Each append is queued (the connection is busy) before the lock is let go: a real
    // condition polled with a deadline, not a sleep.
    let queued = || a.pending_appends() >= 3;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !queued() {
        assert!(
            std::time::Instant::now() < deadline,
            "the appends never queued"
        );
        std::thread::yield_now();
    }
    drop(held);
    for h in handles {
        let r = h.join().unwrap();
        assert!(is_latched(&r, 1, 2), "{r:?}");
    }
    assert_eq!(rows(&a), 2);
}

/// A batch of this store whose commit had an unknown outcome, and which did commit, is its
/// own: the next append finds the head there and goes on, with no latch.
#[test]
fn its_own_unknown_outcome_batch_does_not_latch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("u.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    // Committed, and the lookup gives no answer: unknown, though the rows are there.
    a.fail_next_commit(CommitFault::ErrorAfterCommit, false);
    let out = a.inner.append_batch(vec![record(1), record(2)], false);
    assert!(
        out.iter()
            .all(|r| matches!(r, Err(AuditError::OutcomeUnknown { found: false }))),
        "{out:?}"
    );
    assert_eq!(rows(&theirs(&path)), 3);
    assert_eq!(a.append(record(3)).unwrap().seq, 4);
    assert_eq!(a.append_stats().single_writer_latched, None);
    // Rolled back by SQLite, so absent, though unknown: the head stays, and that is fine too.
    a.fail_next_commit(CommitFault::AutoRolledBack, true);
    assert!(matches!(
        a.append(record(4)),
        Err(AuditError::OutcomeUnknown { found: false })
    ));
    assert_eq!(a.append(record(5)).unwrap().seq, 5);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert!(a.verify_chain().unwrap().ok);
}

/// An unknown outcome excuses only the batch itself: another writer's row where that batch
/// would have been still latches.
#[test]
fn an_unknown_outcome_does_not_excuse_a_foreign_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    a.fail_next_commit(CommitFault::AutoRolledBack, true);
    assert!(a.append(record(1)).is_err());
    assert_eq!(theirs(&path).append(record(2)).unwrap().seq, 2);
    assert!(is_latched(&a.append(record(3)), 1, 2));
}

/// The checkpoint signer's pass checks too: a checkpoint asked for after another writer's
/// append is refused, nothing is signed over its row, and the next append is refused at once.
#[test]
fn a_signer_pass_finds_a_foreign_append() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 100)
        .with_inline_signer()
        .with_single_writer()
        .unwrap();
    a.append(record(0)).unwrap();
    theirs(&path).append(record(1)).unwrap();
    let at = datetime!(2026-11-01 00:00 UTC);
    let r = a.checkpoint_signed(at);
    assert!(is_latched(&r, 1, 2), "{r:?}");
    assert!(a.last_checkpoint().unwrap().is_none(), "nothing signed");
    assert!(is_latched(&a.append(record(2)), 1, 2));
    assert_eq!(rows(&a), 2);
}

/// A prune checks in its transaction: after another writer's append it is refused, with no
/// prune record, anchor or deletion.
#[test]
fn a_prune_finds_a_foreign_append() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer()
        .with_single_writer()
        .unwrap();
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    let at = datetime!(2026-11-01 00:00 UTC);
    assert_eq!(a.checkpoint_signed(at).unwrap().seq, 4);
    // A prune of this store is its own write: the next append goes on from its record.
    let out = a.prune_through(4, None, &limits(), prune_record).unwrap();
    let head = out.anchor.anchor.prune_seq;
    assert_eq!(a.append(record(5)).unwrap().seq, head + 1);
    let b = theirs(&path);
    b.append(record(6)).unwrap();
    let before = links(&b);
    let r = a.prune_through(4, None, &limits(), prune_record);
    assert!(is_latched(&r, head + 1, head + 2), "{r:?}");
    assert_eq!(links(&b), before);
}

/// The store's own connection is the store's own: a row written through it is not another
/// writer's. Another writer's row seen there first still latches.
#[test]
fn writes_through_its_own_connection_are_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.sqlite");
    let a = ours(&path);
    let e: AuditEntry = a.append(record(0)).unwrap();
    // Rewrite the head through the store's own connection, as an operator tool would.
    a.with_connection(|c| {
        Ok(c.execute(
            "UPDATE audit SET entry_hash = ?1 WHERE seq = ?2",
            rusqlite::params!["f".repeat(64), i64::try_from(e.seq).unwrap()],
        )?)
    })
    .unwrap();
    a.append(record(1)).unwrap();
    assert_eq!(a.append_stats().single_writer_latched, None);
    theirs(&path).append(record(2)).unwrap();
    // A read through the store's own connection does not make the other row its own.
    assert_eq!(rows(&a), 3);
    assert!(is_latched(&a.append(record(3)), 2, 3));
}

/// A restart trusts the file as it is: a new store on the log another writer appended to
/// starts clean and goes on from its head, on one chain.
#[test]
fn a_restart_with_a_consistent_log_starts_clean() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
    }
    let a = ours(&path);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert_eq!(a.append(record(3)).unwrap().seq, 3);
    assert!(a.verify_chain().unwrap().ok);
}

/// Off by default: two stores on one file both append, on one chain, as before.
#[test]
fn off_by_default_two_stores_share_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("o.sqlite");
    let a = theirs(&path);
    let b = theirs(&path);
    assert_eq!(a.append(record(0)).unwrap().seq, 1);
    assert_eq!(b.append(record(1)).unwrap().seq, 2);
    assert_eq!(a.append(record(2)).unwrap().seq, 3);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert!(a.verify_chain().unwrap().ok);
}

/// A latched store deletes no rows: a prune step after the latch is refused and leaves the
/// log as it is, though a prune of its own left rows to delete.
#[test]
fn a_latched_store_runs_no_prune_step() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer()
        .with_single_writer()
        .unwrap();
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let at = datetime!(2026-11-01 00:00 UTC);
    assert_eq!(a.checkpoint_signed(at).unwrap().seq, 6);
    a.prune_through(6, None, &limits(), prune_record).unwrap();
    let b = theirs(&path);
    let head = b.append(record(7)).unwrap().seq;
    assert!(is_latched(&a.append(record(8)), head - 1, head));
    let before = links(&b);
    let r = a.prune_step(200);
    assert!(is_latched(&r, head - 1, head), "{r:?}");
    assert_eq!(links(&b), before, "nothing deleted");
}

/// A prune another process made on the file is its write: this store does not carry out its
/// deletions, it latches.
#[test]
fn a_prune_of_another_process_is_not_carried_out() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 4)
            .with_inline_signer()
    };
    let a = open().with_single_writer().unwrap();
    for i in 0..6 {
        a.append(record(i)).unwrap();
    }
    let b = open();
    let at = datetime!(2026-11-01 00:00 UTC);
    assert_eq!(b.append(record(60)).unwrap().seq, 7);
    assert_eq!(b.checkpoint_signed(at).unwrap().seq, 7);
    let pruned = b.prune_through(7, None, &limits(), prune_record).unwrap();
    let found = pruned.anchor.anchor.prune_seq;
    let before = links(&b);
    let r = a.prune_step(200);
    assert!(is_latched(&r, 6, found), "{r:?}");
    assert_eq!(links(&b), before, "nothing deleted");
}

/// A latched store refuses an append before it opens a transaction: with another connection
/// holding the file's write lock, the answer is still the latch, not a wait for the lock.
#[test]
fn a_latched_append_opens_no_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("m.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    let b = theirs(&path);
    b.append(record(1)).unwrap();
    assert!(is_latched(&a.append(record(2)), 1, 2));
    let r = b
        .with_connection(|c| {
            c.execute_batch("BEGIN IMMEDIATE")?;
            let r = a.append(record(3));
            c.execute_batch("ROLLBACK")?;
            Ok(r)
        })
        .unwrap();
    assert!(is_latched(&r, 1, 2), "{r:?}");
}

/// A prune of this store whose `COMMIT` failed after it committed is its own write: the next
/// append finds the prune record at the head and goes on, with no latch. One that SQLite
/// rolled back leaves the head where it was, which is fine too.
#[test]
fn a_prune_whose_commit_outcome_is_open_is_its_own() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("q.sqlite");
    let a = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_inline_signer()
        .with_single_writer()
        .unwrap();
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    let at = datetime!(2026-11-01 00:00 UTC);
    assert_eq!(a.checkpoint_signed(at).unwrap().seq, 4);
    a.fail_next_prune_commit(CommitFault::AutoRolledBack);
    assert!(a.prune_through(4, None, &limits(), prune_record).is_err());
    assert_eq!(links(&theirs(&path)).len(), 4, "rolled back");
    a.fail_next_prune_commit(CommitFault::ErrorAfterCommit);
    assert!(a.prune_through(4, None, &limits(), prune_record).is_err());
    let after = links(&theirs(&path));
    let head = u64::try_from(after.last().unwrap().0).unwrap();
    assert_eq!(head, 5, "the prune record committed");
    assert_eq!(a.append(record(5)).unwrap().seq, head + 1);
    assert_eq!(a.append_stats().single_writer_latched, None);
}
