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
use super::{SingleWriterAck, SingleWriterLatch};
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

/// A restart with no marker trusts the file as it is: another writer appended, the store
/// never wrote again so it never latched, and a new store starts clean and goes on from the
/// head, on one chain. (A server that crashed after its latch closed and before the marker was
/// written is in the same place: that case cannot be told apart.)
#[test]
fn a_restart_with_no_marker_starts_clean() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
    }
    let a = ours(&path);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert_eq!(a.append(record(2)).unwrap().seq, 3);
    assert!(a.verify_chain().unwrap().ok);
}

/// The latch survives a restart: the store that latched left a marker in the file, and the
/// next store with the latch on starts latched. Its start-up signer pass signs nothing over
/// the other writer's rows, and it appends and prunes nothing.
#[test]
fn a_latch_survives_a_restart_and_signs_nothing() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.sqlite");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2)
            .with_inline_signer()
            .with_single_writer()
            .unwrap()
    };
    {
        let a = open();
        a.append(record(0)).unwrap();
        let b = theirs(&path);
        b.append(record(1)).unwrap();
        b.append(record(2)).unwrap();
        assert!(is_latched(&a.append(record(3)), 1, 3));
        assert!(a.last_checkpoint().unwrap().is_none());
    }
    let before = links(&theirs(&path));
    let a = open();
    assert_eq!(
        a.append_stats().single_writer_latched,
        Some(SingleWriterLatch {
            expected: 1,
            found: 3
        })
    );
    // What the start-up pass of `start_checkpoint_signer` does.
    assert!(is_latched(&a.settle_checkpoints(), 1, 3));
    assert!(a.last_checkpoint().unwrap().is_none(), "nothing signed");
    assert!(is_latched(&a.append(record(4)), 1, 3));
    let at = datetime!(2026-11-01 00:00 UTC);
    assert!(is_latched(&a.checkpoint_signed(at), 1, 3));
    assert!(is_latched(&a.prune_step(200), 1, 3));
    assert_eq!(links(&theirs(&path)), before, "nothing written");
}

/// The `audit_meta` rows of the latch: (marker, acknowledgements).
fn latch_rows(path: &Path) -> (Option<String>, Option<String>) {
    let c = rusqlite::Connection::open(path).unwrap();
    let get = |key: &str| {
        c.query_row("SELECT value FROM audit_meta WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .unwrap()
    };
    (
        get(super::SINGLE_WRITER_MARKER_KEY),
        get(super::SINGLE_WRITER_ACK_KEY),
    )
}

use rusqlite::OptionalExtension as _;

/// The marker records both heads. Only an acknowledgement that names the head seq as it is
/// now, with no server on the file, replaces it; the report lists the whole foreign range,
/// also when the other writer went on after the latch. The next store writes the
/// acknowledgement into the log as its first record, then goes on.
#[test]
fn an_acknowledgement_names_the_head_now_and_goes_into_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.sqlite");
    let (ours_head, foreign) = {
        let a = ours(&path);
        let mine = a.append(record(0)).unwrap();
        let foreign = theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
        (mine, foreign)
    };
    // The other writer goes on after the latch.
    let later = theirs(&path).append(record(3)).unwrap();
    assert_eq!(later.seq, 3);
    // Shown, not changed.
    let report = super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    let marker = report.marker.clone().expect("a marker");
    assert_eq!(
        (marker.expected_seq, marker.expected_hash.as_str()),
        (1, ours_head.entry_hash.as_str())
    );
    assert_eq!(
        (marker.found_seq, marker.found_hash.as_str()),
        (2, foreign.entry_hash.as_str())
    );
    assert_eq!(report.outcome, super::Acknowledged::NotAsked);
    assert_eq!(report.rows_after_expected, 2);
    assert_eq!(
        report
            .foreign_rows
            .iter()
            .map(|r| (r.seq, r.entry_hash.clone()))
            .collect::<Vec<_>>(),
        [
            (2, foreign.entry_hash.clone()),
            (3, later.entry_hash.clone())
        ]
    );
    assert!(report.expected_row_intact);
    assert_eq!(report.head, Some((3, later.entry_hash.clone())));
    // Refused while a server holds the fence.
    {
        let _server = super::WriterFence::acquire(&path).unwrap();
        assert!(matches!(
            super::single_writer_latch(&path, SingleWriterAck::Head(3)),
            Err(AuditError::Fenced { .. })
        ));
    }
    // The marker's found seq, or any seq but the head now, changes nothing.
    for wrong in [1, 2, 4] {
        let r = super::single_writer_latch(&path, SingleWriterAck::Head(wrong)).unwrap();
        assert_eq!(r.outcome, super::Acknowledged::WrongHead);
        assert!(ours(&path).append_stats().single_writer_latched.is_some());
    }
    assert_eq!(latch_rows(&path).1, None);
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(3)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::Acknowledged);
    assert_eq!(r.marker, Some(marker.clone()));
    assert_eq!(r.pending_acknowledgements, 1);
    let (m, acks) = latch_rows(&path);
    assert_eq!(m, None, "the marker is replaced");
    assert!(acks.is_some());
    let again = super::single_writer_latch(&path, SingleWriterAck::Head(3)).unwrap();
    assert_eq!(
        (again.marker, again.outcome),
        (None, super::Acknowledged::NoMarker)
    );

    // The next store writes it into the log at open, as its first record, and removes it.
    let a = ours(&path);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert_eq!(latch_rows(&path), (None, None));
    let ack = a.head().unwrap().unwrap();
    assert_eq!(ack.seq, 4);
    assert_eq!(ack.prev_hash, later.entry_hash);
    assert_eq!(ack.record.tool, super::ACKNOWLEDGE_TOOL);
    assert_eq!(ack.record.reason, super::ACKNOWLEDGE_REASON);
    let info = ack.record.single_writer.clone().expect("what was accepted");
    assert_eq!(
        (info.expected_seq, info.expected_hash.as_deref()),
        (Some(1), Some(ours_head.entry_hash.as_str()))
    );
    assert_eq!(
        (info.found_seq, info.found_hash.as_deref()),
        (Some(2), Some(foreign.entry_hash.as_str()))
    );
    assert_eq!(
        (info.head_seq, info.head_hash.as_str()),
        (3, later.entry_hash.as_str())
    );
    assert_eq!(info.latched_at.as_deref(), Some(marker.at.as_str()));
    assert_eq!(a.append(record(4)).unwrap().seq, 5);
    assert!(a.verify_chain().unwrap().ok);
    drop(a);
    // Written once: the next start adds nothing.
    let a = ours(&path);
    assert_eq!(a.head().unwrap().unwrap().seq, 5);
}

/// An acknowledgement whose record cannot be written at open (another process holds the
/// file's write lock) stays in the file, and nothing is signed until it is in: the next
/// append writes it first, then its own record, and only then does a checkpoint sign the
/// other writer's rows.
#[test]
fn a_pending_acknowledgement_is_written_before_anything_is_signed() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 100)
            .with_inline_signer()
            .with_single_writer()
            .unwrap()
    };
    {
        let a = open();
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
    }
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(2)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::Acknowledged);
    let foreign = rusqlite::Connection::open(&path).unwrap();
    foreign.execute_batch("BEGIN IMMEDIATE").unwrap();
    let a = open();
    foreign.execute_batch("ROLLBACK").unwrap();
    assert!(latch_rows(&path).1.is_some(), "not written at open");
    let at = datetime!(2026-11-01 00:00 UTC);
    assert!(a.checkpoint_signed(at).is_err(), "nothing signed before it");
    assert!(a.settle_checkpoints().is_err());
    assert!(a.last_checkpoint().unwrap().is_none());
    let mine = a.append(record(3)).unwrap();
    assert_eq!(mine.seq, 4, "after the acknowledgement at seq 3");
    assert_eq!(latch_rows(&path).1, None);
    let cp = a.checkpoint_signed(at).unwrap();
    assert_eq!(cp.seq, 4);
    assert!(a.verify_chain().unwrap().ok);
}

/// A second latch while a marker is in the file (another store with the latch on, on the same
/// file) keeps the first marker: the one that says where the first foreign write was.
#[test]
fn a_second_latch_keeps_the_first_marker() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two.sqlite");
    let a = ours(&path);
    let b = ours(&path);
    a.append(record(0)).unwrap();
    assert!(is_latched(&b.append(record(1)), 0, 1));
    b.wait_for_single_writer_marker();
    let first = latch_rows(&path).0.expect("b's marker");
    // `a` read no marker at open and goes on; a third writer then latches it.
    a.append(record(2)).unwrap();
    theirs(&path).append(record(3)).unwrap();
    assert!(is_latched(&a.append(record(4)), 2, 3));
    a.wait_for_single_writer_marker();
    assert_eq!(latch_rows(&path).0, Some(first));
    drop((a, b));
    let m = super::single_writer_latch(&path, SingleWriterAck::Show)
        .unwrap()
        .marker
        .unwrap();
    assert_eq!((m.expected_seq, m.found_seq), (0, 1));
}

/// The latch can close in a read transaction while another process holds the file's write
/// lock. The marker is then tried again until it is written: it is not in the file while
/// the lock is held (the stats say so), it is once the lock is let go, and the next start is
/// latched.
#[test]
fn a_marker_that_cannot_be_written_yet_is_tried_again() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r1.sqlite");
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2)
            .with_inline_signer()
            .with_single_writer()
            .unwrap()
    };
    let a = open();
    a.append(record(0)).unwrap();
    assert_eq!(theirs(&path).append(record(1)).unwrap().seq, 2);
    let foreign = rusqlite::Connection::open(&path).unwrap();
    foreign.execute_batch("BEGIN IMMEDIATE").unwrap();
    // The signer's pass finds the other row in its read transaction.
    assert!(is_latched(&a.settle_checkpoints(), 1, 2));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while a.single_writer_marker_failed_tries() < 2 {
        assert!(std::time::Instant::now() < deadline, "no try failed");
        std::thread::yield_now();
    }
    assert!(a.append_stats().single_writer_marker_unwritten);
    assert_eq!(latch_rows(&path).0, None);
    foreign.execute_batch("ROLLBACK").unwrap();
    drop(foreign);
    a.wait_for_single_writer_marker();
    assert!(!a.append_stats().single_writer_marker_unwritten);
    assert!(latch_rows(&path).0.is_some());
    drop(a);
    let a = open();
    assert!(is_latched(&a.settle_checkpoints(), 1, 2));
    assert!(a.last_checkpoint().unwrap().is_none());
}

/// A marker row that does not parse is shown as it is, and removed only when the operator
/// names it as unreadable, with the head seq; the record in the log carries its digest.
#[test]
fn an_unreadable_marker_is_removed_only_when_named() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("u.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
    }
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, 'latched by hand')",
        [super::SINGLE_WRITER_MARKER_KEY],
    )
    .unwrap();
    drop(c);
    assert!(SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .is_err());
    let r = super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    assert_eq!(r.unreadable_marker.as_deref(), Some("latched by hand"));
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::UnreadableNotNamed);
    let r = super::single_writer_latch(&path, SingleWriterAck::HeadUnreadable(2)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::WrongHead);
    let r = super::single_writer_latch(&path, SingleWriterAck::HeadUnreadable(1)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::Acknowledged);
    let a = ours(&path);
    let info = a.head().unwrap().unwrap().record.single_writer.unwrap();
    assert_eq!(info.expected_seq, None);
    assert_eq!(
        info.unreadable_marker_sha256.as_deref(),
        Some(attenuo_core::digest::sha256_bytes(b"latched by hand").as_str())
    );
}

/// The command refuses a file that is not an attenuo database, without leaving the fence's
/// lock file next to it.
#[test]
fn a_file_that_is_not_an_audit_log_is_refused_with_no_lock_file_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("other.sqlite");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE t (x)")
        .unwrap();
    let r = super::single_writer_latch(&path, SingleWriterAck::Show);
    assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
    assert!(!super::WriterFence::lock_path(&path).exists());
}

/// The check before its own connection's closure runs finds a row another process wrote
/// before the call, so what the closure then writes does not make that row the store's own.
#[test]
fn its_own_connection_checks_the_head_before_the_closure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pre.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    theirs(&path).append(record(1)).unwrap();
    a.with_connection(|c| Ok(c.execute("UPDATE audit SET decision = decision WHERE seq = 1", [])?))
        .unwrap();
    assert!(is_latched(&a.append(record(2)), 1, 2));
}

/// A store without the latch ignores the marker: tools and tests that share the file work as
/// before, and they leave the marker where it is.
#[test]
fn a_store_without_the_latch_ignores_the_marker() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("i.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
    }
    let t = theirs(&path);
    assert_eq!(t.append(record(3)).unwrap().seq, 3);
    assert_eq!(t.append_stats().single_writer_latched, None);
    drop(t);
    assert!(is_latched(&ours(&path).append(record(4)), 1, 2));
}

/// A marker row that is not one (the file was changed by hand) keeps a store with the latch
/// on from opening, rather than starting it clean.
#[test]
fn a_marker_that_does_not_parse_refuses_the_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.sqlite");
    theirs(&path)
        .with_connection(|c| {
            Ok(c.execute(
                "INSERT INTO audit_meta (key, value) VALUES (?1, 'latched')",
                [super::SINGLE_WRITER_MARKER_KEY],
            )?)
        })
        .unwrap();
    let r = SqliteAudit::open(&path).unwrap().with_single_writer();
    assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
}

/// A row another process appends while the store's own connection is in use (a test's
/// closure) is not taken as the store's own: the next append still latches.
#[test]
fn a_foreign_row_during_its_own_connection_is_not_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("l.sqlite");
    let a = ours(&path);
    a.append(record(0)).unwrap();
    let b = theirs(&path);
    a.with_connection(|c| {
        let _: i64 = c.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))?;
        b.append(record(1)).unwrap();
        // And a write of its own in the same call.
        c.execute("UPDATE audit SET decision = decision WHERE seq = 1", [])?;
        Ok(())
    })
    .unwrap();
    assert!(is_latched(&a.append(record(2)), 1, 2));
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

/// A backup of a latched file holds the marker, so a server restored from it starts
/// latched too.
#[test]
fn a_backup_of_a_latched_file_restores_latched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
    }
    let copy = dir.path().join("copy.sqlite");
    super::backup(&path, &copy).unwrap();
    assert!(is_latched(&ours(&copy).append(record(3)), 1, 2));
}

/// `attenuo audit single-writer` refuses a file whose `min_reader_version` is above the record
/// format this build reads, before it reads or writes anything, as every other open does.
#[test]
fn the_latch_command_refuses_a_file_for_a_newer_reader() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        theirs(&path).append(record(1)).unwrap();
        assert!(is_latched(&a.append(record(2)), 1, 2));
    }
    super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "UPDATE audit_meta SET value = '{}' WHERE key = 'min_reader_version'",
            crate::READER_VERSION + 1
        ))
        .unwrap();
    let before = latch_rows(&path);
    for ask in [SingleWriterAck::Show, SingleWriterAck::Head(2)] {
        let err = super::single_writer_latch(&path, ask)
            .unwrap_err()
            .to_string();
        assert!(err.contains("min_reader_version"), "{err}");
    }
    assert_eq!(latch_rows(&path), before, "nothing written");
}

/// A restart remembers the head of every chain the file holds, the platform chain's among
/// them (its name is reserved, so it is no tenant name): the platform's next record after a
/// restart is chained on, and another writer's record on it still latches the store.
#[test]
fn a_restart_remembers_the_platform_chains_head() {
    use crate::chains::AuditChainsIn as _;
    let opts = crate::pending::ChainOptions {
        slack: false,
        synced: false,
    };
    let platform = attenuo_core::TenantId::platform();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.sqlite");
    {
        let a = ours(&path);
        a.chain_append(&platform, record(0), opts).unwrap();
        a.chain_append(&acme, record(1), opts).unwrap();
    }
    let a = ours(&path);
    assert_eq!(a.chain_append(&platform, record(2), opts).unwrap().seq, 2);
    assert_eq!(a.chain_append(&acme, record(3), opts).unwrap().seq, 2);
    assert_eq!(a.append_stats().single_writer_latched, None);
    theirs(&path)
        .chain_append(&platform, record(4), opts)
        .unwrap();
    let r = a.chain_append(&platform, record(5), opts);
    assert!(is_latched(&r, 2, 3), "{r:?}");
}

/// A latch on the platform chain is acknowledged as any other: the next store writes the
/// acknowledgement into the platform chain, names that chain in it, and then appends to every
/// chain again.
#[test]
fn an_acknowledgement_on_the_platform_chain_goes_into_it() {
    use crate::chains::AuditChainsIn as _;
    let opts = crate::pending::ChainOptions {
        slack: false,
        synced: false,
    };
    let platform = attenuo_core::TenantId::platform();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("q.sqlite");
    {
        let a = ours(&path);
        a.append(record(0)).unwrap();
        a.chain_append(&platform, record(1), opts).unwrap();
        theirs(&path)
            .chain_append(&platform, record(2), opts)
            .unwrap();
        let r = a.chain_append(&platform, record(3), opts);
        assert!(is_latched(&r, 1, 2), "{r:?}");
    }
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(2)).unwrap();
    assert_eq!(r.outcome, super::Acknowledged::Acknowledged);
    assert_eq!(r.marker.unwrap().chain.as_deref(), Some("platform"));

    // An acknowledgement that names a chain no store keeps was not written by the command:
    // nothing is appended after it.
    for name in ["default", "attenuo-x", "Acme"] {
        let other = dir.path().join(format!("{name}.sqlite"));
        std::fs::copy(&path, &other).unwrap();
        rusqlite::Connection::open(&other)
            .unwrap()
            .execute(
                "UPDATE audit_meta SET value = replace(value, '\"platform\"', ?1) \
                 WHERE key = 'single_writer_acknowledged'",
                [format!("\"{name}\"")],
            )
            .unwrap();
        let e = ours(&other).append(record(3)).unwrap_err().to_string();
        assert!(e.contains(&format!("names the chain `{name}`")), "{e}");
    }

    let a = ours(&path);
    assert_eq!(a.append_stats().single_writer_latched, None);
    assert_eq!(latch_rows(&path), (None, None));
    let written = a.chain_range(&platform, 3, 10).unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0].record.tool, super::ACKNOWLEDGE_TOOL);
    assert_eq!(written[0].record.tenant.as_deref(), Some("platform"));
    let info = written[0].record.single_writer.clone().unwrap();
    assert_eq!(info.chain.as_deref(), Some("platform"));
    assert_eq!(info.head_seq, 2);
    assert_eq!(a.append(record(4)).unwrap().seq, 2);
    assert_eq!(a.chain_append(&platform, record(5), opts).unwrap().seq, 4);
    assert_eq!(a.chain_append(&acme, record(6), opts).unwrap().seq, 1);
}
