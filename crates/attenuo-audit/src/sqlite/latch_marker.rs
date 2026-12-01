//! The single-writer latch kept across restarts (ADR-0038): when the latch closes, the store
//! writes a marker into the file, and a store that opens the file with the latch on and finds
//! the marker starts latched. Only an operator clears it, offline, with
//! [`single_writer_latch`] (the `attenuo audit single-writer` command).
//!
//! **The row.** One `audit_meta` row, key `single_writer_latch`, whose value is the JSON of a
//! [`SingleWriterMarker`]: where this store had left the head, and where it found it. It is
//! written in its own small transaction with `synchronous=FULL`, and touches no audit row, so
//! the chain, the checkpoints and every export stay as they are. The first marker is kept: a
//! second latch on the same file (after a restart that cleared nothing) does not overwrite it.
//! `audit_meta` is the key and value table every file has had since schema version 1, so the
//! row needs no migration.
//!
//! **When.** The latch closes inside a write transaction of the store, under the file's write
//! gate, and the marker cannot be written there: that transaction writes nothing. So the
//! store hands the marker to a short-lived thread with its own connection, which takes the
//! write gate after the transaction is let go. A marker that cannot be written (a full disk,
//! the file gone) is logged at error level; the latch in memory holds all the same. A server
//! that stops before the thread commits (a crash, a kill) leaves no marker, and its next start
//! trusts the file as before: that case cannot be detected.
//!
//! **Off.** A store without the latch ignores the marker: tools that read the file (verify,
//! export, backup) and tests that share it work as before.

use std::path::{Path, PathBuf};
use std::sync::mpsc;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use super::connection::{WriteGate, BUSY_TIMEOUT};
use crate::error::AuditError;

/// The `audit_meta` key of the marker.
pub const SINGLE_WRITER_MARKER_KEY: &str = "single_writer_latch";

/// What a latched store left in the file: the head it had written last, and the head it found
/// instead (another process's write).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleWriterMarker {
    /// The seq of the head this store had written last.
    pub expected_seq: u64,
    /// The entry hash of that head.
    pub expected_hash: String,
    /// The seq of the head found in the log instead.
    pub found_seq: u64,
    /// The entry hash of that head.
    pub found_hash: String,
    /// When the latch closed (RFC 3339, UTC).
    pub at: String,
}

/// The marker of the file `conn` is open on, if any.
///
/// # Errors
///
/// [`AuditError::Storage`] when the row is there but is not a marker (the file was changed
/// outside attenuo): a store with the latch on then refuses to open, which keeps it closed.
pub(super) fn read(conn: &Connection) -> Result<Option<SingleWriterMarker>, AuditError> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM audit_meta WHERE key = ?1",
            [SINGLE_WRITER_MARKER_KEY],
            |r| r.get(0),
        )
        .optional()?;
    value
        .map(|v| {
            serde_json::from_str(&v).map_err(|e| {
                AuditError::Storage(format!(
                    "audit_meta `{SINGLE_WRITER_MARKER_KEY}` is not a single-writer latch \
                     marker ({e}); the file was changed outside attenuo"
                ))
            })
        })
        .transpose()
}

/// Write `marker` into `file` in its own transaction, unless a marker is there already.
fn write(file: &Path, marker: &SingleWriterMarker) -> Result<(), AuditError> {
    let conn = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let value = serde_json::to_string(marker)?;
    let gate = WriteGate::for_file(Some(file));
    let _turn = gate.hold();
    conn.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO NOTHING",
        params![SINGLE_WRITER_MARKER_KEY, value],
    )?;
    Ok(())
}

/// Write `marker` into `file` on a thread of its own (the caller holds a write transaction
/// on the file). The receiver hears once the thread is done, whatever the outcome.
pub(super) fn persist(file: PathBuf, marker: SingleWriterMarker) -> mpsc::Receiver<()> {
    let (done, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("attenuo-audit-latch".into())
        .spawn(move || {
            if let Err(e) = write(&file, &marker) {
                tracing::error!(
                    error = %e,
                    "attenuo-audit: the single-writer latch is closed, but its marker could not \
                     be written to the audit database, so a restart will not know of it. Do \
                     not restart this server before every other writer is found and stopped"
                );
            }
            let _ = done.send(());
        });
    if let Err(e) = spawned {
        tracing::error!(
            error = %e,
            "attenuo-audit: the single-writer latch is closed, but the thread that writes its \
             marker could not start, so a restart will not know of it. Do not restart this \
             server before every other writer is found and stopped"
        );
    }
    rx
}

/// What [`single_writer_latch`] found in the file, and what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleWriterReport {
    /// The database file, resolved.
    pub path: PathBuf,
    /// The marker, as it was when the command started.
    pub marker: Option<SingleWriterMarker>,
    /// The head of the log now, `(seq, entry_hash)`.
    pub head: Option<(u64, String)>,
    /// Rows above the marker's expected seq: the other writer's records (and anything
    /// written after them).
    pub rows_after_expected: u64,
    /// Whether the row at the marker's expected seq still has the expected hash. `false` when
    /// the latch closed because the head moved back or its row was replaced.
    pub expected_row_intact: bool,
    /// What happened to the marker.
    pub outcome: Acknowledged,
}

/// What [`single_writer_latch`] did with the marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acknowledged {
    /// No acknowledgement was asked for: the file was not changed.
    NotAsked,
    /// There was no marker to clear: the file was not changed.
    NoMarker,
    /// The acknowledged seq is not the marker's found seq: the file was not changed.
    WrongSeq,
    /// The marker is removed: the next server starts clean on the file as it is.
    Cleared,
}

/// Show the single-writer latch marker of the database at `path`, with the server stopped,
/// and remove it when `acknowledge` names its found seq.
///
/// The command takes the server's writer fence (`<db>.lock`), so it refuses while a server
/// runs on the file. It changes nothing but the marker row, and that only when asked with the
/// right seq: an operator who acknowledges says that the other writer's rows have been looked
/// at and that the next server may append onto the log as it is.
///
/// # Errors
///
/// [`AuditError::Fenced`] when the server (or another holder) has the fence;
/// [`AuditError::Storage`] when the file is missing or the marker is not one;
/// [`AuditError::Database`] when the file cannot be read or written.
pub fn single_writer_latch(
    path: &Path,
    acknowledge: Option<u64>,
) -> Result<SingleWriterReport, AuditError> {
    let path = super::fence::resolve(path);
    if !path.is_file() {
        return Err(AuditError::Storage(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let _fence = super::WriterFence::acquire(&path)?;
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let marker = read(&conn)?;
    let head = super::log::head_link(&conn)
        .ok()
        .filter(|(seq, _)| *seq > 0);
    let (rows_after_expected, expected_row_intact) = match &marker {
        Some(m) => {
            let after: i64 = conn.query_row(
                "SELECT COUNT(*) FROM audit WHERE seq > ?1",
                [i64::try_from(m.expected_seq).unwrap_or(i64::MAX)],
                |r| r.get(0),
            )?;
            let hash: Option<String> = conn
                .query_row(
                    "SELECT entry_hash FROM audit WHERE seq = ?1",
                    [i64::try_from(m.expected_seq).unwrap_or(i64::MAX)],
                    |r| r.get(0),
                )
                .optional()?;
            (
                u64::try_from(after).unwrap_or(0),
                hash.as_deref() == Some(m.expected_hash.as_str()),
            )
        }
        None => (0, false),
    };
    let outcome = match (acknowledge, &marker) {
        (None, _) => Acknowledged::NotAsked,
        (Some(_), None) => Acknowledged::NoMarker,
        (Some(seq), Some(m)) if seq != m.found_seq => Acknowledged::WrongSeq,
        (Some(_), Some(_)) => {
            conn.pragma_update(None, "synchronous", "FULL")?;
            conn.execute(
                "DELETE FROM audit_meta WHERE key = ?1",
                [SINGLE_WRITER_MARKER_KEY],
            )?;
            Acknowledged::Cleared
        }
    };
    Ok(SingleWriterReport {
        path,
        marker,
        head,
        rows_after_expected,
        expected_row_intact,
        outcome,
    })
}
