//! The cursors of the audit export (`[[audit.export]]`, ADR-0036): one row per sink in
//! `audit_export_cursors`, in the log's own file, saying how far the sink has delivered.
//!
//! The exporter reads committed records after a sink's cursor, sends them, and then moves the
//! cursor ([`SqliteAudit::export_commit`]). Before it sends a batch it records the batch's
//! last seq as `inflight_through` ([`SqliteAudit::export_mark_inflight`]) in an ordinary
//! commit, then, with no lock held, syncs the WAL file from a descriptor of its own: that
//! writes out every frame committed so far, the batch's records and the mark included, so no
//! record leaves the host before it is on disk, and a restart that finds `inflight_through`
//! above `delivered_seq` knows those records may have arrived. The sync is not made under the
//! store's lock or the write gate, so appends do not wait for it.
//!
//! Every write of this module is one short transaction under the store's lock and the write
//! gate, as an append is, with no sync: an append may wait behind one of them, never behind
//! a disk flush. [`SqliteAudit::export_skip_pruned`] reads first and writes only when the
//! cursor is below the log's start.
//!
//! A prune (ADR-0015) reads the active rows in its own transaction: it is refused with
//! [`PruneGuard::ExportBehind`](super::PruneGuard::ExportBehind) through a boundary an active
//! sink has not delivered, unless the sink's `max_lag_records` lets the log go that far
//! ahead of it. Then the prune moves the sink's cursor to its boundary and counts the records
//! it skipped as dropped ([`record_prune_drops`]), in the same transaction.

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::Serialize;
use time::OffsetDateTime;

use super::log::head_link;
use super::{fmt_time, seq_to_i64, SqliteAudit};
use crate::error::AuditError;

/// Where a new sink's cursor starts (`[[audit.export]] start`). Read only when its row is
/// created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExportStart {
    /// At the first record the log still holds: the sink is sent the whole retained log.
    #[default]
    Beginning,
    /// After the head as it is when the row is created: only records written from then on.
    Now,
}

/// A configured sink, as [`SqliteAudit::export_register`] takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSinkSpec {
    /// The sink's name, the row's key.
    pub name: String,
    /// `max_lag_records`: how far the log may run ahead of the sink before a prune may drop
    /// records it has not delivered. `None`: never.
    pub max_lag_records: Option<u64>,
    /// Where a new row starts.
    pub start: ExportStart,
}

/// The last records a prune deleted before a sink delivered them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportDrop {
    /// First seq dropped.
    pub from: u64,
    /// Last seq dropped.
    pub through: u64,
    /// When (RFC 3339).
    pub at: String,
}

/// One row of `audit_export_cursors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportCursor {
    /// The sink's name.
    pub name: String,
    /// Every record at or below this seq is done for the sink: sent, left out by its filter,
    /// or dropped by a prune. 0 before the first.
    pub delivered_seq: u64,
    /// The entry hash at `delivered_seq`, when known (`None` at 0, or for a cursor placed
    /// before the first record of a pruned log whose anchor hash it did not read).
    pub delivered_hash: Option<String>,
    /// The seq of the last record actually sent; 0 when none was.
    pub last_sent_seq: u64,
    /// The last seq of a batch that was about to be sent and whose delivery is not recorded
    /// yet. Above `delivered_seq` after a restart: those records may have arrived already.
    pub inflight_through: Option<u64>,
    /// Records dropped since the last record sent; the next record sent carries the count.
    pub pending_dropped: u64,
    /// Records dropped in all.
    pub dropped_total: u64,
    /// The last drop.
    pub last_drop: Option<ExportDrop>,
    /// The sink's `max_lag_records`, as registered.
    pub max_lag_records: Option<u64>,
    /// The sink is in the configuration of the running server: only active rows hold back a
    /// prune.
    pub active: bool,
    /// When the cursor last moved (RFC 3339).
    pub delivered_at: Option<String>,
    /// When the row was created (RFC 3339).
    pub created_at: String,
}

/// What [`SqliteAudit::export_commit`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportProgress {
    /// The cursor's `delivered_seq` the batch was read after.
    pub after: u64,
    /// The batch's last seq: every record up to here is done.
    pub through: u64,
    /// The entry hash at `through`.
    pub through_hash: String,
    /// The last seq the batch sent, when it sent any.
    pub last_sent: Option<u64>,
}

/// The table, created by migration 9.
pub(super) const EXPORT_CURSOR_SCHEMA: &str = "
CREATE TABLE audit_export_cursors (
    name              TEXT PRIMARY KEY,
    delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
    delivered_hash    TEXT NULL,
    last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
    inflight_through  INTEGER NULL,
    pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
    dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
    last_drop_from    INTEGER NULL,
    last_drop_through INTEGER NULL,
    last_drop_at      TEXT NULL,
    max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
    active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    delivered_at      TEXT NULL,
    created_at        TEXT NOT NULL,
    blind_key         BLOB NOT NULL CHECK (length(blind_key) = 32)
);";

const COLUMNS: &str = "name, delivered_seq, delivered_hash, last_sent_seq, inflight_through, \
     pending_dropped, dropped_total, last_drop_from, last_drop_through, last_drop_at, \
     max_lag_records, active, delivered_at, created_at";

fn u64_col(row: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    let v: i64 = row.get(i)?;
    Ok(u64::try_from(v).unwrap_or(0))
}

fn opt_u64_col(row: &Row<'_>, i: usize) -> rusqlite::Result<Option<u64>> {
    let v: Option<i64> = row.get(i)?;
    Ok(v.map(|v| u64::try_from(v).unwrap_or(0)))
}

fn cursor_from_row(row: &Row<'_>) -> rusqlite::Result<ExportCursor> {
    let last_drop = match (opt_u64_col(row, 7)?, opt_u64_col(row, 8)?, row.get(9)?) {
        (Some(from), Some(through), Some(at)) => Some(ExportDrop { from, through, at }),
        _ => None,
    };
    Ok(ExportCursor {
        name: row.get(0)?,
        delivered_seq: u64_col(row, 1)?,
        delivered_hash: row.get(2)?,
        last_sent_seq: u64_col(row, 3)?,
        inflight_through: opt_u64_col(row, 4)?,
        pending_dropped: u64_col(row, 5)?,
        dropped_total: u64_col(row, 6)?,
        last_drop,
        max_lag_records: opt_u64_col(row, 10)?,
        active: row.get::<_, i64>(11)? == 1,
        delivered_at: row.get(12)?,
        created_at: row.get(13)?,
    })
}

fn cursor_in(conn: &Connection, name: &str) -> Result<Option<ExportCursor>, AuditError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM audit_export_cursors WHERE name = ?1"
        ))?
        .query_row([name], cursor_from_row)
        .optional()?)
}

fn active_cursors(conn: &Connection) -> Result<Vec<ExportCursor>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM audit_export_cursors WHERE active = 1 ORDER BY name"
    ))?;
    let rows = stmt.query_map([], cursor_from_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// `(through_seq, through_hash)` of the newest prune anchor; `(0, None)` for a log never
/// pruned.
fn floor_of(conn: &Connection) -> Result<(u64, Option<String>), AuditError> {
    let row: Option<(i64, String)> = conn
        .prepare_cached(
            "SELECT through_seq, through_hash FROM audit_anchors \
             ORDER BY through_seq DESC LIMIT 1",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match row {
        Some((s, h)) => (u64::try_from(s).unwrap_or(0), Some(h)),
        None => (0, None),
    })
}

/// How far a sink lets a prune go with the log's head at `head`: its cursor, or, with
/// `max_lag_records`, `head - max_lag_records` when that is further.
fn allowed_through(c: &ExportCursor, head: u64) -> u64 {
    match c.max_lag_records {
        Some(lag) => c.delivered_seq.max(head.saturating_sub(lag)),
        None => c.delivered_seq,
    }
}

/// The largest boundary the active sinks let a prune reach with the head at `head`, and the
/// sink that sets it; `None` when no sink is active.
pub(super) fn prune_bound(
    conn: &Connection,
    head: u64,
) -> Result<Option<(u64, String)>, AuditError> {
    Ok(active_cursors(conn)?
        .into_iter()
        .map(|c| (allowed_through(&c, head), c.name))
        .min())
}

/// The prune guard (inside the prune's transaction): refuse `through` when an active sink
/// has not delivered it and its `max_lag_records` does not let the prune go that far.
pub(super) fn check_prune(conn: &Connection, through: u64) -> Result<(), AuditError> {
    let (head, _) = head_link(conn)?;
    if let Some((bound, name)) = prune_bound(conn, head)?.filter(|(b, _)| *b < through) {
        return Err(AuditError::PruneRefused {
            guard: super::PruneGuard::ExportBehind,
            detail: format!(
                "[[audit.export]] `{name}` has not delivered the records through seq \
                 {through}: it lets a prune reach seq {bound}; try again once it has \
                 delivered them, or set its max_lag_records"
            ),
        });
    }
    Ok(())
}

/// In the prune's transaction, after its guards passed: move every active sink still below
/// `through` to it and count every record after its cursor through `through` as dropped.
/// That includes records an earlier prune removed while the sink was not active and that
/// the sink has not counted yet (it was put back, and this prune came before its first
/// step): no such prune moved an inactive cursor, so nothing was counted for them then. The
/// exporter of each such sink finds the drop in its row and reports it.
pub(super) fn record_prune_drops(
    conn: &Connection,
    through: u64,
    through_hash: &str,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    for c in active_cursors(conn)? {
        if c.delivered_seq >= through {
            continue;
        }
        let from = c.delivered_seq + 1;
        drop_through(conn, &c, from, through, Some(through_hash), now)?;
    }
    Ok(())
}

/// Move `c` to `through`, counting `from..=through` as dropped.
fn drop_through(
    conn: &Connection,
    c: &ExportCursor,
    from: u64,
    through: u64,
    through_hash: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let n = through + 1 - from;
    conn.execute(
        "UPDATE audit_export_cursors SET delivered_seq = ?2, delivered_hash = ?3, \
         pending_dropped = pending_dropped + ?4, dropped_total = dropped_total + ?4, \
         last_drop_from = ?5, last_drop_through = ?2, last_drop_at = ?6, \
         inflight_through = NULL WHERE name = ?1",
        params![
            c.name,
            seq_to_i64(through)?,
            through_hash,
            seq_to_i64(n)?,
            seq_to_i64(from)?,
            fmt_time(now)?,
        ],
    )?;
    Ok(())
}

/// Tests: how many times [`SqliteAudit::export_mark_inflight`] synced the WAL, in this
/// process: only syncs that were made and succeeded count.
#[cfg(any(test, feature = "testing"))]
pub static EXPORT_SYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Tests: the database files whose export syncs fail ([`SqliteAudit::fail_export_syncs`]).
#[cfg(any(test, feature = "testing"))]
static EXPORT_SYNC_FAILS: std::sync::Mutex<Vec<std::path::PathBuf>> =
    std::sync::Mutex::new(Vec::new());

impl SqliteAudit {
    /// Register the configured sinks: create a row for each new one (at the first retained
    /// record, or after the head, as its `start` says), set each one's `max_lag_records` and
    /// mark it active, and mark every other row inactive. One transaction under the write
    /// gate. Returns every row, oldest name first.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Sqlite`] when a statement or the commit fails (nothing changes then),
    /// [`AuditError::TimeFormat`] when `now` cannot be written, and [`AuditError::Storage`]
    /// for a `max_lag_records` above `i64::MAX`.
    pub fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (head, head_hash) = head_link(&tx)?;
        let (floor, floor_hash) = floor_of(&tx)?;
        let at = fmt_time(now)?;
        tx.execute("UPDATE audit_export_cursors SET active = 0", [])?;
        for s in sinks {
            let lag = s.max_lag_records.map(seq_to_i64).transpose()?;
            if cursor_in(&tx, &s.name)?.is_none() {
                let (seq, hash) = match s.start {
                    ExportStart::Beginning => (floor, floor_hash.clone()),
                    ExportStart::Now => (head, (head > 0).then(|| head_hash.clone())),
                };
                let mut key = [0u8; 32];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key)
                    .map_err(|_| {
                        AuditError::Storage("no random bytes for an export blind key".into())
                    })?;
                let inserted = tx.execute(
                    "INSERT INTO audit_export_cursors (name, delivered_seq, delivered_hash, \
                     max_lag_records, active, created_at, blind_key) \
                     VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
                    params![s.name, seq_to_i64(seq)?, hash, lag, at, &key[..]],
                );
                key.fill(0);
                inserted?;
            } else {
                tx.execute(
                    "UPDATE audit_export_cursors SET active = 1, max_lag_records = ?2 \
                     WHERE name = ?1",
                    params![s.name, lag],
                )?;
            }
        }
        let mut stmt = tx.prepare(&format!(
            "SELECT {COLUMNS} FROM audit_export_cursors ORDER BY name"
        ))?;
        let rows: Vec<ExportCursor> = stmt
            .query_map([], cursor_from_row)?
            .collect::<Result<_, _>>()?;
        drop(stmt);
        tx.commit()?;
        Ok(rows)
    }

    /// The cursor of sink `name`, if it has a row.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Sqlite`] when the query fails.
    pub fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        let conn = self.read_conn()?;
        cursor_in(&conn, name)
    }

    /// Every cursor row, active or not, by name.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    pub fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM audit_export_cursors ORDER BY name"
        ))?;
        let rows = stmt.query_map([], cursor_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Before a batch of sink `name` through `through` is sent: record `through` as in
    /// flight, then sync the WAL with no lock held (see the module docs), so every record of
    /// the batch, and the mark, are on disk before the batch leaves the host.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Sqlite`] when the write or the commit fails, and
    /// [`AuditError::Storage`] when the sink has no row or the sync fails (the batch is then
    /// not sent).
    pub fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        {
            let mut conn = self.inner.conn.lock()?;
            let _gate = self.inner.gate.hold();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let n = tx.execute(
                "UPDATE audit_export_cursors SET inflight_through = ?2 WHERE name = ?1",
                params![name, seq_to_i64(through)?],
            )?;
            if n == 0 {
                return Err(no_row(name));
            }
            tx.commit()?;
        }
        self.export_sync()
    }

    /// Make every commit so far durable, holding no lock: `fsync` of the WAL file from a
    /// descriptor of our own, which writes out every dirty page of that file whichever
    /// connection wrote it. Frames a checkpoint already copied out are in the database file,
    /// which SQLite synced before it reused the WAL. Nothing to do when every commit is synced
    /// already (`durability = "full"`) or the store is not a file. Never opens the database
    /// file itself, whose locks a close would drop.
    ///
    /// Fails closed: with relaxed commits on a file, a store whose file is not known, a WAL
    /// file that is missing (an open store in WAL mode always has one) or that cannot be
    /// opened or synced is an error, and the batch is not sent.
    fn export_sync(&self) -> Result<(), AuditError> {
        if self.inner.relaxed_sync.is_none() {
            return Ok(());
        }
        let fail = |why: String| {
            AuditError::Storage(format!("cannot sync the WAL before an export batch: {why}"))
        };
        let Some(db) = self.inner.file.clone() else {
            return Err(fail("the database file is not known".into()));
        };
        #[cfg(any(test, feature = "testing"))]
        if EXPORT_SYNC_FAILS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&db)
        {
            return Err(fail("failed on purpose (test hook)".into()));
        }
        let mut wal = db.into_os_string();
        wal.push("-wal");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal)
            .and_then(|f| f.sync_data())
            .map_err(|e| fail(e.to_string()))?;
        #[cfg(any(test, feature = "testing"))]
        EXPORT_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Tests: make every WAL sync before an export batch of this store fail (`true`), or
    /// succeed again (`false`). Keyed by the database file, so other stores of the process
    /// are not affected.
    #[cfg(any(test, feature = "testing"))]
    pub fn fail_export_syncs(&self, fail: bool) {
        let Some(db) = self.inner.file.clone() else {
            return;
        };
        let mut set = EXPORT_SYNC_FAILS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.retain(|p| *p != db);
        if fail {
            set.push(db);
        }
    }

    /// The blind key of sink `name`: 32 random bytes made when its row was created, kept in
    /// the row and never shown (not in [`ExportCursor`], the status or a log). With
    /// `omit_arguments` the sink sends HMAC-SHA256 of each hash under it instead of the hash,
    /// so a receiver cannot test guesses at the omitted members against `entry_hash`. `None`
    /// when the sink has no row.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor), and [`AuditError::Storage`] for a stored key
    /// that is not 32 bytes.
    pub fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        let conn = self.read_conn()?;
        let v: Option<Vec<u8>> = conn
            .prepare_cached("SELECT blind_key FROM audit_export_cursors WHERE name = ?1")?
            .query_row([name], |r| r.get(0))
            .optional()?;
        v.map(|mut v| {
            let key = <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                AuditError::Storage(format!("audit export sink `{name}`: bad blind key"))
            });
            v.fill(0);
            key
        })
        .transpose()
    }

    /// The sink that holds a prune back most with the log as it is now, and the seq it lets a
    /// prune reach (its cursor, or `head - max_lag_records` when that is further); `None`
    /// when no sink is active. Reads only.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    pub fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError> {
        let conn = self.read_conn()?;
        let (head, _) = head_link(&conn)?;
        prune_bound(&conn, head)
    }

    /// Record that sink `name` delivered a batch: the cursor moves to `p.through` (never
    /// back), `last_sent_seq` to `p.last_sent` when the batch sent a record, and
    /// `pending_dropped` and `inflight_through` are cleared. When a prune moved the cursor
    /// past `p.after` meanwhile (a drop), the drop's count is kept for the next record.
    /// Returns the row as it is now. Not synced: a cursor lost to a power failure sends its
    /// batch again, which at-least-once allows.
    ///
    /// # Errors
    ///
    /// As [`export_mark_inflight`](Self::export_mark_inflight), and
    /// [`AuditError::TimeFormat`] when `now` cannot be written.
    pub fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let c = cursor_in(&tx, name)?.ok_or_else(|| no_row(name))?;
        let at = fmt_time(now)?;
        let raced = c.delivered_seq != p.after;
        let last_sent = p.last_sent.unwrap_or(c.last_sent_seq).max(c.last_sent_seq);
        let pending = if raced || p.last_sent.is_none() {
            c.pending_dropped
        } else {
            0
        };
        if p.through > c.delivered_seq {
            tx.execute(
                "UPDATE audit_export_cursors SET delivered_seq = ?2, delivered_hash = ?3, \
                 last_sent_seq = ?4, pending_dropped = ?5, inflight_through = NULL, \
                 delivered_at = ?6 WHERE name = ?1",
                params![
                    name,
                    seq_to_i64(p.through)?,
                    p.through_hash,
                    seq_to_i64(last_sent)?,
                    seq_to_i64(pending)?,
                    at
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE audit_export_cursors SET last_sent_seq = ?2, pending_dropped = ?3, \
                 inflight_through = NULL, delivered_at = ?4 WHERE name = ?1",
                params![name, seq_to_i64(last_sent)?, seq_to_i64(pending)?, at],
            )?;
        }
        let out = cursor_in(&tx, name)?.ok_or_else(|| no_row(name))?;
        tx.commit()?;
        Ok(out)
    }

    /// When the log was pruned past sink `name`'s cursor while the sink was not active (a
    /// prune only moves active cursors), count the records it lost as dropped and move the
    /// cursor to the prune's boundary. Returns `(from, through)` of the drop, or `None` when
    /// the cursor is not below the log's start.
    ///
    /// # Errors
    ///
    /// As [`export_commit`](Self::export_commit).
    pub fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        // A read first: the write below is needed only after a prune that passed the cursor
        // while the sink was not active, which is rare.
        {
            let conn = self.read_conn()?;
            let c = cursor_in(&conn, name)?.ok_or_else(|| no_row(name))?;
            if c.delivered_seq >= floor_of(&conn)?.0 {
                return Ok(None);
            }
        }
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let c = cursor_in(&tx, name)?.ok_or_else(|| no_row(name))?;
        let (floor, floor_hash) = floor_of(&tx)?;
        if c.delivered_seq >= floor {
            return Ok(None);
        }
        let from = c.delivered_seq + 1;
        drop_through(&tx, &c, from, floor, floor_hash.as_deref(), now)?;
        tx.commit()?;
        Ok(Some((from, floor)))
    }

    /// The seq of the newest record (0 for an empty log), read without decoding it.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    pub fn export_head(&self) -> Result<u64, AuditError> {
        let conn = self.read_conn()?;
        Ok(head_link(&conn)?.0)
    }
}

fn no_row(name: &str) -> AuditError {
    AuditError::Storage(format!("audit export sink `{name}` has no cursor row"))
}
