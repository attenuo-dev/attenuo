//! The cursors of the audit export (`[[audit.export]]`, ADR-0036) on Postgres: one row per
//! sink in `audit_export_cursors`, as on SQLite (`sqlite/export_cursor.rs`).
//!
//! Every write is one write transaction behind the fence that reads the cursor row `FOR
//! UPDATE` first, so two handles that move one cursor run one after the other, and a cursor
//! only moves forward (a compare-and-set on `delivered_seq`). A prune moves the active cursors
//! below its boundary in its own transaction ([`record_prune_drops`]).
//!
//! [`AuditExportCursors::export_mark_inflight`] needs no sync of its own: every commit on
//! Postgres is durable when it returns (`synchronous_commit` is on for the audit writes), so
//! the batch's records and the mark are on stable storage before the batch leaves the host.
//!
//! One difference from SQLite, fail closed: [`AuditExportCursors::export_commit`] refuses a
//! `through` past the head of the log ([`AuditError::Storage`]); SQLite accepts it.

use time::OffsetDateTime;
use tokio_postgres::Row;

use super::log::{seq_of, PostgresAudit};
use super::trust::Trust;
use super::{big, fmt_time, get, Tx};
use crate::audit_store::AuditExportCursors;
use crate::error::AuditError;
use crate::{ExportCursor, ExportDrop, ExportProgress, ExportSinkSpec, ExportStart};

/// The columns of a cursor, in the order [`cursor_of`] reads them.
macro_rules! cursor_columns {
    () => {
        "name, delivered_seq, delivered_hash, last_sent_seq, inflight_through, \
         pending_dropped, dropped_total, last_drop_from, last_drop_through, last_drop_at, \
         max_lag_records, active, delivered_at, created_at"
    };
}

pub(super) use cursor_columns;

fn u64_col(row: &Row, i: usize) -> Result<u64, AuditError> {
    seq_of(get(row, i)?)
}

fn opt_u64_col(row: &Row, i: usize) -> Result<Option<u64>, AuditError> {
    get::<Option<i64>>(row, i)?.map(seq_of).transpose()
}

pub(super) fn cursor_of(row: &Row) -> Result<ExportCursor, AuditError> {
    let last_drop = match (opt_u64_col(row, 7)?, opt_u64_col(row, 8)?, get(row, 9)?) {
        (Some(from), Some(through), Some(at)) => Some(ExportDrop { from, through, at }),
        _ => None,
    };
    Ok(ExportCursor {
        name: get(row, 0)?,
        delivered_seq: u64_col(row, 1)?,
        delivered_hash: get(row, 2)?,
        last_sent_seq: u64_col(row, 3)?,
        inflight_through: opt_u64_col(row, 4)?,
        pending_dropped: u64_col(row, 5)?,
        dropped_total: u64_col(row, 6)?,
        last_drop,
        max_lag_records: opt_u64_col(row, 10)?,
        active: get(row, 11)?,
        delivered_at: get(row, 12)?,
        created_at: get(row, 13)?,
    })
}

fn cursor_in(tx: &mut Tx<'_>, name: &str) -> Result<Option<ExportCursor>, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM audit_export_cursors WHERE name = $1"
        ),
        &[&name],
    )?
    .map(|r| cursor_of(&r))
    .transpose()
}

/// The cursor row of `name`, locked for the rest of the transaction.
fn cursor_locked(tx: &mut Tx<'_>, name: &str) -> Result<ExportCursor, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM audit_export_cursors WHERE name = $1 FOR UPDATE"
        ),
        &[&name],
    )?
    .map(|r| cursor_of(&r))
    .transpose()?
    .ok_or_else(|| no_row(name))
}

fn all_cursors(tx: &mut Tx<'_>) -> Result<Vec<ExportCursor>, AuditError> {
    tx.query(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM audit_export_cursors ORDER BY name"
        ),
        &[],
    )?
    .iter()
    .map(cursor_of)
    .collect()
}

fn active_cursors(tx: &mut Tx<'_>) -> Result<Vec<ExportCursor>, AuditError> {
    tx.query(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM audit_export_cursors WHERE active ORDER BY name"
        ),
        &[],
    )?
    .iter()
    .map(cursor_of)
    .collect()
}

/// `(through_seq, through_hash)` of the prune anchor the reads trust (`trust.rs`); `(0,
/// None)` for a log never pruned. An anchor nobody signed moves no cursor.
fn floor_of(tx: &mut Tx<'_>, trust: &Trust) -> Result<(u64, Option<String>), AuditError> {
    Ok(match super::trust::trusted_anchor(tx, trust)? {
        Some(a) => (a.anchor.through_seq, Some(a.anchor.through_hash)),
        None => (0, None),
    })
}

/// `(seq, entry_hash)` of the head.
fn head_of(tx: &mut Tx<'_>) -> Result<(u64, String), AuditError> {
    let r = tx.query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?;
    Ok((seq_of(get(&r, 0)?)?, get(&r, 1)?))
}

pub(super) fn allowed_through(c: &ExportCursor, head: u64) -> u64 {
    match c.max_lag_records {
        Some(lag) => c.delivered_seq.max(head.saturating_sub(lag)),
        None => c.delivered_seq,
    }
}

/// The largest boundary the active sinks let a prune reach with the head at `head`, and the
/// sink that sets it; `None` when no sink is active.
pub(super) fn prune_bound(tx: &mut Tx<'_>, head: u64) -> Result<Option<(u64, String)>, AuditError> {
    Ok(active_cursors(tx)?
        .into_iter()
        .map(|c| (allowed_through(&c, head), c.name))
        .min())
}

/// In the prune's transaction: move every active sink still below `through` to it and
/// count the records after its cursor as dropped, as on SQLite.
pub(super) fn record_prune_drops(
    tx: &mut Tx<'_>,
    through: u64,
    through_hash: &str,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let rows: Vec<ExportCursor> = tx
        .query(
            concat!(
                "SELECT ",
                cursor_columns!(),
                " FROM audit_export_cursors WHERE active ORDER BY name FOR UPDATE"
            ),
            &[],
        )?
        .iter()
        .map(cursor_of)
        .collect::<Result<_, _>>()?;
    for c in rows {
        if c.delivered_seq >= through {
            continue;
        }
        let from = c.delivered_seq + 1;
        drop_through(tx, &c, from, through, Some(through_hash), now)?;
    }
    Ok(())
}

/// Move `c` to `through`, counting `from..=through` as dropped.
fn drop_through(
    tx: &mut Tx<'_>,
    c: &ExportCursor,
    from: u64,
    through: u64,
    through_hash: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let n = big(through + 1 - from, "count")?;
    tx.execute(
        "UPDATE audit_export_cursors SET delivered_seq = $2, delivered_hash = $3, \
         pending_dropped = pending_dropped + $4, dropped_total = dropped_total + $4, \
         last_drop_from = $5, last_drop_through = $2, last_drop_at = $6, \
         inflight_through = NULL WHERE name = $1",
        &[
            &c.name,
            &big(through, "seq")?,
            &through_hash,
            &n,
            &big(from, "seq")?,
            &fmt_time(now)?,
        ],
    )?;
    Ok(())
}

impl AuditExportCursors for PostgresAudit {
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        let at = fmt_time(now)?;
        let lags = sinks
            .iter()
            .map(|s| {
                s.max_lag_records
                    .map(|l| big(l, "max_lag_records"))
                    .transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.inner.store.write(|tx| {
            // The head and the floor as this transaction reads them. The table is locked so
            // that two registrations run one after the other. EXCLUSIVE, not SHARE ROW
            // EXCLUSIVE: it also waits for a cursor writer that holds a row FOR UPDATE (ROW
            // SHARE), so the writer's UPDATE never queues behind this lock while this
            // transaction's UPDATE waits for the writer's row (a deadlock).
            tx.batch("LOCK TABLE audit_export_cursors IN EXCLUSIVE MODE")?;
            let (head, head_hash) = head_of(tx)?;
            let (floor, floor_hash) = floor_of(tx, &self.inner.trust)?;
            tx.execute("UPDATE audit_export_cursors SET active = false", &[])?;
            for (s, lag) in sinks.iter().zip(&lags) {
                if cursor_in(tx, &s.name)?.is_none() {
                    let (seq, hash) = match s.start {
                        ExportStart::Beginning => (floor, floor_hash.clone()),
                        ExportStart::Now => (head, (head > 0).then(|| head_hash.clone())),
                    };
                    let mut key = [0u8; 32];
                    aws_lc_rs::rand::SecureRandom::fill(
                        &aws_lc_rs::rand::SystemRandom::new(),
                        &mut key,
                    )
                    .map_err(|_| {
                        AuditError::Storage("no random bytes for an export blind key".into())
                    })?;
                    let bytes: &[u8] = &key;
                    let inserted = tx.execute(
                        "INSERT INTO audit_export_cursors (name, delivered_seq, delivered_hash, \
                         max_lag_records, active, created_at, blind_key) \
                         VALUES ($1, $2, $3, $4, true, $5, $6)",
                        &[&s.name, &big(seq, "seq")?, &hash, lag, &at, &bytes],
                    );
                    key.fill(0);
                    inserted?;
                } else {
                    tx.execute(
                        "UPDATE audit_export_cursors SET active = true, max_lag_records = $2 \
                         WHERE name = $1",
                        &[&s.name, lag],
                    )?;
                }
            }
            all_cursors(tx)
        })
    }

    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        self.inner.store.fenced_snapshot(|tx| cursor_in(tx, name))
    }

    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        self.inner.store.fenced_snapshot(all_cursors)
    }

    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        let through = big(through, "seq")?;
        self.inner.store.write(|tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "UPDATE audit_export_cursors SET inflight_through = $2 WHERE name = $1",
                &[&name, &through],
            )?;
            if n == 0 {
                return Err(no_row(name));
            }
            Ok(())
        })
    }

    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        let v: Option<Vec<u8>> = self.inner.store.fenced_snapshot(|tx| {
            tx.query_opt(
                "SELECT blind_key FROM audit_export_cursors WHERE name = $1",
                &[&name],
            )?
            .map(|r| get(&r, 0))
            .transpose()
        })?;
        v.map(|mut v| {
            let key = <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                AuditError::Storage(format!("audit export sink `{name}`: bad blind key"))
            });
            v.fill(0);
            key
        })
        .transpose()
    }

    fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError> {
        self.inner.store.fenced_snapshot(|tx| {
            let (head, _) = head_of(tx)?;
            prune_bound(tx, head)
        })
    }

    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        let at = fmt_time(now)?;
        self.inner.store.write(|tx| {
            let c = cursor_locked(tx, name)?;
            let (head, _) = head_of(tx)?;
            if p.through > head {
                return Err(AuditError::Storage(format!(
                    "audit export sink `{name}`: delivered through seq {}, past the head at \
                     seq {head}",
                    p.through
                )));
            }
            let raced = c.delivered_seq != p.after;
            let last_sent = p.last_sent.unwrap_or(c.last_sent_seq).max(c.last_sent_seq);
            let pending = if raced || p.last_sent.is_none() {
                c.pending_dropped
            } else {
                0
            };
            if p.through > c.delivered_seq {
                tx.execute(
                    "UPDATE audit_export_cursors SET delivered_seq = $2, delivered_hash = $3, \
                     last_sent_seq = $4, pending_dropped = $5, inflight_through = NULL, \
                     delivered_at = $6 WHERE name = $1",
                    &[
                        &name,
                        &big(p.through, "seq")?,
                        &p.through_hash,
                        &big(last_sent, "seq")?,
                        &big(pending, "count")?,
                        &at,
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE audit_export_cursors SET last_sent_seq = $2, pending_dropped = $3, \
                     inflight_through = NULL, delivered_at = $4 WHERE name = $1",
                    &[&name, &big(last_sent, "seq")?, &big(pending, "count")?, &at],
                )?;
            }
            cursor_in(tx, name)?.ok_or_else(|| no_row(name))
        })
    }

    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        // A read first: the write is needed only after a prune that passed the cursor while
        // the sink was not active, which is rare.
        let behind = self.inner.store.fenced_snapshot(|tx| {
            let c = cursor_in(tx, name)?.ok_or_else(|| no_row(name))?;
            Ok(c.delivered_seq < floor_of(tx, &self.inner.trust)?.0)
        })?;
        if !behind {
            return Ok(None);
        }
        self.inner.store.write(|tx| {
            let c = cursor_locked(tx, name)?;
            let (floor, floor_hash) = floor_of(tx, &self.inner.trust)?;
            if c.delivered_seq >= floor {
                return Ok(None);
            }
            let from = c.delivered_seq + 1;
            drop_through(tx, &c, from, floor, floor_hash.as_deref(), now)?;
            Ok(Some((from, floor)))
        })
    }

    fn export_head(&self) -> Result<u64, AuditError> {
        self.inner.store.fenced_snapshot(|tx| Ok(head_of(tx)?.0))
    }
}

pub(super) fn no_row(name: &str) -> AuditError {
    AuditError::Storage(format!("audit export sink `{name}` has no cursor row"))
}
