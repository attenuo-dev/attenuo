//! The span count of each run (`run_span_counts`, schema version 10): how many rows the run
//! holds in `run_spans`, so [`add_spans`](crate::RunState::add_spans) checks the run's cap by
//! reading one row instead of the run's whole index.
//!
//! **Writers.** Three pieces of code write `run_spans`, and each one writes the count in the
//! same transaction, with one statement: `add_spans` (the new count, from the rows its
//! `DELETE`s and `INSERT OR IGNORE`s report), the revocation of a subtree and the registry's
//! prune of a lease (both delete the runs' counts with their rows). No other code may write
//! `run_spans`; `tests/span_count_writers.rs` reads the crate's SQL and fails on a new writer.
//! An `UPDATE` of an index row is refused by a trigger (it fires on `UPDATE` only).
//!
//! **Drift.** A count that disagrees with the rows (a writer that forgot it, a file edited by
//! hand, a restore of a partial copy) is looked for in three places, none of them silent:
//!
//! - `add_spans` checks what it can for free: a run with rows but no count row, a count that
//!   is higher than every row its eviction reads, and a count lower than the rows its
//!   `DELETE`s remove. It then counts the run again, writes the right count, logs an error with
//!   the run and both numbers, and redoes the write with the right total. A count that is low
//!   but above what the call deletes is not seen there: finding it needs the run's rows
//!   counted, which is the cost this table removes.
//! - Opening the store compares the sum of the counts with the number of rows (one read of
//!   each table). When they differ it recounts every run in one transaction and logs an
//!   error; it never refuses to start.
//! - [`mismatches`] compares every run's count with its rows. `GET /admin/audit/verify`
//!   (`attenuo audit verify`) and the copy check of `attenuo audit backup` report any run it
//!   finds as a failure. It finds what the sum at open misses: one run too high and another
//!   too low by the same amount.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::AuditError;

/// The run's count, by its primary key.
pub(crate) const READ_COUNT: &str = "SELECT spans FROM run_span_counts WHERE chain_id = ?1";

/// Whether the run has any index row (asked when it has no count row).
pub(crate) const HAS_ROWS: &str = "SELECT EXISTS (SELECT 1 FROM run_spans WHERE chain_id = ?1)";

/// The run's rows, counted.
pub(crate) const RECOUNT: &str = "SELECT COUNT(*) FROM run_spans WHERE chain_id = ?1";

/// The run's results oldest first, with their sizes: read only as far as an eviction goes.
pub(crate) const OLDEST_RESULTS: &str =
    "SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 GROUP BY seq ORDER BY seq";

/// One result's rows, deleted (an eviction, or the seq being added again).
pub(crate) const DELETE_RESULT: &str = "DELETE FROM run_spans WHERE chain_id = ?1 AND seq = ?2";

/// One row of the new result.
pub(crate) const INSERT_SPAN: &str =
    "INSERT OR IGNORE INTO run_spans (chain_id, hash, seq) VALUES (?1, ?2, ?3)";

/// The count of a run that still has rows.
pub(crate) const WRITE_COUNT: &str =
    "INSERT INTO run_span_counts (chain_id, spans) VALUES (?1, ?2) \
     ON CONFLICT (chain_id) DO UPDATE SET spans = excluded.spans";

/// The count of a run that has none left.
pub(crate) const DELETE_COUNT: &str = "DELETE FROM run_span_counts WHERE chain_id = ?1";

/// Every run whose count differs from its rows, the runs with rows and no count and the counts
/// with no rows included: `(chain_id, counted rows, recorded count)`.
const MISMATCHES: &str = "SELECT chain_id, SUM(counted), SUM(recorded) FROM ( \
         SELECT chain_id, COUNT(*) AS counted, 0 AS recorded FROM run_spans GROUP BY chain_id \
         UNION ALL SELECT chain_id, 0, spans FROM run_span_counts \
     ) GROUP BY chain_id HAVING SUM(counted) != SUM(recorded) ORDER BY chain_id";

/// One run whose recorded span count differs from the rows of its span index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanCountMismatch {
    /// The run (its root lease id).
    pub chain_id: String,
    /// The rows the run holds in `run_spans`.
    pub counted: u64,
    /// What `run_span_counts` says (0 when it has no row).
    pub recorded: u64,
}

fn non_negative(v: i64, what: &str) -> Result<u64, AuditError> {
    u64::try_from(v).map_err(|_| AuditError::Storage(format!("{what} is negative: {v}")))
}

/// The recorded count of `chain_id`, `None` when it has no row.
pub(crate) fn read_count(conn: &Connection, chain_id: &str) -> Result<Option<u64>, AuditError> {
    let n: Option<i64> = conn
        .prepare_cached(READ_COUNT)?
        .query_row(params![chain_id], |r| r.get(0))
        .optional()?;
    n.map(|n| non_negative(n, &format!("the span count of {chain_id}")))
        .transpose()
}

/// Whether `chain_id` has any row in `run_spans`.
pub(crate) fn has_rows(conn: &Connection, chain_id: &str) -> Result<bool, AuditError> {
    Ok(conn
        .prepare_cached(HAS_ROWS)?
        .query_row(params![chain_id], |r| r.get(0))?)
}

/// The rows of `chain_id` in `run_spans`, counted.
pub(crate) fn recount(conn: &Connection, chain_id: &str) -> Result<u64, AuditError> {
    let n: i64 = conn
        .prepare_cached(RECOUNT)?
        .query_row(params![chain_id], |r| r.get(0))?;
    non_negative(n, "a row count")
}

/// Record `spans` as the count of `chain_id`: its row, or no row at zero.
pub(crate) fn write_count(conn: &Connection, chain_id: &str, spans: u64) -> Result<(), AuditError> {
    if spans == 0 {
        conn.prepare_cached(DELETE_COUNT)?
            .execute(params![chain_id])?;
    } else {
        let n = i64::try_from(spans)
            .map_err(|_| AuditError::Storage(format!("span count {spans} out of range")))?;
        conn.prepare_cached(WRITE_COUNT)?
            .execute(params![chain_id, n])?;
    }
    Ok(())
}

/// Every run whose count differs from its rows, ordered by run.
///
/// # Errors
///
/// A store fault, or a negative count or sum.
pub(crate) fn mismatches(conn: &Connection) -> Result<Vec<SpanCountMismatch>, AuditError> {
    let mut stmt = conn.prepare(MISMATCHES)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (chain_id, counted, recorded) = row?;
        out.push(SpanCountMismatch {
            counted: non_negative(counted, "a row count")?,
            recorded: non_negative(recorded, &format!("the span count of {chain_id}"))?,
            chain_id,
        });
    }
    Ok(out)
}

/// Whether the sum of the counts equals the number of rows: one read of each table.
pub(crate) fn sums_agree(conn: &Connection) -> Result<bool, AuditError> {
    Ok(conn.query_row(
        "SELECT (SELECT COUNT(*) FROM run_spans) = \
                (SELECT COALESCE(SUM(spans), 0) FROM run_span_counts)",
        [],
        |r| r.get(0),
    )?)
}

/// At open, when [`sums_agree`] says no (the caller holds the write gate): recount every run
/// that differs, in one transaction, and log an error naming them. Returns the runs repaired
/// (empty when another process repaired them first).
///
/// # Errors
///
/// A store fault. A difference is repaired, never an error.
pub(crate) fn repair_at_open(conn: &mut Connection) -> Result<Vec<SpanCountMismatch>, AuditError> {
    if sums_agree(conn)? {
        return Ok(Vec::new());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let found = mismatches(&tx)?;
    for m in &found {
        write_count(&tx, &m.chain_id, m.counted)?;
    }
    tx.commit()?;
    for m in found.iter().take(100) {
        tracing::error!(
            chain_id = %m.chain_id,
            recorded = m.recorded,
            counted = m.counted,
            "span count of a run differed from its span index at open; recounted"
        );
    }
    if found.len() > 100 {
        tracing::error!(
            runs = found.len(),
            "span counts of more runs differed at open; all were recounted"
        );
    }
    Ok(found)
}
