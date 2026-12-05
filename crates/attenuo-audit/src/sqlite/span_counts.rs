//! The span count of each run (`run_span_counts`, schema version 10): how many rows the run
//! holds in `run_spans`, so [`add_spans`](crate::RunState::add_spans) checks the run's cap by
//! reading one row instead of the run's whole index.
//!
//! **Writers.** Three pieces of code write `run_spans`, and each one writes the count in the
//! same transaction, with one statement: `add_spans` (the new count, from the rows its
//! `DELETE`s and `INSERT OR IGNORE`s report), the revocation of a subtree and the registry's
//! prune of a lease (both delete the runs' counts with their rows). No other code may write
//! `run_spans`; `tests/span_count_writers.rs` reads the SQL of every crate in the workspace and
//! fails on a new writer.
//! An `UPDATE` of an index row is refused by a trigger (it fires on `UPDATE` only).
//!
//! **Drift.** A count that disagrees with the rows (a writer that forgot it, a file edited by
//! hand, a restore of a partial copy) is looked for in three places, none of them silent:
//!
//! - `add_spans` checks what it can for free: a run with rows but no count row, a count row
//!   that holds no positive whole number, a count that is higher than every row its eviction
//!   reads, and a count lower than the rows its `DELETE`s remove. It then rolls back, counts
//!   the run again in a new transaction, logs an error with the run and both numbers, and
//!   redoes the write with the right total. If the count is still wrong after that recount,
//!   the call fails with [`AuditError::Storage`] and writes nothing.
//! - Opening the store compares every run's count with its rows ([`mismatches`], one read of
//!   each table). When any differs it recounts them in one transaction and logs an error for
//!   each; it never refuses to start. A missing `run_span_counts` table (or its trigger) is
//!   created again and filled from the index, with an error logged, in the same transaction.
//! - [`mismatches`] is also what `GET /admin/audit/verify` (`attenuo audit verify`) and the
//!   copy check of `attenuo audit backup` report. Verify runs it on a read-only connection of
//!   its own on a file store, so it never holds the connection the store writes on.
//!
//! **What `add_spans` does not see.** Finding these needs the run's rows counted, which is the
//! cost this table removes, so they wait for the next open (which repairs them) or a verify
//! or backup (which reports them):
//!
//! - A count that is low, but not below what the call deletes. The run then holds more rows
//!   than the cap until the next open: up to the amount the count is short by.
//! - A count that is high, but never so high that the eviction runs out of stored results.
//!   Each call then drops results early, so the run keeps fewer rows than the cap allows (a
//!   count too high by 19,900 keeps a run at about 100 rows). The results dropped early are
//!   gone from the index, so a later argument that repeats text from one of them is no longer
//!   matched to it: its argument-match provenance is lost, and not brought back by the repair.
//!   There is no cheap check for it inside the call. The eviction reads only the oldest
//!   results, up to where the claimed total fits, and what it reads always agrees with a
//!   count that is too high by less than the rows it did not read. Telling the two apart
//!   needs the rest of the run read, which is the old cost of every call at the cap.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::AuditError;

/// The run's count, by its primary key.
pub(crate) const READ_COUNT: &str =
    "SELECT spans FROM run_span_counts WHERE chain_id = ?1 AND tenant = ?2";

/// Whether the run has any index row (asked when it has no count row).
pub(crate) const HAS_ROWS: &str =
    "SELECT EXISTS (SELECT 1 FROM run_spans WHERE chain_id = ?1 AND tenant = ?2)";

/// The run's rows, counted.
pub(crate) const RECOUNT: &str =
    "SELECT COUNT(*) FROM run_spans WHERE chain_id = ?1 AND tenant = ?2";

/// The run's results oldest first, with their sizes: read only as far as an eviction goes.
pub(crate) const OLDEST_RESULTS: &str =
    "SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 AND tenant = ?2 \
     GROUP BY seq ORDER BY seq";

/// One result's rows, deleted (an eviction, or the seq being added again).
pub(crate) const DELETE_RESULT: &str =
    "DELETE FROM run_spans WHERE chain_id = ?1 AND seq = ?2 AND tenant = ?3";

/// One row of the new result.
pub(crate) const INSERT_SPAN: &str =
    "INSERT OR IGNORE INTO run_spans (chain_id, hash, seq, tenant) VALUES (?1, ?2, ?3, ?4)";

/// The count of a run that still has rows.
pub(crate) const WRITE_COUNT: &str =
    "INSERT INTO run_span_counts (chain_id, spans, tenant) VALUES (?1, ?2, ?3) \
     ON CONFLICT (chain_id) DO UPDATE SET spans = excluded.spans \
     WHERE run_span_counts.tenant = excluded.tenant";

/// The count of a run that has none left.
pub(crate) const DELETE_COUNT: &str =
    "DELETE FROM run_span_counts WHERE chain_id = ?1 AND tenant = ?2";

/// Every run whose count differs from its rows, the runs with rows and no count and the counts
/// with no rows included: `(chain_id, counted rows, recorded count, count rows that hold no
/// valid count)`. A count that is not a positive integer (a file edited by hand with its
/// checks off) is read as 0 and counted as invalid, never as an error.
const MISMATCHES: &str =
    "SELECT CAST(tenant AS TEXT), CAST(chain_id AS TEXT), SUM(counted), SUM(recorded), SUM(bad) \
     FROM ( \
         SELECT tenant, chain_id, COUNT(*) AS counted, 0 AS recorded, 0 AS bad FROM run_spans \
         WHERE ?1 IS NULL OR tenant = ?1 GROUP BY tenant, chain_id \
         UNION ALL SELECT tenant, chain_id, 0, \
             CASE WHEN typeof(spans) = 'integer' AND spans > 0 THEN spans ELSE 0 END, \
             CASE WHEN typeof(spans) = 'integer' AND spans > 0 AND typeof(chain_id) = 'text' \
                 THEN 0 ELSE 1 END \
         FROM run_span_counts WHERE ?1 IS NULL OR tenant = ?1 \
     ) GROUP BY CAST(tenant AS TEXT), CAST(chain_id AS TEXT) \
     HAVING SUM(counted) != SUM(recorded) OR SUM(bad) > 0 ORDER BY 2, 1";

/// Count rows a repair deletes before it writes the right counts: one whose key is not text
/// (the writes look a run up by its text id) or whose count is not a positive integer.
const DELETE_INVALID: &str = "DELETE FROM run_span_counts \
     WHERE typeof(chain_id) != 'text' OR typeof(spans) != 'integer' OR spans <= 0";

/// Whether the table and its trigger are there: `(table, trigger)`.
const OBJECTS_PRESENT: &str = "SELECT \
     EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'run_span_counts'), \
     EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'run_spans_no_update')";

/// One run whose recorded span count differs from the rows of its span index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanCountMismatch {
    /// The run (its root lease id).
    pub chain_id: String,
    /// The rows the run holds in `run_spans`.
    pub counted: u64,
    /// What `run_span_counts` says (0 when it has no row, or no valid count).
    pub recorded: u64,
    /// The run's count row holds no valid count: not a positive integer, or under a key that
    /// is not text. `recorded` is then 0.
    #[serde(default)]
    pub recorded_unreadable: bool,
}

fn non_negative(v: i64, what: &str) -> Result<u64, AuditError> {
    u64::try_from(v).map_err(|_| AuditError::Storage(format!("{what} is negative: {v}")))
}

/// What `run_span_counts` holds for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// No row.
    Absent,
    /// A positive count.
    Count(u64),
    /// A row whose value is not a positive integer (a file edited with its checks off).
    Invalid,
}

/// The recorded count of `chain_id`.
pub(crate) fn read_count(
    conn: &Connection,
    t: &str,
    chain_id: &str,
) -> Result<Recorded, AuditError> {
    let v: Option<rusqlite::types::Value> = conn
        .prepare_cached(READ_COUNT)?
        .query_row(params![chain_id, t], |r| r.get(0))
        .optional()?;
    Ok(match v {
        None => Recorded::Absent,
        Some(rusqlite::types::Value::Integer(n)) if n > 0 => Recorded::Count(n.unsigned_abs()),
        Some(_) => Recorded::Invalid,
    })
}

/// Whether `chain_id` has any row in `run_spans`.
pub(crate) fn has_rows(conn: &Connection, t: &str, chain_id: &str) -> Result<bool, AuditError> {
    Ok(conn
        .prepare_cached(HAS_ROWS)?
        .query_row(params![chain_id, t], |r| r.get(0))?)
}

/// The rows of `chain_id` in `run_spans`, counted.
pub(crate) fn recount(conn: &Connection, t: &str, chain_id: &str) -> Result<u64, AuditError> {
    let n: i64 = conn
        .prepare_cached(RECOUNT)?
        .query_row(params![chain_id, t], |r| r.get(0))?;
    non_negative(n, "a row count")
}

/// Record `spans` as the count of `chain_id`: its row, or no row at zero.
pub(crate) fn write_count(
    conn: &Connection,
    t: &str,
    chain_id: &str,
    spans: u64,
) -> Result<(), AuditError> {
    if spans == 0 {
        conn.prepare_cached(DELETE_COUNT)?
            .execute(params![chain_id, t])?;
    } else {
        let n = i64::try_from(spans)
            .map_err(|_| AuditError::Storage(format!("span count {spans} out of range")))?;
        conn.prepare_cached(WRITE_COUNT)?
            .execute(params![chain_id, n, t])?;
    }
    Ok(())
}

/// Every run whose count differs from its rows, ordered by run. One statement, so one
/// snapshot of both tables.
///
/// # Errors
///
/// A store fault (a missing `run_span_counts` table is one). A wrong or unreadable count is a
/// mismatch, never an error.
pub(crate) fn mismatches(
    conn: &Connection,
    tenant: Option<&str>,
) -> Result<Vec<(String, SpanCountMismatch)>, AuditError> {
    let mut stmt = conn.prepare(MISMATCHES)?;
    let rows = stmt.query_map([tenant], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (t, chain_id, counted, recorded, bad) = row?;
        out.push((
            t,
            SpanCountMismatch {
                counted: non_negative(counted, "a row count")?,
                recorded: u64::try_from(recorded).unwrap_or_default(),
                recorded_unreadable: bad > 0,
                chain_id,
            },
        ));
    }
    Ok(out)
}

/// What [`check_at_open`] found.
#[derive(Debug, Default)]
pub(crate) struct OpenCheck {
    /// `run_span_counts` is not in the file.
    table_missing: bool,
    /// `run_spans_no_update` is not in the file.
    trigger_missing: bool,
    /// The runs whose count differs (empty when the table is missing).
    wrong: Vec<SpanCountMismatch>,
}

impl OpenCheck {
    /// Nothing to repair.
    pub(crate) fn is_clean(&self) -> bool {
        !self.table_missing && !self.trigger_missing && self.wrong.is_empty()
    }
}

/// At open, without a write: is the table there, and does every run's count equal its rows.
///
/// # Errors
///
/// A store fault.
pub(crate) fn check_at_open(conn: &Connection) -> Result<OpenCheck, AuditError> {
    let (table, trigger): (bool, bool) =
        conn.query_row(OBJECTS_PRESENT, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(OpenCheck {
        table_missing: !table,
        trigger_missing: !trigger,
        wrong: if table {
            mismatches(conn, None)?
                .into_iter()
                .map(|(_, m)| m)
                .collect()
        } else {
            Vec::new()
        },
    })
}

/// At open, when [`check_at_open`] found something (the caller holds the write gate): in one
/// transaction, create the table again and fill it from the index if it is missing, create
/// the trigger again if it is missing, and recount every run that differs. Logs an error for
/// each. Returns the runs repaired (empty when another process repaired them first).
///
/// # Errors
///
/// A store fault. A difference is repaired, never an error.
pub(crate) fn repair_at_open(conn: &mut Connection) -> Result<Vec<SpanCountMismatch>, AuditError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let found = check_at_open(&tx)?;
    if found.table_missing || found.trigger_missing {
        super::migrations::restore_span_counts(&tx, found.table_missing, found.trigger_missing)?;
    }
    let wrong = mismatches(&tx, None)?;
    tx.execute(DELETE_INVALID, [])?;
    for (t, m) in &wrong {
        write_count(&tx, t, &m.chain_id, m.counted)?;
    }
    let wrong: Vec<SpanCountMismatch> = wrong.into_iter().map(|(_, m)| m).collect();
    tx.commit()?;
    if found.table_missing {
        tracing::error!(
            "the span count table run_span_counts was missing at open; created again and \
             filled from the span index"
        );
    }
    if found.trigger_missing {
        tracing::error!("the trigger run_spans_no_update was missing at open; created again");
    }
    // A table filled just now holds the right counts: nothing of it is reported as wrong.
    for m in wrong.iter().take(100) {
        tracing::error!(
            chain_id = %m.chain_id,
            recorded = m.recorded,
            recorded_unreadable = m.recorded_unreadable,
            counted = m.counted,
            "span count of a run differed from its span index at open; recounted"
        );
    }
    if wrong.len() > 100 {
        tracing::error!(
            runs = wrong.len(),
            "span counts of more runs differed at open; all were recounted"
        );
    }
    Ok(wrong)
}
