//! SQLite-backed audit sink and lease store.
//!
//! Each writes through one `rusqlite::Connection` behind a `Mutex`. The audit log on a file in
//! WAL mode also reads through a second, read-only connection with its own lock, so a long
//! read never holds the writer's (see "Reads" on [`SqliteAudit`]). Audit appends go through one
//! writer thread (group commit, see [`SqliteAudit`]): it takes the lock, reads the current head
//! and inserts the next rows in one transaction, so two entries can never share a `prev_hash`.
//! The lock and the single writer, not SQLite's locking, keep the chain linear within a
//! process; across processes SQLite's write lock plus the `UNIQUE` constraint on `entry_hash`
//! and the primary key on `seq` make a fork fail rather than succeed.
//!
//! The code is split by store: [`SqliteAudit`] is in `log.rs` (with the WAL checkpointer in
//! `wal.rs`), [`SqliteLeaseStore`] in `leases.rs` (with run limits in `budgets.rs`, approvals
//! in `approvals.rs`, the notice outbox in `outbox.rs`, the credential replay markers in
//! `replay.rs` and the server's liveness marker in `liveness.rs`). Both open their connections
//! through `connection.rs`, share the schema in `schema.rs` and bring a file to the current
//! schema version with the one list of migrations in `migrations.rs`.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::AuditError;

mod approvals;
mod backup;
mod budgets;
mod compact;
mod conn_lock;
mod connection;
mod console;
mod console_accounts;
mod delegated_keys;
mod enable;
mod enable_encryption;
mod encryption_rows;
#[cfg(test)]
mod engine_tests;
mod export_cursor;
mod fence;
pub mod filesystem;
#[cfg(test)]
mod golden_edge_tests;
#[cfg(test)]
mod golden_tests;
pub(crate) mod import_source;
#[cfg(test)]
mod imported_chain_tests;
mod key_history;
mod key_records;
mod key_rows;
mod latch_marker;
mod leases;
mod liveness;
mod log;
mod migrations;
mod names;
mod opening;
mod outbox;
#[cfg(test)]
mod outcome_tests;
mod replay;
mod restored;
#[cfg(test)]
mod restored_tests;
mod retention;
mod schema;
mod signer;
#[cfg(test)]
pub(crate) mod signer_tests;
mod single_writer;
#[cfg(test)]
mod single_writer_tests;
mod sink_notes;
mod span_counts;
mod tenant_chain;
mod tenant_import;
pub(crate) use tenant_import::tenant_import_into;
#[cfg(any(test, feature = "testing"))]
pub use tenant_import::tenant_import_on_for_tests;
#[cfg(test)]
mod tenant_chain_tests;
mod tenant_export_cursor;
mod tenant_retention;
#[cfg(test)]
mod tenant_retention_tests;
#[cfg(test)]
mod tenant_signer_tests;
#[cfg(test)]
mod tests;
mod user_connections;
mod wal;

pub use crate::prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep, SinkProgress, StoredAnchor,
};
pub use backup::{backup, backup_with_timeout, BackupError, BackupReport, BACKUP_BUSY_TIMEOUT};
pub use compact::{
    compact, CompactError, CompactOptions, CompactReport, CompactState, SpaceCheck, SpacePlace,
    TableDigest, TenantChainWalk, AFTER_VACUUM_STEPS, COMPACT_BUSY_TIMEOUT,
};
#[cfg(any(test, feature = "testing"))]
use connection::secure_delete_is_on;
pub use connection::Durability;
use connection::{reader_of, secure_delete};
pub use enable::enable_tenancy;
pub use enable_encryption::SqliteEncryptionStep;
#[cfg(any(test, feature = "testing"))]
pub use export_cursor::EXPORT_SYNCS;
pub use export_cursor::{ExportCursor, ExportDrop, ExportProgress, ExportSinkSpec, ExportStart};
pub use fence::WriterFence;
pub use filesystem::Filesystem;
pub use latch_marker::{
    single_writer_latch, Acknowledged, ForeignRow, SingleWriterAck, SingleWriterMarker,
    SingleWriterReport, ACKNOWLEDGE_REASON, ACKNOWLEDGE_SUBJECT, ACKNOWLEDGE_TOOL,
    FOREIGN_ROWS_SHOWN, SINGLE_WRITER_ACK_KEY, SINGLE_WRITER_MARKER_KEY,
};
pub use leases::SqliteLeaseStore;
#[cfg(any(test, feature = "testing"))]
pub use log::CommitFault;
pub use log::{
    checkpoint_slack, held_to_no_bound, ordinary_tail_limit, slack_eligible, slack_tail_limit,
    AppendStats, SignerStats, SqliteAudit, ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_DELETE_TOOL,
    ACCOUNT_REFUSED_CALL, CHECKPOINT_SLACK_MAX, DEFAULT_APPEND_QUEUE, DEFAULT_APPEND_TIMEOUT,
    GROUP_CHANGE_TOOL, GROUP_DELETE_TOOL, MAX_BATCH, PROMOTE_NO_DRIFT, PROMOTE_TOOL,
    SIGNING_BUDGET, SLACK_TOOLS,
};
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub use migrations::{
    migrate_to_for_tests, undo_console_accounts_sql, undo_console_tables_sql,
    undo_customer_keys_sql, undo_delegated_keys_sql, undo_imported_chains_sql,
    undo_key_history_sql, undo_left_out_sql, undo_sign_ins_sql, undo_tenancy_gate_sql,
    undo_tenant_chains_sql, undo_tenant_column, undo_tenant_column_sql, undo_tenant_notify_sql,
    undo_tenant_prune_sql, undo_tenant_quotas_sql, undo_user_connections_sql,
};
pub use migrations::{SchemaState, SCHEMA_VERSION};
/// The SQLite list, for the Postgres store's check that both lists have the same versions.
#[cfg(all(test, feature = "postgres"))]
pub(crate) use migrations::{MIGRATIONS, TENANT_TABLES};
pub use outbox::{NewNotice, OutboxNotice};
pub use restored::{
    backup_mark, BackupMark, BackupMarkAsk, BackupMarkReport, EndedAccess, RestoredAccess,
    RestoredStart, BACKUP_MARK_KEY,
};
pub use single_writer::SingleWriterLatch;
pub use span_counts::SpanCountMismatch;
pub use wal::{
    WalCheckpoint, WalStats, CHECKPOINT_PRESYNC_LEAD, DEFAULT_WAL_CHECKPOINT_INTERVAL,
    WAL_CHECKPOINT_COMMITS, WAL_WRITER_BACKSTOP_FRAMES,
};
#[cfg(any(test, feature = "testing"))]
pub use wal::{WalRound, WalTimings};

/// A failed SQLite call is the store's database fault: [`AuditError::Database`], whose text
/// is `sqlite error: ` and `rusqlite`'s.
impl From<rusqlite::Error> for AuditError {
    fn from(e: rusqlite::Error) -> Self {
        AuditError::Database(crate::error::DatabaseError::new("sqlite", e))
    }
}

/// Whether `e` says that the file holds what the store cannot have written
/// ([`AuditError::is_damage`]). A column takes a value of any type, so one of another type is found
/// only when it is read.
pub(crate) fn says_damage(e: &crate::error::DatabaseError) -> bool {
    use rusqlite::{Error as E, ErrorCode};
    match e.downcast_ref::<E>() {
        Some(
            E::InvalidColumnType(..)
            | E::FromSqlConversionFailure(..)
            | E::IntegralValueOutOfRange(..)
            | E::Utf8Error(..),
        ) => true,
        Some(e) => matches!(
            e.sqlite_error_code(),
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
        ),
        None => false,
    }
}

/// Whether SQLite's error `e` means that the transaction it came in is taken back whole: a
/// statement or the commit was refused, and the transaction ends without a commit. An I/O error,
/// a full disk and every code that is not here leave it open: at the commit, WAL recovery may
/// still bring the write back.
pub(crate) fn rolled_back(e: &crate::error::DatabaseError) -> bool {
    use rusqlite::ErrorCode as E;
    e.downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code)
        .is_some_and(|code| {
            matches!(
                code,
                E::ConstraintViolation
                    | E::DatabaseBusy
                    | E::DatabaseLocked
                    | E::ReadOnly
                    | E::SchemaChanged
                    | E::TooBig
                    | E::TypeMismatch
                    // SQLITE_ERROR: a statement that cannot run, such as one on a missing table.
                    | E::Unknown
            )
        })
}

fn fmt_time(t: OffsetDateTime) -> Result<String, AuditError> {
    Ok(t.format(&Rfc3339)?)
}

fn parse_time(s: &str) -> Result<OffsetDateTime, AuditError> {
    Ok(OffsetDateTime::parse(s, &Rfc3339)?)
}

/// Unix time in whole seconds, at least 1 (0 means "never" in [`WalStats`]).
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().max(1))
}

/// A sequence number as SQLite's `INTEGER`; one above `i64::MAX` cannot be stored.
fn seq_to_i64(v: u64) -> Result<i64, AuditError> {
    i64::try_from(v).map_err(|_| AuditError::Storage(format!("sequence number {v} out of range")))
}

/// A row count or limit as SQLite's `INTEGER`, saturating (a limit that large is no limit).
fn usize_to_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_i64(v: u64) -> Result<i64, AuditError> {
    i64::try_from(v).map_err(|_| AuditError::Storage(format!("budget figure {v} out of range")))
}
