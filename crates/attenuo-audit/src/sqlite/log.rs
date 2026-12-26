//! [`SqliteAudit`]: the hash-chained audit log, its writer thread, queries and signed
//! checkpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, TryLockError};
use std::time::{Duration, Instant};

use attenuo_core::{DecisionRecord, LeaseId};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use time::OffsetDateTime;

use super::connection::{
    file_of, open_connection, open_memory_connection, relaxed_sync_of, restore_sync, Durability,
    WriteGate, BUSY_TIMEOUT, SYNC_FULL,
};
use super::migrations::{check_entry_hash, check_reader_version, migrate, SchemaState};
use super::schema::RECORD_ID_EXPR;
use super::tenant_chain::AnyTx;
#[cfg(any(test, feature = "testing"))]
use super::wal::WalTimings;
use super::wal::{
    gated_checkpoint, nears_checkpoint, note_wal_pages, presync_lead, wal_checkpoint, Activity,
    WalCheckpoint, WalCheckpointer, WalCounters, WalMsg, WalStats, WAL_CHECKPOINT_COMMITS,
    WAL_PAGES, WAL_WRITER_BACKSTOP_FRAMES,
};
use super::{fmt_time, seq_to_i64, usize_to_i64};
use crate::audit_store::{AuditLog, StorageFlush};
use crate::chain::ChainRef;
use crate::chain_engine::{self, Bound, ChainTx, CheckpointTx, Item};
use crate::checkpoint::{
    verify_with_checkpoints, Checkpoint, CheckpointKeys, SignedVerifyReport, Start,
};
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::log::{
    verify_entries, AuditEntry, AuditSink, VerifyReport, GENESIS_HASH, SEALED_MEMBER,
};
use crate::query::{like_contains, EntryFilter, Order, Search};
use crate::record_seal::PageEntry;
use crate::seal::TagField;

/// Columns read back for an entry, in the order `entry_from_row` expects.
pub(super) const ENTRY_COLUMNS: &str =
    "seq, prev_hash, entry_hash, decision, reason, originating_subject, \
     agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
     policy_ids, record_json, kind, chain_id";

/// The SQL condition that keeps a row of `audit` in the retained log: above the newest prune
/// anchor's `through_seq` (every row, for a log never pruned). Every read of entries adds it,
/// so from the commit of a prune on, every reader sees the log start at `through_seq + 1`
/// whether or not the batched deletes have removed the rows below yet. It reads
/// `audit_anchors` in the same statement, so it is never behind the snapshot it filters.
pub(super) const RETAINED: &str = "seq > (SELECT COALESCE(MAX(through_seq), 0) FROM audit_anchors)";

/// [`SqliteAudit::len`]: the retained rows (see there why it is two counts).
pub(super) const LEN_SQL: &str =
    "SELECT (SELECT COUNT(*) FROM audit) - (SELECT COUNT(*) FROM audit \
     WHERE seq <= (SELECT COALESCE(MAX(through_seq), 0) FROM audit_anchors))";

/// The same for `checkpoints`: the checkpoint at the newest anchor's `through_seq` stays (the
/// anchor refers to it); older ones are pruned with the entries they cover.
pub(super) const RETAINED_CHECKPOINT: &str =
    "seq >= (SELECT COALESCE(MAX(through_seq), 0) FROM audit_anchors)";

/// Rebuild an entry from a row and cross-check the indexed columns against `record_json`.
///
/// The hash covers `record_json`; the denormalized columns exist for queries. If someone edits a
/// column (say, flips `decision` from `deny` to `allow`) without touching the JSON, the hash would
/// still verify, so the mismatch is surfaced as a corrupt entry instead.
pub(super) fn entry_from_row(row: &Row<'_>) -> Result<AuditEntry, AuditError> {
    crate::log::entry_from_columns(crate::log::EntryColumns {
        seq: row.get(0)?,
        prev_hash: row.get(1)?,
        entry_hash: row.get(2)?,
        decision: row.get(3)?,
        reason: row.get(4)?,
        originating_subject: row.get(5)?,
        agents: row.get(6)?,
        chain_depth: row.get(7)?,
        chain_digest: row.get(8)?,
        leases: row.get(9)?,
        server: row.get(10)?,
        tool: row.get(11)?,
        arguments_digest: row.get(12)?,
        session_id: row.get(13)?,
        policy_ids: row.get(14)?,
        record_json: row.get(15)?,
        kind: row.get(16)?,
        chain_id: row.get(17)?,
    })
}

fn head_in(tx: &Transaction<'_>) -> Result<Option<AuditEntry>, AuditError> {
    let sql = format!("SELECT {ENTRY_COLUMNS} FROM audit ORDER BY seq DESC LIMIT 1");
    let mut stmt = tx.prepare_cached(&sql)?;
    stmt.query_row([], |row| Ok(entry_from_row(row)))
        .optional()?
        .transpose()
}

/// Tests: `PRAGMA data_version`, which changes when another connection commits to the file.
#[cfg(any(test, feature = "testing"))]
fn data_version(conn: &Connection) -> Result<i64, AuditError> {
    Ok(conn.query_row("PRAGMA data_version", [], |r| r.get(0))?)
}

/// `(seq, entry_hash)` of the newest row, for chaining the next append. Unlike [`head_in`] it
/// does not decode and cross-check the row: checking stored entries is `verify_chain`'s job
/// (and the signed checkpoints'), and decoding the head on every append cost more than the
/// insert itself.
///
/// On an empty table it falls back to the largest seq the file still names: the newest prune
/// anchor's prune record (its seq and hash) or the newest stored checkpoint (its seq and head
/// hash), whichever is larger, so that no seq is given twice even if every row were deleted by
/// hand after a prune. A log never pruned starts at `(0, GENESIS_HASH)` as before.
pub(super) fn head_link(tx: &Connection) -> Result<(u64, String), AuditError> {
    let link = tx
        .prepare_cached("SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1")?
        .query_row([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .optional()?;
    let link = match link {
        Some(l) => Some(l),
        None => {
            let pair = |row: &Row<'_>| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?));
            let anchor = tx
                .prepare_cached(
                    "SELECT prune_seq, prune_entry_hash FROM audit_anchors \
                     ORDER BY prune_seq DESC LIMIT 1",
                )?
                .query_row([], pair)
                .optional()?;
            let checkpoint = tx
                .prepare_cached("SELECT seq, head_hash FROM checkpoints ORDER BY seq DESC LIMIT 1")?
                .query_row([], pair)
                .optional()?;
            // Only for a pruned log: a log never pruned keeps its old behaviour.
            match (anchor, checkpoint) {
                (Some(a), Some(c)) => Some(if c.0 > a.0 { c } else { a }),
                (a, _) => a,
            }
        }
    };
    match link {
        None => Ok((0, GENESIS_HASH.to_string())),
        Some((seq, hash)) => match u64::try_from(seq) {
            Ok(seq) => Ok((seq, hash)),
            Err(_) => Err(AuditError::Corrupt {
                seq: 0,
                detail: format!("negative seq {seq}"),
            }),
        },
    }
}

pub(super) fn query_entries(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<AuditEntry>, AuditError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(params, |row| Ok(entry_from_row(row)))?;
    rows.map(|r| r?).collect()
}

pub(super) fn checkpoint_from_row(row: &Row<'_>) -> rusqlite::Result<Checkpoint> {
    let seq: i64 = row.get(0)?;
    Ok(Checkpoint {
        seq: u64::try_from(seq.max(0)).unwrap_or(0),
        head_hash: row.get(1)?,
        at: row.get(2)?,
        kid: row.get(3)?,
        signature: row.get(4)?,
        tenant: None,
    })
}

/// Insert `cp` unless a checkpoint at its seq is stored already: whether this inserted it. A
/// version 2 checkpoint (of a tenant's chain) is refused before anything is written.
pub(super) fn insert_checkpoint_if_absent(
    conn: &Connection,
    cp: &Checkpoint,
) -> Result<bool, AuditError> {
    if let Some(problem) = crate::checkpoint::version_problem(
        &crate::chain::ChainRef::default_chain(),
        cp.seq,
        cp.tenant.as_deref(),
    ) {
        return Err(AuditError::ChainNotServed(problem));
    }
    let n = conn
        .prepare_cached(
            "INSERT OR IGNORE INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(params![
            seq_to_i64(cp.seq)?,
            cp.head_hash,
            cp.at,
            cp.kid,
            cp.signature
        ])?;
    Ok(n == 1)
}

/// The entry at `seq`, decoded and checked, if it is stored.
pub(super) fn entry_at_seq(conn: &Connection, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    let sql = format!("SELECT {ENTRY_COLUMNS} FROM audit WHERE seq = ?1");
    conn.prepare_cached(&sql)?
        .query_row([seq], |row| Ok(entry_from_row(row)))
        .optional()?
        .transpose()
}

/// The seq of the newest checkpoint, 0 for none.
pub(super) fn newest_checkpoint_seq(conn: &Connection) -> Result<u64, AuditError> {
    let seq: i64 = conn
        .prepare_cached("SELECT COALESCE(MAX(seq), 0) FROM checkpoints")?
        .query_row([], |r| r.get(0))?;
    Ok(u64::try_from(seq).unwrap_or(0))
}

pub(super) fn checkpoint_at(conn: &Connection, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
    // A seq above `i64::MAX` is never stored, so there is no such checkpoint.
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints WHERE seq = ?1",
        )?
        .query_row([seq], checkpoint_from_row)
        .optional()?)
}

type CheckpointHook = Arc<dyn Fn(&Checkpoint) + Send + Sync>;
type AnchorHook = Arc<dyn Fn(&crate::checkpoint::Anchor) + Send + Sync>;

/// Automatic checkpointing: a checkpoint every `every` entries, signed by the store's signer
/// thread after the entries are committed (`signer.rs`), so a checkpoint can never refer to a
/// head that was not committed and no signature is waited for under a lock. The signer's
/// transaction commits with `synchronous=FULL` whatever the store's durability, before the
/// `on_created` hook sees the checkpoint (SR-50).
pub(super) struct Checkpointing {
    /// Swapped in whole by [`SqliteAudit::set_checkpoint_signer`]; each signing step reads it
    /// once. The transactions that store a signature hold a read lock on it from their `kid`
    /// check to their commit, so a swap waits for them.
    pub(super) signer: std::sync::RwLock<attenuo_token::DetachedSigner>,
    /// Every key this store has signed with (`kid` to raw public key): what a checkpoint it
    /// did not store itself is checked against before it excuses a row of this process that
    /// is gone ([`Inner::check_handed_off`]).
    pub(super) known: Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    pub(super) every: u64,
    pub(super) on_created: Option<CheckpointHook>,
    /// Called once for every prune anchor this log signs, after its commit (synced).
    pub(super) on_anchor: Option<AnchorHook>,
}

impl Checkpointing {
    /// The signer in force now (a cheap handle on its key).
    pub(super) fn signer(&self) -> attenuo_token::DetachedSigner {
        self.signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Most appends committed in one transaction by the writer thread.
pub const MAX_BATCH: usize = 256;

pub use crate::chain_engine::{
    checkpoint_slack, held_to_no_bound, ordinary_tail_limit, slack_eligible, slack_tail_limit,
    ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_DELETE_TOOL, ACCOUNT_REFUSED_CALL, CHECKPOINT_SLACK_MAX,
    GROUP_CHANGE_TOOL, GROUP_DELETE_TOOL, PROMOTE_NO_DRIFT, PROMOTE_TOOL, SIGNING_BUDGET,
    SLACK_TOOLS,
};

/// Default of [`SqliteAudit::with_append_limits`]'s queue: appends that may wait for the
/// writer at once. Above the tokio blocking pool's default of 512 threads, so a server under
/// load waits for the writer as before and only a writer that stopped draining sheds.
pub const DEFAULT_APPEND_QUEUE: usize = 1024;

/// Default of [`SqliteAudit::with_append_limits`]'s timeout: how long an append waits for the
/// writer before it fails.
pub const DEFAULT_APPEND_TIMEOUT: Duration = Duration::from_secs(10);

/// How many appends this log has shed rather than waited for ([`SqliteAudit::append_stats`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppendStats {
    /// Appends refused at once because the writer's queue was full.
    pub queue_full: u64,
    /// Appends that waited the whole append timeout without an answer.
    pub timeouts: u64,
    /// Where the single-writer latch closed ([`SqliteAudit::with_single_writer`]): another
    /// process wrote to the log, and this store appends nothing more until the process
    /// restarts. `None` while it is open or off.
    pub single_writer_latched: Option<super::SingleWriterLatch>,
    /// The latch closed and its marker is not in the file yet: a restart now would start
    /// clean. The store keeps trying to write it.
    pub single_writer_marker_unwritten: bool,
}

/// The checkpoint signer's state, for metrics ([`SqliteAudit::signer_stats`], and the same of
/// the Postgres log).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignerStats {
    /// `head - newest checkpoint` of the default chain: entries no checkpoint covers yet, as of
    /// the last commit or checkpoint of this store. With a healthy signer it stays near `checkpoint_every`; it
    /// reaches the bound ([`ordinary_tail_limit`], [`slack_tail_limit`]) only while the signer
    /// cannot sign. It goes past it only by the default chain's record of turning tenancy on
    /// ([`held_to_no_bound`]) and, on SQLite, by the record of an acknowledgement.
    pub unsigned_tail: u64,
    /// No checkpoint is signed now: the signer's last pass failed (it is tried again every
    /// second), its thread did not start, or it is latched (`latched_at`).
    pub failing: bool,
    /// Passes that failed since the store opened, panics included.
    pub failed_passes: u64,
    /// Audit rows the signer refused to sign since the store opened: a row that does not
    /// decode, hash or link where a checkpoint is owed, or one this process committed and
    /// found changed. Each row is counted once.
    pub refused_rows: u64,
    /// The seq of a row this process committed and then found changed before its checkpoint
    /// was signed. While it is set the signer signs nothing and the log stops at its bound; a
    /// restart clears it, and trusts the file as it is.
    pub latched_at: Option<u64>,
    /// Checkpoint and anchor hooks that panicked since the store opened. The checkpoint was
    /// stored all the same; the other hooks still ran.
    pub hook_panics: u64,
}

/// The counters behind [`AppendStats`].
#[derive(Debug, Default)]
struct ShedCounters {
    queue_full: AtomicU64,
    timeouts: AtomicU64,
}

/// [`Job::claim`] states. A job moves from `WAITING` to `TAKEN` (the writer will commit it) or
/// to `ABANDONED` (its caller gave up; the writer drops it unwritten), never both.
const WAITING: u8 = 0;
const TAKEN: u8 = 1;
const ABANDONED: u8 = 2;

/// Rows a whole-log read (verify) takes per read transaction on the reader connection.
const VERIFY_PAGE: i64 = 1000;

/// The read-only connection a store on a file in WAL mode reads through (see "Reads" on
/// [`SqliteAudit`]); `None` for an in-memory database or a file in another journal mode,
/// where a second connection would block the writer or see another database.
fn open_reader(writer: &Connection) -> Result<Option<Connection>, AuditError> {
    let Some(path) = writer.path().filter(|p| !p.is_empty()).map(PathBuf::from) else {
        return Ok(None);
    };
    let mode: String = writer.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Ok(None);
    }
    let reader = Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // A reader waits for a lock only while the WAL index is being rebuilt or reset; give it
    // the same patience as the writer.
    reader.busy_timeout(BUSY_TIMEOUT)?;
    reader.set_prepared_statement_cache_capacity(READER_STATEMENT_CACHE);
    Ok(Some(reader))
}

/// Prepared statements kept on the reader connection: one per query above.
const READER_STATEMENT_CACHE: usize = 32;

/// Hash-chained audit log in SQLite.
///
/// **Group commit.** [`append`](AuditSink::append) hands the record to a single writer thread
/// over a channel and blocks until that thread answers with the entry (or the error). The
/// writer takes the first waiting record, adds every other record already queued (up to
/// [`MAX_BATCH`]) and commits them in one transaction, so under load one commit (and, at
/// `durability = "full"`, one `fsync`) covers many appends, while a lone caller pays no extra
/// wait: records that arrive while a batch is being committed form the next batch. Records get
/// sequence numbers in the order they reached the channel. If a batch fails before its commit,
/// its records are retried one transaction each, so one bad record fails only its own append;
/// every append either gets its committed entry back or an error, never a guess. A batch whose
/// `COMMIT` itself fails is never retried: its first record id is looked up, and its appends
/// fail with [`AuditError::OutcomeUnknown`] unless the batch is confirmed absent: its
/// transaction was left open, rolled back, and the lookup found no row (ADR-0037 section 10).
///
/// **Bounded waits.** The writer's queue holds at most [`DEFAULT_APPEND_QUEUE`] appends and
/// each waits at most [`DEFAULT_APPEND_TIMEOUT`] for the writer to take it
/// ([`with_append_limits`](Self::with_append_limits)); past either the append fails with
/// [`AuditError::Overloaded`] and is never written, so a hung disk denies decisions instead
/// of blocking threads without end. The writer takes a batch only once it holds the
/// connection, and the callers of a taken batch (at most [`MAX_BATCH`]) wait for its commit
/// however long it takes, so an append that fails was not committed (SR-102), unless it fails
/// with [`AuditError::OutcomeUnknown`].
///
/// **Inline commit.** When no append is waiting for the writer and the connection is free, an
/// append commits on the caller's thread instead, the same one-record transaction the writer
/// would run, without the hand-off between threads. The connection lock keeps the chain
/// linear whichever thread commits.
///
/// **WAL checkpoints.** [`with_wal_checkpoints`](Self::with_wal_checkpoints) moves SQLite's
/// checkpoints off the commit path to a background thread.
///
/// **Signed checkpoints are synced.** A commit that writes a signed checkpoint (an automatic
/// one in an append batch, or [`checkpoint_signed`](Self::checkpoint_signed)) runs with
/// `synchronous=FULL` even at `durability = "normal"`, and only then is the checkpoint handed
/// to the [`with_checkpoint_hook`](Self::with_checkpoint_hook) hook. The sync covers every
/// earlier commit too, so whatever the hook ships off the host is on disk here. A batch finds
/// out that it crosses a checkpoint after it has read the head inside its transaction, and
/// SQLite cannot change `synchronous` inside a transaction, so such a batch rolls back
/// (nothing was written yet) and runs again at `FULL`: one extra transaction per checkpoint.
/// With the background checkpointer running, the WAL is also synced off the request path
/// [`CHECKPOINT_PRESYNC_LEAD`](super::CHECKPOINT_PRESYNC_LEAD) entries before each checkpoint, so that commit's sync has
/// only the last few entries' pages to write.
///
/// **Reads.** On a file in WAL mode, every query (verify, export, search, lookups, `head`)
/// runs on a separate read-only connection with its own lock, so a long read never holds the
/// connection an append needs: WAL lets one writer and readers proceed together, and a reader
/// sees the last transaction committed before its own read began. A whole-log read (verify)
/// is paged: it fixes the newest seq and reads the checkpoints in one read transaction at the
/// start, then reads the entries up to that seq a page at a time, each page in its own short
/// read transaction, so it neither sees an append that started after it nor pins one WAL
/// snapshot for the whole walk (which would keep the WAL from being checkpointed). An
/// in-memory store, or one whose file is not in WAL mode, reads on the writer's connection
/// as before. Signed checkpoints, and the tests' `with_connection` hook, use the writer's
/// connection and lock.
pub struct SqliteAudit {
    pub(super) inner: Arc<Inner>,
    /// Started by the first append that finds the store busy, after the builders have run.
    writer: OnceLock<Writer>,
    /// The checkpoint signer's thread (`signer.rs`), started by
    /// [`start_checkpoint_signer`](Self::start_checkpoint_signer) or the first append or
    /// checkpoint request, after the builders have run. `None` inside when it could not start.
    signer: OnceLock<Option<super::signer::SignerThread>>,
    /// The background WAL checkpointer, if [`with_wal_checkpoints`](Self::with_wal_checkpoints)
    /// started one.
    pub(super) wal: Option<WalCheckpointer>,
    /// A second, read-only connection on the same file for every query (see
    /// [`read_conn`](Self::read_conn)); `None` for a store that is not a file in WAL mode,
    /// whose reads share the writer's connection.
    pub(super) reader: Option<Mutex<Connection>>,
    /// The file's schema version and what this open did to it.
    schema: SchemaState,
    /// What the opener asked this store to keep until it is closed
    /// ([`hold_until_closed`](Self::hold_until_closed)). Declared last: dropped after the
    /// threads are joined and the connections closed.
    held: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// What the writer thread and the readers share.
pub(super) struct Inner {
    /// Shared with the WAL checkpointer, which holds it briefly to pause appends.
    pub(super) conn: Arc<Mutex<Connection>>,
    pub(super) checkpointing: Option<Checkpointing>,
    /// The keys of the tenants' chains (plan PR 7, [`crate::chain_keys`]): which key signs
    /// each, and what it trusts. A transaction that stores a checkpoint or anchor of a
    /// tenant's chain holds them from its `kid` check to its commit.
    pub(super) chain_keys: crate::chain_keys::ChainKeys<crate::CheckpointTrust>,
    /// What the checkpoint signer's passes and their callers share (`signer.rs`).
    pub(super) signer: super::signer::SignerState,
    /// `head - newest checkpoint` as of the last commit or checkpoint of this store
    /// ([`SqliteAudit::signer_stats`]).
    pub(super) unsigned_tail: AtomicU64,
    /// Tests: the largest unsigned tail any commit or checkpoint of this store left.
    #[cfg(test)]
    pub(super) max_tail: AtomicU64,
    /// Tests: the signer's passes run on the caller's thread, right after each commit that
    /// owes a checkpoint and when an append waits at the bound, instead of on the signer's
    /// thread, so that a run is the same every time (the golden and engine tests).
    #[cfg(test)]
    pub(super) inline_signer: bool,
    /// Tests: the signer's thread fails to spawn.
    #[cfg(test)]
    pub(super) fail_signer_spawn: bool,
    activity: Arc<Activity>,
    /// The connection's `synchronous` level when it is below `FULL` on a file: commits that
    /// write a signed checkpoint raise it to `FULL` for themselves (SR-50).
    pub(super) relaxed_sync: Option<i64>,
    /// The database file, if there is one (canonical path): what a synced commit covers.
    pub(super) file: Option<PathBuf>,
    /// Held across every write transaction (see [`WriteGate`]).
    pub(super) gate: WriteGate,
    /// The writer's queue capacity, at least 1 ([`SqliteAudit::with_append_limits`]).
    append_queue: usize,
    /// Jobs queued for the writer and not taken into a batch yet: in its channel, or in its
    /// lists by chain ([`Waiting`]). Never more than `append_queue`.
    queued: std::sync::atomic::AtomicUsize,
    /// How long an append waits for the writer ([`SqliteAudit::with_append_limits`]).
    append_timeout: Duration,
    /// Appends shed so far.
    shed: ShedCounters,
    /// The id of the checkpoint sink whose deliveries are noted, and the notes that were said to
    /// count for nothing (`sink_notes.rs`).
    pub(super) delivery_sink: Option<String>,
    pub(super) unfit_notes: Mutex<std::collections::BTreeMap<String, super::sink_notes::NoteBytes>>,
    /// Each tenant's share of the writer (`crate::chain_share`).
    pub(super) shares: crate::chain_share::ChainShares,
    /// The single-writer latch ([`SqliteAudit::with_single_writer`], `single_writer.rs`).
    pub(super) single: super::single_writer::SingleWriter,
    /// What the records are sealed with ([`SqliteAudit::set_record_sealing`]).
    pub(super) sealing: crate::record_seal::SealingSlot,
    /// Tests: every commit and the `synchronous` level it ran at, in one log with the hook.
    #[cfg(test)]
    probe: Option<Arc<Mutex<Vec<String>>>>,
    /// Tests: the writer stops here once it has taken a batch, before committing it.
    #[cfg(test)]
    pub(super) take_gate: Option<Arc<TakeGate>>,
    /// Tests: runs once, inside the next transaction that stores a signer pass's checkpoints
    /// or commits a prune, after the key's kid is read and before the commit.
    #[cfg(test)]
    pub(super) store_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Tests: the step of the prune transaction that fails on purpose (0: none).
    #[cfg(any(test, feature = "testing"))]
    pub(super) prune_fail_at: AtomicU8,
    /// Tests: runs once, at the start of the next signed verify's walk (after its snapshot).
    #[cfg(any(test, feature = "testing"))]
    verify_walk_hook: Mutex<Option<VerifyWalkHook>>,
    /// Tests: runs once, before the first page of the next `write_export`.
    #[cfg(any(test, feature = "testing"))]
    export_page_hook: Mutex<Option<VerifyWalkHook>>,
    /// Tests: runs once, at the start of the next prune transaction, before its lock.
    #[cfg(any(test, feature = "testing"))]
    prune_hook: Mutex<Option<VerifyWalkHook>>,
    /// Tests: runs once, in the next prune, after its signatures and before its transaction.
    #[cfg(any(test, feature = "testing"))]
    prune_signed_hook: Mutex<Option<VerifyWalkHook>>,
    /// Tests: runs once, in the next prune, after it let the connection go and before it calls
    /// its hooks.
    #[cfg(test)]
    prune_committed_hook: Mutex<Option<VerifyWalkHook>>,
    /// Tests: how the next append's `COMMIT` fails ([`SqliteAudit::fail_next_commit`]).
    #[cfg(any(test, feature = "testing"))]
    commit_fault: Mutex<Option<CommitFault>>,
    /// Tests: how many commits of appends go by before `commit_fault` is used.
    #[cfg(any(test, feature = "testing"))]
    commits_to_skip: Mutex<usize>,
    /// Tests: how the next prune's `COMMIT` fails ([`SqliteAudit::fail_next_prune_commit`]).
    #[cfg(any(test, feature = "testing"))]
    prune_commit_fault: Mutex<Option<CommitFault>>,
    /// Tests: the next lookup after a failed `COMMIT` gives no answer.
    #[cfg(any(test, feature = "testing"))]
    lookup_fails: std::sync::atomic::AtomicBool,
    /// Tests: the next lookup's `ROLLBACK` of a transaction left open does not end it
    /// ([`CommitFault::BusyRollbackStaysOpen`]).
    #[cfg(any(test, feature = "testing"))]
    rollback_stays_open: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, feature = "testing"))]
type VerifyWalkHook = Box<dyn FnOnce() + Send>;

/// Tests: holds the writer between taking a batch and committing it, so a test can make an
/// append's wait run out at exactly that point.
#[cfg(test)]
#[derive(Default)]
pub(super) struct TakeGate {
    state: Mutex<(bool, bool)>,
    changed: std::sync::Condvar,
    /// The jobs sent to the writer's channel so far.
    sent: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl TakeGate {
    /// The writer: note that a batch is taken and wait until the test lets it commit.
    fn hold(&self) {
        let mut s = self.state.lock().unwrap();
        s.0 = true;
        self.changed.notify_all();
        while !s.1 {
            s = self.changed.wait(s).unwrap();
        }
    }

    /// Wait until the writer has taken a batch.
    pub(super) fn wait_taken(&self) {
        let mut s = self.state.lock().unwrap();
        while !s.0 {
            s = self.changed.wait(s).unwrap();
        }
    }

    /// How many jobs were sent to the writer's channel: a job counted here is in the queue,
    /// where the writer's next batch takes it.
    pub(super) fn sent(&self) -> usize {
        self.sent.load(Ordering::Acquire)
    }

    /// Let the writer commit.
    pub(super) fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

impl Drop for SqliteAudit {
    fn drop(&mut self) {
        // Stop the writer first (it finishes the batch in hand), then the signer (its last
        // pass signs what the writer's last batch owes, within the signing budget), then the
        // checkpointer, whose last act is a `TRUNCATE` checkpoint with nothing left to write.
        drop(self.writer.take());
        drop(self.signer.take());
        drop(self.wal.take());
    }
}

impl std::fmt::Debug for SqliteAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteAudit")
            .field("checkpointing", &self.inner.checkpointing.is_some())
            .field("writer_started", &self.writer.get().is_some())
            .field("wal_checkpointer", &self.wal.is_some())
            .finish_non_exhaustive()
    }
}

/// One append waiting for the writer.
struct Job {
    /// The chain the record goes to.
    chain: ChainRef,
    record: Item,
    /// [`AuditSink::append_synced`]: the batch that carries this record commits at `FULL`.
    sync: bool,
    /// [`SqliteAudit::append_with_slack`].
    slack: bool,
    reply: mpsc::SyncSender<Result<AuditEntry, AuditError>>,
    /// [`WAITING`], [`TAKEN`] or [`ABANDONED`]: decides, once, whether the writer commits
    /// the record or its caller has given up on it.
    claim: Arc<AtomicU8>,
}

impl Job {
    /// The writer's side of [`Job::claim`]: `Some` when the caller still waits, and from now
    /// on the record is the writer's to commit; `None` when the caller gave up, and the
    /// record is dropped unwritten.
    fn take(self) -> Option<Self> {
        self.claim
            .compare_exchange(WAITING, TAKEN, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then_some(self)
    }
}

/// Handle on the writer thread. Dropping it closes the channel; the thread finishes the batch
/// in hand and exits, and the drop waits for it.
struct Writer {
    /// Bounded ([`Inner::append_queue`]): a writer that stopped draining (a hung disk) fills
    /// it, and further appends fail at once instead of piling up.
    jobs: Option<mpsc::SyncSender<Job>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Writer {
    fn start(inner: Arc<Inner>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<Job>(inner.append_queue.max(1));
        match std::thread::Builder::new()
            .name("attenuo-audit-writer".into())
            .spawn(move || writer_loop(&inner, &rx))
        {
            Ok(thread) => Self {
                jobs: Some(tx),
                thread: Some(thread),
            },
            // Without a writer every append fails, and so every decision is denied.
            Err(e) => {
                eprintln!("attenuo-audit: cannot start the audit writer thread: {e}");
                Self {
                    jobs: None,
                    thread: None,
                }
            }
        }
    }

    /// Queue `record` for the writer and wait for its entry.
    ///
    /// A full queue fails at once. A job the writer has not taken within
    /// `inner.append_timeout` is withdrawn, never written, and the caller gets
    /// [`AuditError::Overloaded`], so its decision fails closed. The writer takes a job only
    /// once it holds the connection, right before the commit; a caller whose job was taken
    /// waits for the commit's outcome however long it takes, as an inline commit does. So an
    /// error means the record is not in the log and never will be, and the caller may undo
    /// what it charged (SR-102), except [`AuditError::OutcomeUnknown`]: the commit's outcome
    /// is open, or the writer stopped after it took the job. Which records are committed, and in what order, is
    /// decided by the writer alone, so the chain stays linear whatever the callers do.
    fn append(
        &self,
        inner: &Inner,
        chain: ChainRef,
        record: Item,
        sync: bool,
        slack: bool,
    ) -> Result<AuditEntry, AuditError> {
        let stopped = || AuditError::Storage("the audit writer is not running".into());
        let jobs = self.jobs.as_ref().ok_or_else(stopped)?;
        // The queue's capacity counts the jobs in the channel and those the writer holds in
        // its lists by chain, not yet taken into a batch.
        if inner.queued.fetch_add(1, Ordering::AcqRel) >= inner.append_queue.max(1) {
            inner.queued.fetch_sub(1, Ordering::AcqRel);
            inner.shed.queue_full.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded("the audit writer's queue is full"));
        }
        let (reply, answer) = mpsc::sync_channel(1);
        let claim = Arc::new(AtomicU8::new(WAITING));
        match jobs.try_send(Job {
            chain,
            record,
            reply,
            sync,
            slack,
            claim: Arc::clone(&claim),
        }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                inner.queued.fetch_sub(1, Ordering::AcqRel);
                inner.shed.queue_full.fetch_add(1, Ordering::Relaxed);
                return Err(AuditError::Overloaded("the audit writer's queue is full"));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                inner.queued.fetch_sub(1, Ordering::AcqRel);
                return Err(stopped());
            }
        }
        // Tests: start the wait only once the writer holds the batch, so it runs out there.
        #[cfg(test)]
        if let Some(gate) = &inner.take_gate {
            gate.sent.fetch_add(1, Ordering::AcqRel);
            gate.wait_taken();
        }
        // A writer that stopped after it took the job (it panicked) dropped the reply: the job
        // may have been committed, so the outcome is open (ADR-0037 section 10). One that
        // stopped before taking it wrote nothing.
        let gone = |claim: &AtomicU8| {
            if claim.load(Ordering::Acquire) == TAKEN {
                AuditError::OutcomeUnknown { found: false }
            } else {
                stopped()
            }
        };
        match answer.recv_timeout(inner.append_timeout) {
            Ok(result) => result,
            // A writer that panicked drops the reply sender: the append fails, it is not
            // assumed.
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(gone(&claim)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if claim
                    .compare_exchange(WAITING, ABANDONED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    inner.shed.timeouts.fetch_add(1, Ordering::Relaxed);
                    return Err(AuditError::Overloaded(
                        "the audit writer did not take the record within the append timeout",
                    ));
                }
                // Taken: the writer holds the connection and is committing the record. Wait
                // for the outcome, as an inline commit does, so that an error always means
                // the record was not written and the caller may roll back what it charged
                // (SR-102). Only the one batch in hand can wait here: the writer takes no
                // other while it commits.
                answer.recv().unwrap_or_else(|_| Err(gone(&claim)))
            }
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.jobs.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The jobs the writer took from its channel and has not put in a batch yet, one list per
/// chain, each in the order the jobs came.
#[derive(Default)]
struct Waiting {
    by_chain: BTreeMap<ChainRef, std::collections::VecDeque<Job>>,
    /// The chain the last batch started with: the next starts past it.
    cursor: Option<ChainRef>,
}

impl Waiting {
    fn is_empty(&self) -> bool {
        self.by_chain.is_empty()
    }

    fn push(&mut self, job: Job) {
        self.by_chain
            .entry(job.chain.clone())
            .or_default()
            .push_back(job);
    }

    /// The next batch, at most `max` jobs, taken round-robin: one job of each chain in turn,
    /// starting past the chain the last batch started with, until the batch is full or no job
    /// waits. So a flood of one chain's records never holds another chain's record back by
    /// more than one batch (ADR-0039 section 6, point 6), and the order within each chain
    /// is the order its jobs came.
    fn take_batch(&mut self, max: usize, queued: &std::sync::atomic::AtomicUsize) -> Vec<Job> {
        let chains: Vec<ChainRef> = self.by_chain.keys().cloned().collect();
        let order = chain_engine::round_robin(&chains, self.cursor.as_ref(), chains.len());
        self.cursor = order.first().cloned();
        let mut batch = Vec::new();
        'fill: loop {
            let mut took = false;
            for chain in &order {
                if batch.len() >= max {
                    break 'fill;
                }
                if let Some(job) = self.by_chain.get_mut(chain).and_then(|q| q.pop_front()) {
                    queued.fetch_sub(1, Ordering::AcqRel);
                    batch.push(job);
                    took = true;
                }
            }
            if !took {
                break;
            }
        }
        self.by_chain.retain(|_, q| !q.is_empty());
        batch
    }
}

fn writer_loop(inner: &Inner, jobs: &mpsc::Receiver<Job>) {
    let mut waiting = Waiting::default();
    loop {
        if waiting.is_empty() {
            match jobs.recv() {
                Ok(job) => waiting.push(job),
                Err(_) => break,
            }
        }
        // Everything in the channel, so that each chain's first job is seen: the channel and
        // these lists hold no more than the queue's capacity together (`Inner::queued`).
        while let Ok(job) = jobs.try_recv() {
            waiting.push(job);
        }
        let batch = waiting.take_batch(MAX_BATCH, &inner.queued);
        // Claim the jobs only once the connection is held, right before the commit: a job
        // whose caller gave up meanwhile (the connection was busy) is dropped unwritten, and
        // a claimed job is committed or fails without further waits on anything but the
        // commit itself, whose outcome its caller waits for (SR-102). The checkpoint signer
        // goes first when it wants the connection.
        inner.signer.yield_to_signer();
        let conn = match inner.conn.lock() {
            Ok(c) => c,
            Err(_) => {
                for job in batch.into_iter().filter_map(Job::take) {
                    let _ = job.reply.send(Err(AuditError::Poisoned));
                }
                continue;
            }
        };
        // Jobs whose callers gave up are dropped here, before anything is written; the rest
        // keep the order in which they reached the queue, within each chain.
        let batch: Vec<Job> = batch.into_iter().filter_map(Job::take).collect();
        if batch.is_empty() {
            continue;
        }
        #[cfg(test)]
        if let Some(gate) = &inner.take_gate {
            gate.hold();
        }
        // One record that must be synced makes the whole batch commit at `FULL`: one sync
        // covers them all.
        let sync = batch.iter().any(|j| j.sync);
        let mut groups: Vec<(ChainRef, Vec<usize>)> = Vec::new();
        for (i, job) in batch.iter().enumerate() {
            match groups.iter_mut().find(|(c, _)| *c == job.chain) {
                Some((_, idx)) => idx.push(i),
                None => groups.push((job.chain.clone(), vec![i])),
            }
        }
        let mut slots: Vec<Option<Job>> = batch.into_iter().map(Some).collect();
        let parts: Vec<(ChainRef, Vec<Job>)> = groups
            .into_iter()
            .map(|(chain, idx)| {
                let jobs = idx.iter().filter_map(|i| slots[*i].take()).collect();
                (chain, jobs)
            })
            .collect();
        let parts: Vec<(ChainRef, Vec<Item>, Vec<bool>, Vec<_>)> = parts
            .into_iter()
            .map(|(chain, jobs)| {
                let slack = jobs.iter().map(|j| j.slack).collect();
                let (records, replies): (Vec<_>, Vec<_>) =
                    jobs.into_iter().map(|j| (j.record, j.reply)).unzip();
                (chain, records, slack, replies)
            })
            .collect();
        let (inputs, replies): (Vec<_>, Vec<_>) = parts
            .into_iter()
            .map(|(chain, records, slack, replies)| ((chain, records, slack), replies))
            .unzip();
        let results = inner.append_chains(conn, inputs, sync);
        for (replies, results) in replies.into_iter().zip(results) {
            for (reply, result) in replies.into_iter().zip(results) {
                // The caller always waits for its answer; a send can only fail if it panicked.
                let _ = reply.send(result);
            }
        }
    }
}

impl Inner {
    /// Commit `records` in order, as one transaction when possible. One result per record.
    /// With `sync`, every commit runs at `synchronous=FULL`. Tests only: the writer locks the
    /// connection itself and calls [`append_guarded`](Self::append_guarded).
    #[cfg(test)]
    pub(super) fn append_batch(
        &self,
        records: Vec<DecisionRecord>,
        sync: bool,
    ) -> Vec<Result<AuditEntry, AuditError>> {
        let n = records.len();
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return (0..n).map(|_| Err(AuditError::Poisoned)).collect(),
        };
        let slack = vec![false; n];
        self.append_guarded(conn, records, sync, &slack)
    }

    /// Tests: [`append_batch`](Self::append_batch), `slack[i]` saying whether `records[i]`
    /// was appended with [`SqliteAudit::append_with_slack`].
    #[cfg(test)]
    pub(super) fn append_batch_with(
        &self,
        records: Vec<DecisionRecord>,
        sync: bool,
        slack: &[bool],
    ) -> Vec<Result<AuditEntry, AuditError>> {
        let n = records.len();
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return (0..n).map(|_| Err(AuditError::Poisoned)).collect(),
        };
        self.append_guarded(conn, records, sync, slack)
    }

    /// Tests: [`append_batch_with`](Self::append_batch_with) with the connection locked by the
    /// caller, who keeps it locked throughout. An append at the bound cannot let the
    /// connection go while it waits for the signer, so this is for stores whose signer runs
    /// inline ([`SqliteAudit::with_inline_signer`]): with the signer's thread, such a wait runs
    /// out.
    #[cfg(test)]
    pub(super) fn append_locked_with(
        &self,
        conn: &mut Connection,
        records: Vec<DecisionRecord>,
        sync: bool,
        slack: &[bool],
    ) -> Vec<Result<AuditEntry, AuditError>> {
        let conn = std::cell::RefCell::new(conn);
        let deadline = std::cell::Cell::new(None);
        self.observe_head(&conn.borrow());
        chain_engine::append_batch(
            records.into_iter().map(Item::from).collect(),
            slack,
            |records, slack| {
                self.commit(
                    &mut conn.borrow_mut(),
                    &ChainRef::default_chain(),
                    records,
                    sync,
                    slack,
                )
            },
            || {
                let by = self.wait_deadline(&deadline);
                if self.inline_signer {
                    let mut c = conn.borrow_mut();
                    return self
                        .sign_pass(super::signer::Conn::Held(&mut c), Some(by))
                        .map_err(|e| e.to_audit());
                }
                self.signer
                    .request_and_wait(by, None, self.signer_backend())
            },
        )
    }

    /// Commit `records` in order, as one transaction when possible, holding the connection's
    /// lock `conn` but for the waits at the bound. One result per record, `slack[i]` saying
    /// whether `records[i]` was appended with [`SqliteAudit::append_with_slack`]. The batch
    /// uses the slack only when every record in it may; a batch that fails is retried one
    /// record at a time ([`chain_engine::append_batch`]).
    ///
    /// When the log is at its bound, the lock is let go while the batch waits for the signer
    /// (one [`SIGNING_BUDGET`] for the whole batch) and taken again after: a revocation, a
    /// lease store write on the same file, or the signer itself is never held up by an append
    /// waiting for a signature.
    #[cfg(test)]
    pub(super) fn append_guarded(
        &self,
        conn: std::sync::MutexGuard<'_, Connection>,
        records: Vec<DecisionRecord>,
        sync: bool,
        slack: &[bool],
    ) -> Vec<Result<AuditEntry, AuditError>> {
        let records = records.into_iter().map(Item::from).collect();
        self.append_guarded_in(conn, &ChainRef::default_chain(), records, sync, slack)
    }

    /// [`append_guarded`](Self::append_guarded) on the chain `chain`: at that chain's bound
    /// the batch waits for a signer pass that serves that chain.
    pub(super) fn append_guarded_in(
        &self,
        conn: std::sync::MutexGuard<'_, Connection>,
        chain: &ChainRef,
        records: Vec<Item>,
        sync: bool,
        slack: &[bool],
    ) -> Vec<Result<AuditEntry, AuditError>> {
        if chain.is_default() {
            self.observe_head(&conn);
        }
        let held = std::cell::RefCell::new(Some(conn));
        let deadline = std::cell::Cell::new(None);
        chain_engine::append_batch(
            records,
            slack,
            |records, slack| match held.borrow_mut().as_mut() {
                Some(conn) => self.commit(conn, chain, records, sync, slack),
                None => Err(chain_engine::CommitFailure::NotCommitted(
                    AuditError::Poisoned,
                    records,
                )),
            },
            || {
                // One deadline for the whole batch. A record tried again after each wait
                // ends once it has passed: `request_and_wait` then asks for a pass that has
                // not begun (it cannot have, under the flags' lock) and returns the signer's
                // timeout at once. Inline (tests), a pass that answered has signed what the
                // bound needs, so the record fits the next time.
                let by = self.wait_deadline(&deadline);
                #[cfg(test)]
                if self.inline_signer {
                    let mut held = held.borrow_mut();
                    let Some(conn) = held.as_mut() else {
                        return Err(AuditError::Poisoned);
                    };
                    return self.inline_wait(conn, chain, Some(by));
                }
                // Let the connection go while waiting; take it again after, behind the signer.
                drop(held.borrow_mut().take());
                let waited = self.wait_for_signer(chain, by, None);
                self.signer.yield_to_signer();
                *held.borrow_mut() = self.conn.lock().ok();
                waited
            },
        )
    }

    /// Ask the signer for a pass that serves `chain` (with a checkpoint of its head at
    /// `head_request`) and wait for it until `deadline`, holding nothing: the default chain's
    /// pass, or a pass that served that tenant's chain.
    pub(super) fn wait_for_signer(
        &self,
        chain: &ChainRef,
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        match chain.tenant() {
            None => self
                .signer
                .request_and_wait(deadline, head_request, self.signer_backend()),
            Some(t) => {
                let (t, backend) = (std::slice::from_ref(t), self.signer_backend());
                let answers = (self.signer).request_chains(t, deadline, head_request, backend)?;
                answers.into_iter().collect()
            }
        }
    }

    /// Tests: one pass on the caller's thread, with the connection it holds, that serves
    /// `chain`; its answer for that chain.
    #[cfg(test)]
    pub(super) fn inline_wait(
        &self,
        conn: &mut Connection,
        chain: &ChainRef,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), AuditError> {
        let Some(t) = chain.tenant() else {
            return self
                .sign_pass(super::signer::Conn::Held(conn), deadline)
                .map_err(|e| e.to_audit());
        };
        let want = self.signer.ask_chains(std::slice::from_ref(t), None);
        let pass = self.sign_pass(super::signer::Conn::Held(conn), deadline);
        match self.signer.chain_answer(t, want) {
            Some(r) => r.map_err(|e| e.to_audit()),
            None => pass.map_err(|e| e.to_audit()),
        }
    }

    /// Commit a writer's batch: one group per chain, `(chain, records, slack)`, in the order
    /// the chains came, as one transaction when possible ([`commit_groups`](Self::commit_groups));
    /// one list of results per group.
    ///
    /// - The prefix of every chain under its own bound commits in that one transaction.
    /// - What a chain at its bound has left waits for a signer pass that serves that chain and
    ///   goes on as an append of its own ([`append_guarded_in`](Self::append_guarded_in)); the
    ///   other chains' records are committed and answered already.
    /// - A transaction refused before its commit by a latch refuses every record of it; one
    ///   refused for another reason (a bad record) is tried again one chain at a time, each
    ///   as an append of its own, so that one bad record fails only its own append.
    /// - A commit whose outcome is open covers every record of the transaction, of every
    ///   chain (ADR-0037 section 10): none is tried again, and the records refused at a
    ///   bound fail as not committed.
    pub(super) fn append_chains(
        &self,
        conn: std::sync::MutexGuard<'_, Connection>,
        groups: Vec<(ChainRef, Vec<Item>, Vec<bool>)>,
        sync: bool,
    ) -> Vec<Vec<Result<AuditEntry, AuditError>>> {
        if groups.len() == 1 {
            let mut groups = groups;
            let Some((chain, records, slack)) = groups.pop() else {
                return Vec::new();
            };
            return vec![self.append_guarded_in(conn, &chain, records, sync, &slack)];
        }
        let conn = conn;
        self.observe_head(&conn);
        let chains: Vec<ChainRef> = groups.iter().map(|g| g.0.clone()).collect();
        let slacks: Vec<Vec<bool>> = groups.iter().map(|g| g.2.clone()).collect();
        let tx_groups: Vec<Group> = groups
            .into_iter()
            .map(|(chain, records, slack)| Group {
                chain,
                records,
                slack: !slack.is_empty() && slack.iter().all(|s| *s),
            })
            .collect();
        let mut held = Some(conn);
        let committed = match held.as_mut() {
            Some(c) => self.commit_groups(c, tx_groups, sync),
            None => return Vec::new(),
        };
        // The connection for an append of its own after the transaction: the one held, then
        // taken again behind the signer.
        let mut next_conn = || -> Option<std::sync::MutexGuard<'_, Connection>> {
            held.take().or_else(|| {
                self.signer.yield_to_signer();
                self.conn.lock().ok()
            })
        };
        let poisoned = |n: usize| {
            (0..n)
                .map(|_| Err(AuditError::Poisoned))
                .collect::<Vec<_>>()
        };
        match committed {
            Ok(done) => {
                let mut out: Vec<Vec<Result<AuditEntry, AuditError>>> = Vec::new();
                let mut later = Vec::new();
                for (i, (entries, rest)) in done.into_iter().enumerate() {
                    let n = entries.len();
                    out.push(entries.into_iter().map(Ok).collect());
                    if !rest.is_empty() {
                        later.push((i, n, rest));
                    }
                }
                for (i, from, rest) in later {
                    let slack: Vec<bool> = slacks[i].iter().skip(from).copied().collect();
                    let k = rest.len();
                    match next_conn() {
                        Some(c) => {
                            out[i].extend(self.append_guarded_in(c, &chains[i], rest, sync, &slack))
                        }
                        None => out[i].extend(poisoned(k)),
                    }
                }
                out
            }
            Err(GroupsFailure::Uncertain(u)) => u
                .written
                .iter()
                .zip(&u.rest)
                .map(|(w, r)| {
                    let mut v: Vec<Result<AuditEntry, AuditError>> = (0..*w)
                        .map(|_| Err(chain_engine::uncertain_error(u.outcome, &u.error)))
                        .collect();
                    v.extend((0..*r).map(|_| Err(chain_engine::not_committed(&u.error))));
                    v
                })
                .collect(),
            Err(GroupsFailure::NotCommitted(e, back)) if chain_engine::is_latched(&e) => back
                .iter()
                .map(|records| {
                    records
                        .iter()
                        .map(|_| Err(chain_engine::copy_error(&e)))
                        .collect()
                })
                .collect(),
            Err(GroupsFailure::NotCommitted(_, back)) => back
                .into_iter()
                .enumerate()
                .map(|(i, records)| {
                    let k = records.len();
                    match next_conn() {
                        Some(c) => self.append_guarded_in(c, &chains[i], records, sync, &slacks[i]),
                        None => poisoned(k),
                    }
                })
                .collect(),
        }
    }

    /// The deadline of a batch's waits at the bound: one [`SIGNING_BUDGET`] from its first.
    fn wait_deadline(
        &self,
        deadline: &std::cell::Cell<Option<std::time::Instant>>,
    ) -> std::time::Instant {
        let by = deadline
            .get()
            .unwrap_or_else(|| self.signer.caller_deadline());
        deadline.set(Some(by));
        by
    }

    /// Before the first append: the head the signer counts a missed boundary from.
    pub(super) fn observe_head(&self, conn: &Connection) {
        if self.checkpointing.is_some() && !self.signer.observed() {
            self.signer
                .observe_if_unset(|| head_link(conn).ok().map(|(seq, _)| seq));
        }
    }

    /// One transaction ([`commit_groups`](Self::commit_groups)) of `records` on `chain`, at
    /// `synchronous=FULL` when `sync` asks for it on a relaxed connection (a record appended
    /// with [`append_synced`](AuditSink::append_synced)). A batch that crosses a checkpoint
    /// boundary commits at the store's own level: its checkpoint is signed afterwards and
    /// committed at `FULL` by the signer, which syncs these entries with it (SR-50).
    fn commit(
        &self,
        conn: &mut Connection,
        chain: &ChainRef,
        records: Vec<Item>,
        sync: bool,
        slack: bool,
    ) -> chain_engine::Committed {
        let group = Group {
            chain: chain.clone(),
            records,
            slack,
        };
        match self.commit_groups(conn, vec![group], sync) {
            Ok(mut done) => Ok(done.pop().unwrap_or_default()),
            Err(GroupsFailure::NotCommitted(e, mut back)) => Err(
                chain_engine::CommitFailure::NotCommitted(e, back.pop().unwrap_or_default()),
            ),
            Err(GroupsFailure::Uncertain(u)) => Err(chain_engine::CommitFailure::Uncertain(
                chain_engine::Uncertain {
                    outcome: u.outcome,
                    error: u.error,
                    written: u.written.iter().sum(),
                    rest: u.rest.iter().sum(),
                },
            )),
        }
    }

    /// One transaction of `groups` (each one chain's records, in order), at
    /// `synchronous=FULL` when `sync` asks for it on a relaxed connection
    /// ([`commit`](Self::commit)).
    pub(super) fn commit_groups(
        &self,
        conn: &mut Connection,
        groups: Vec<Group>,
        sync: bool,
    ) -> GroupsCommitted {
        // A transaction a failed commit left open, whose rollback did not end it then: its
        // batch was answered already and never committed. End it now, or write nothing.
        if let Err(e) = self.end_open_transaction(conn) {
            return Err(GroupsFailure::NotCommitted(e, records_back(groups)));
        }
        let Some(level) = self.relaxed_sync.filter(|_| sync) else {
            return self.commit_tx(conn, groups);
        };
        if let Err(e) = conn.pragma_update(None, "synchronous", SYNC_FULL) {
            return Err(GroupsFailure::NotCommitted(e.into(), records_back(groups)));
        }
        let out = self.commit_tx(conn, groups);
        restore_sync(conn, level);
        out
    }

    /// [`commit_groups`](Self::commit_groups)'s transaction: [`chain_engine::append_in`] for
    /// each group, each on its own chain's tables ([`AnyTx`]), all in one `IMMEDIATE`
    /// transaction under the write gate, then one commit. Signs nothing. Each chain has its
    /// own bound: the records past it come back unwritten, with the group's entries. So one
    /// commit moves the head of every chain the batch holds (ADR-0039 section 6, point 6).
    ///
    /// After the commit, with the gate released: each chain's rows are handed over to the
    /// signer, the WAL checkpointer is told about the commit, and when a chain owes a
    /// checkpoint the signer is woken (it does not wait).
    ///
    /// Which failures leave nothing written and which leave the outcome open (ADR-0037
    /// section 10, the table in `docs/design/server.md`): every error before the `COMMIT`
    /// (the `BEGIN`, a read, an insert or a constraint, a latch check) rolls the whole
    /// transaction back and is [`GroupsFailure::NotCommitted`]. Any error of the `COMMIT`
    /// itself (an I/O error, a full disk, `SQLITE_BUSY`) leaves the outcome of the whole
    /// transaction open, every chain of it: whether SQLite left the transaction open is read
    /// at once ([`send_commit`](Self::send_commit)), the first record id of the transaction
    /// is looked up on this connection, in its chain's table, and the answer is settled by
    /// [`chain_engine::settle_commit`]: absent only when the transaction was left open and
    /// rolled back. A transaction found committed is handed over to the signer like any other
    /// commit, when the row found is its own.
    fn commit_tx(&self, conn: &mut Connection, groups: Vec<Group>) -> GroupsCommitted {
        use chain_engine::Outcome;
        // How the transaction ended, before the gate is let go.
        enum Ended {
            Committed(Vec<(ChainRef, chain_engine::Appended)>),
            Failed(GroupsFailure),
            // The commit's error, and whether SQLite left the transaction open.
            Sent(AuditError, bool, Vec<(ChainRef, chain_engine::Appended)>),
        }
        // Latched: another process wrote to the log. Nothing more is written (ADR-0038).
        if let Err(e) = self.single.refuse_if_latched() {
            return Err(GroupsFailure::NotCommitted(e, records_back(groups)));
        }
        // An operator's acknowledgement found at open goes into the log first (ADR-0038). A
        // tenant's chain that cannot take its own refuses its records; a batch that holds
        // other chains too is tried again chain by chain, and those go on.
        // In a chain whose records are sealed, what the acknowledgement needs goes before it.
        if groups.iter().any(|g| {
            self.single.ack_pending(g.chain.tenant())
                && !g
                    .records
                    .iter()
                    .all(|r| self.precedes_acknowledgements(&g.chain, &r.record))
        }) {
            let ready = self.record_acknowledgements(conn).and_then(|()| {
                groups
                    .iter()
                    .try_for_each(|g| self.single.refuse_if_ack_pending(g.chain.tenant()))
            });
            if let Err(e) = ready {
                return Err(GroupsFailure::NotCommitted(e, records_back(groups)));
            }
        }
        // Declared before the transaction, so an early return rolls back before releasing it.
        let gate = self.gate.hold();
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) => return Err(GroupsFailure::NotCommitted(e.into(), records_back(groups))),
        };
        let every = self.checkpointing.as_ref().map(|c| c.every);
        let mut done: Vec<(ChainRef, chain_engine::Appended)> = Vec::with_capacity(groups.len());
        let mut groups = groups.into_iter();
        let mut failed = None;
        for g in groups.by_ref() {
            // What goes before an acknowledgement is held to no bound, and neither is it.
            let bound = if self.single.ack_pending(g.chain.tenant()) {
                Bound::Unbounded
            } else {
                Bound::of(g.slack)
            };
            match chain_engine::append_in(&mut AnyTx::new(&tx, &g.chain), g.records, every, bound) {
                Ok(appended) => done.push((g.chain, appended)),
                Err((e, back)) => {
                    failed = Some((e, back));
                    break;
                }
            }
        }
        let ended = if let Some((e, back)) = failed {
            drop(tx);
            let mut all: Vec<Vec<Item>> = done.into_iter().map(|(_, a)| a.into_items()).collect();
            all.push(back);
            all.extend(groups.map(|g| g.records));
            Ended::Failed(GroupsFailure::NotCommitted(e, all))
        } else if done.iter().all(|(_, a)| a.entries.is_empty()) {
            // Nothing written: nothing to commit.
            drop(tx);
            Ended::Committed(done)
        } else {
            match self.check_groups(&tx, &done) {
                // A row this process committed was changed, or another process appended:
                // latched, and this batch is not written (it rolls back).
                Err(e) => {
                    drop(tx);
                    let all = done.into_iter().map(|(_, a)| a.into_items()).collect();
                    Ended::Failed(GroupsFailure::NotCommitted(e, all))
                }
                Ok(()) => {
                    #[cfg(test)]
                    {
                        let heads: Vec<String> = done
                            .iter()
                            .map(|(c, a)| match c.tenant() {
                                None => a.head.to_string(),
                                Some(t) => format!("{t}:{}", a.head),
                            })
                            .collect();
                        self.probe_commit(&tx, format!("commit {}", heads.join(",")));
                    }
                    match self.send_commit(tx) {
                        Ok(()) => Ended::Committed(done),
                        Err((e, left_open)) => Ended::Sent(e, left_open, done),
                    }
                }
            }
        };
        // A commit that failed with its outcome open: look its first record up, on this
        // connection, before anything else writes.
        let uncertain = match ended {
            Ended::Committed(done) => Ok(done),
            Ended::Failed(f) => {
                drop(gate);
                return Err(f);
            }
            Ended::Sent(error, left_open, done) => {
                let first = done
                    .iter()
                    .find(|(_, a)| !a.entries.is_empty())
                    .map(|(c, a)| (c.clone(), a.entries.clone()));
                let (found, entries) = match &first {
                    Some((chain, entries)) => (
                        entries
                            .first()
                            .map_or(Ok(None), |e| self.lookup_in(conn, chain, e)),
                        entries.as_slice(),
                    ),
                    None => (Ok(None), [].as_slice()),
                };
                let outcome = chain_engine::settle_commit(entries, left_open, found);
                Err((error, left_open, outcome, done))
            }
        };
        // Before the backstop and the signer: neither may run under the gate.
        drop(gate);
        let done = match uncertain {
            Ok(done) => done,
            Err((error, left_open, outcome, done)) => {
                for (chain, appended) in &done {
                    let (first, head) =
                        (appended.entries.first().map_or(0, |e| e.seq), appended.head);
                    let record_id = appended
                        .entries
                        .first()
                        .map(|e| e.record.id.to_string())
                        .unwrap_or_default();
                    tracing::error!(
                        chain = %chain,
                        first,
                        head,
                        record_id,
                        left_open,
                        error = %error,
                        outcome = ?outcome,
                        "attenuo-audit: an audit commit failed with its outcome open; its \
                         batch's callers are denied and keep what they charged unless the batch \
                         is confirmed absent"
                    );
                }
                for (chain, appended) in &done {
                    if outcome == (Outcome::Committed { ours: true }) {
                        // Committed after all: hand its rows over as any commit does, so that
                        // a change to them is still caught and the next commit chains as usual.
                        if !appended.entries.is_empty() {
                            self.after_commit(conn, chain, appended);
                        }
                    } else if outcome != Outcome::Absent {
                        // It may be in the log, now or later: when the next write finds the
                        // head at its last entry, it is this store's own, not another writer's.
                        if let Some((from, to)) = batch_links(appended) {
                            match chain.tenant() {
                                None => self.single.unsettled(from, to),
                                Some(t) => self.single.unsettled_chain(t, from, to),
                            }
                        }
                    }
                }
                return Err(GroupsFailure::Uncertain(GroupsUncertain {
                    outcome,
                    error,
                    written: done.iter().map(|(_, a)| a.entries.len()).collect(),
                    rest: done.iter().map(|(_, a)| a.rest.len()).collect(),
                }));
            }
        };
        let mut out = Vec::with_capacity(done.len());
        for (chain, appended) in done {
            if !appended.entries.is_empty() {
                self.after_commit(conn, &chain, &appended);
            }
            out.push((appended.entries, appended.rest));
        }
        Ok(out)
    }

    /// The checks of a transaction that wrote entries, before its `COMMIT`, for each chain it
    /// wrote: the signer's (a row this process handed over still holds) and the single-writer
    /// latch's (the head each chain chained onto is the one this store wrote last). A
    /// transaction that wrote no entry of the default chain still reads the default chain's
    /// head for the latch: another process that appended there is found by any write.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] or [`AuditError::SingleWriterLatched`], now or before; a
    /// store fault.
    fn check_groups(
        &self,
        tx: &Connection,
        done: &[(ChainRef, chain_engine::Appended)],
    ) -> Result<(), AuditError> {
        let mut default_checked = false;
        for (chain, appended) in done.iter().filter(|(_, a)| !a.entries.is_empty()) {
            self.check_group(tx, chain, appended)?;
            default_checked |= chain.tenant().is_none();
        }
        if !default_checked && self.single.watching() {
            let (seq, hash) = head_link(tx)?;
            self.single.check((seq, &hash))?;
        }
        Ok(())
    }

    /// The checks of [`check_groups`](Self::check_groups) on the batch `appended` of `chain`:
    /// the entry it chains onto, and the boundary it replaces in what the signer checks.
    ///
    /// # Errors
    ///
    /// As [`check_groups`](Self::check_groups).
    pub(super) fn check_group(
        &self,
        tx: &Connection,
        chain: &ChainRef,
        appended: &chain_engine::Appended,
    ) -> Result<(), AuditError> {
        let (Some(first), Some(tenant)) = (appended.entries.first(), chain.tenant()) else {
            self.check_commit(tx, appended)?;
            return self.check_single_writer(appended);
        };
        self.check_commit_chain(tx, chain, appended)?;
        self.single
            .check_chain(tenant, (first.seq - 1, &first.prev_hash))
    }

    /// What follows every commit that wrote entries on `chain`, with the gate released: the
    /// unsigned tail (of the default chain), the hand-off to the signer, the WAL
    /// checkpointer's counters and kicks, and the signer's wake when a checkpoint is owed.
    pub(super) fn after_commit(
        &self,
        conn: &mut Connection,
        chain: &ChainRef,
        appended: &chain_engine::Appended,
    ) {
        let seq = appended.head;
        let entries = &appended.entries;
        let n = entries.len() as u64;
        match chain.tenant() {
            None => {
                if let Some((_, to)) = batch_links(appended) {
                    self.single.committed(to);
                }
                if self.checkpointing.is_some() {
                    self.note_tail(seq.saturating_sub(appended.last));
                    if let Some(head) = entries.last() {
                        self.signer.hand_off(
                            (head.seq, head.entry_hash.clone()),
                            appended.boundary.clone(),
                        );
                    }
                }
            }
            Some(t) => {
                if let Some((_, to)) = batch_links(appended) {
                    self.single.committed_chain(t, to);
                }
                if self.checkpointing.is_some() {
                    if let Some(head) = entries.last() {
                        self.signer.hand_off_chain(
                            t,
                            (head.seq, head.entry_hash.clone()),
                            appended.boundary.clone(),
                        );
                    }
                }
            }
        }
        let activity = &self.activity;
        activity.committed.fetch_add(n, Ordering::AcqRel);
        if let (Some(kick), Some(c), Some(first), true) = (
            activity.wal_kick.get(),
            self.checkpointing.as_ref(),
            entries.first(),
            self.relaxed_sync.is_some(),
        ) {
            if nears_checkpoint(first.seq, seq, c.every, presync_lead(activity)) {
                // Full means a round or a sync is already waiting; a round syncs the WAL too.
                let _ = kick.try_send(WalMsg::SyncWal);
            }
        }
        if let Some(kick) = activity.wal_kick.get() {
            if i64::from(WAL_PAGES.replace(0)) >= WAL_WRITER_BACKSTOP_FRAMES {
                self.wal_backstop(conn);
            } else if activity.since_wal_checkpoint.fetch_add(1, Ordering::AcqRel) + 1
                >= WAL_CHECKPOINT_COMMITS
            {
                // Full means a kick is already waiting.
                let _ = kick.try_send(WalMsg::Kick);
            }
        }
        if appended.owes {
            #[cfg(test)]
            if self.inline_signer {
                let _ = self.sign_pass(super::signer::Conn::Held(conn), None);
                return;
            }
            self.signer.wake_first();
        }
    }

    /// The `COMMIT` of an append's transaction. On an error, also whether SQLite left the
    /// transaction open, read before anything else runs on the connection. SQLite leaves it
    /// open on `SQLITE_BUSY` (and a deferred constraint): nothing was written, and the
    /// lookup's `ROLLBACK` can make sure of it. On other errors (I/O errors, a full disk, out
    /// of memory, corruption) it rolls the transaction back itself, which says nothing about
    /// the disk: in WAL mode the frames, the commit frame among them, are written before the
    /// sync that failed, and the next WAL recovery may replay them.
    ///
    /// `Transaction::commit` would hide this: its drop rolls back whatever is still open. So
    /// the drop is told to do nothing and the `COMMIT` is sent as a statement.
    ///
    /// Tests can make it fail ([`SqliteAudit::fail_next_commit`]).
    pub(super) fn send_commit(&self, mut tx: Transaction<'_>) -> Result<(), (AuditError, bool)> {
        tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
        #[cfg(any(test, feature = "testing"))]
        let result = match self.take_commit_fault() {
            Some(fault) => fault.apply(self, &tx),
            None => tx.execute_batch("COMMIT").map_err(AuditError::from),
        };
        #[cfg(not(any(test, feature = "testing")))]
        let result = tx.execute_batch("COMMIT").map_err(AuditError::from);
        let left_open = !tx.is_autocommit();
        drop(tx);
        result.map_err(|e| (e, left_open))
    }

    /// Tests: the fault the next prune's `COMMIT` is to have, once.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn take_prune_commit_fault(&self) -> Option<CommitFault> {
        self.prune_commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Tests: the fault the next `COMMIT` is to have, once.
    #[cfg(any(test, feature = "testing"))]
    fn take_commit_fault(&self) -> Option<CommitFault> {
        let mut skip = self
            .commits_to_skip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *skip > 0 {
            *skip -= 1;
            return None;
        }
        drop(skip);
        self.commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// After a `COMMIT` that failed: `(seq, entry_hash)` of the row that holds the record id
    /// of `first`, `None` when no row does, or an error when the store cannot answer. On this
    /// connection, which the store holds: a transaction the failed `COMMIT` left open (SQLite
    /// keeps it open on `SQLITE_BUSY`) is rolled back first, or the lookup would read its own
    /// uncommitted rows; when it cannot be, there is no answer.
    fn lookup_first(
        &self,
        conn: &Connection,
        first: &AuditEntry,
    ) -> Result<Option<(u64, String)>, AuditError> {
        self.end_open_transaction(conn)?;
        #[cfg(any(test, feature = "testing"))]
        if self.lookup_fails.swap(false, Ordering::AcqRel) {
            return Err(AuditError::Storage(
                "the lookup after the failed commit failed (a test asked)".into(),
            ));
        }
        let sql = format!(
            "SELECT seq, entry_hash FROM audit WHERE {RECORD_ID_EXPR} = ?1 ORDER BY seq LIMIT 1"
        );
        let row = conn
            .prepare_cached(&sql)?
            .query_row([first.record.id.to_string()], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        Ok(row.map(|(seq, hash)| (u64::try_from(seq).unwrap_or(0), hash)))
    }

    /// [`lookup_first`](Self::lookup_first) in the table of `chain`.
    pub(super) fn lookup_in(
        &self,
        conn: &Connection,
        chain: &ChainRef,
        first: &AuditEntry,
    ) -> Result<Option<(u64, String)>, AuditError> {
        let Some(tenant) = chain.tenant() else {
            return self.lookup_first(conn, first);
        };
        self.end_open_transaction(conn)?;
        #[cfg(any(test, feature = "testing"))]
        if self.lookup_fails.swap(false, Ordering::AcqRel) {
            return Err(AuditError::Storage(
                "the lookup after the failed commit failed (a test asked)".into(),
            ));
        }
        let row = conn
            .prepare_cached(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = ?1 AND \
                 (CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END) \
                 = ?2 ORDER BY seq LIMIT 1",
            )?
            .query_row(params![tenant.as_str(), first.record.id.to_string()], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        Ok(row.map(|(seq, hash)| (u64::try_from(seq).unwrap_or(0), hash)))
    }

    /// Roll back a transaction left open on the writer's connection (a `COMMIT` that failed
    /// with `SQLITE_BUSY` leaves it open), and fail when it is still open afterwards: nothing
    /// may run inside it, a lookup would read its uncommitted rows and a new batch would
    /// commit them. Nothing to do on a connection in autocommit mode.
    pub(super) fn end_open_transaction(&self, conn: &Connection) -> Result<(), AuditError> {
        if conn.is_autocommit() {
            return Ok(());
        }
        #[cfg(any(test, feature = "testing"))]
        let stays_open = self.rollback_stays_open.swap(false, Ordering::AcqRel);
        #[cfg(not(any(test, feature = "testing")))]
        let stays_open = false;
        if !stays_open {
            conn.execute_batch("ROLLBACK")?;
        }
        if conn.is_autocommit() {
            Ok(())
        } else {
            Err(AuditError::Storage(
                "the audit connection holds a transaction that cannot be rolled back".into(),
            ))
        }
    }

    /// The writer's backstop (see [`WAL_WRITER_BACKSTOP_FRAMES`]): the WAL has outgrown
    /// what the background checkpointer manages, so checkpoint and truncate it here, on the
    /// writer's connection, with the batch's entries already committed. The connection waits
    /// up to its busy timeout for readers on other connections (the lease store's); its own
    /// has none, the writer holds it. Whatever the outcome the append has succeeded: a busy
    /// or failed checkpoint is reported and the next commit, finding the WAL still large,
    /// tries again.
    fn wal_backstop(&self, conn: &Connection) {
        #[cfg(any(test, feature = "testing"))]
        let started = std::time::Instant::now();
        // `TRUNCATE` takes the write lock: queue behind the lease store's writes rather than
        // sleep in the busy handler.
        let result = {
            let _gate = self.gate.hold();
            gated_checkpoint(&self.activity, conn, "TRUNCATE")
        };
        WalCounters::bump(&self.activity.wal_stats.backstops);
        #[cfg(any(test, feature = "testing"))]
        if let (Ok(_), Ok(mut t)) = (&result, self.activity.timings.lock()) {
            t.backstops.push(started.elapsed());
        }
        match result {
            Ok(done) if done.complete() => {
                self.activity
                    .since_wal_checkpoint
                    .store(0, Ordering::Release);
            }
            Ok(done) => eprintln!(
                "attenuo-audit: writer WAL checkpoint left {} of {} frames (busy: {})",
                done.wal_frames - done.checkpointed_frames,
                done.wal_frames,
                done.busy
            ),
            Err(e) => eprintln!("attenuo-audit: writer WAL checkpoint failed: {e}"),
        }
    }

    /// Tests: note `what` and the `synchronous` level `conn` runs at.
    #[cfg(test)]
    pub(super) fn probe_commit(&self, conn: &Connection, what: String) {
        if let Some(log) = &self.probe {
            let level: i64 = conn
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap_or(-1);
            log.lock()
                .unwrap()
                .push(format!("{what} synchronous={level}"));
        }
    }
}

/// The head a batch chained onto and its own last entry, each as `(seq, entry_hash)`; `None`
/// for a batch that took no record.
pub(super) fn batch_links(
    appended: &chain_engine::Appended,
) -> Option<((u64, String), (u64, String))> {
    let first = appended.entries.first()?;
    let last = appended.entries.last()?;
    Some((
        (first.seq - 1, first.prev_hash.clone()),
        (last.seq, last.entry_hash.clone()),
    ))
}

/// One chain's records in one transaction ([`Inner::commit_groups`]).
pub(super) struct Group {
    pub(super) chain: ChainRef,
    pub(super) records: Vec<Item>,
    /// The group may use the checkpoint slack (every record of it was appended with it).
    pub(super) slack: bool,
}

/// What one transaction of several chains committed: for each group, in order, the entries it
/// wrote and the records refused at its chain's bound.
pub(super) type GroupsCommitted = Result<Vec<(Vec<AuditEntry>, Vec<Item>)>, GroupsFailure>;

/// Why a transaction of several chains wrote nothing it can vouch for (as
/// [`chain_engine::CommitFailure`], for every group at once).
pub(super) enum GroupsFailure {
    /// Nothing of it is in the store: the error, and each group's records back, in order.
    NotCommitted(AuditError, Vec<Vec<Item>>),
    /// Its commit was sent and failed: its outcome, the same for every chain of it.
    Uncertain(GroupsUncertain),
}

/// A transaction of several chains whose commit's outcome was open.
pub(super) struct GroupsUncertain {
    pub(super) outcome: chain_engine::Outcome,
    pub(super) error: AuditError,
    /// For each group, how many records the transaction held.
    pub(super) written: Vec<usize>,
    /// For each group, how many records were refused at its bound, never in the transaction.
    pub(super) rest: Vec<usize>,
}

fn records_back(groups: Vec<Group>) -> Vec<Vec<Item>> {
    groups.into_iter().map(|g| g.records).collect()
}

/// Tests: how the next append's `COMMIT` fails ([`SqliteAudit::fail_next_commit`]).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFault {
    /// The transaction commits, then the `COMMIT` answers an I/O error: the batch is in the
    /// log.
    ErrorAfterCommit,
    /// SQLite rolls the transaction back itself and the `COMMIT` answers an I/O error, as when
    /// the WAL sync fails after the frames were written. The lookup finds nothing, yet the
    /// batch may come back at the next WAL recovery: its outcome stays unknown.
    AutoRolledBack,
    /// The `COMMIT` answers `SQLITE_BUSY` and leaves the transaction open with its rows, as
    /// SQLite does: nothing is committed.
    BusyLeftOpen,
    /// As [`BusyLeftOpen`](Self::BusyLeftOpen), and the lookup's `ROLLBACK` then leaves the
    /// transaction open too.
    BusyRollbackStaysOpen,
    /// The transaction commits, then the thread that committed it panics (a writer thread
    /// that stops after it took the batch).
    PanicAfterCommit,
}

#[cfg(any(test, feature = "testing"))]
impl CommitFault {
    pub(super) fn apply(self, inner: &Inner, tx: &Connection) -> Result<(), AuditError> {
        let failed = |code: std::os::raw::c_int, what: &str| -> AuditError {
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), Some(what.into()))
                .into()
        };
        let busy = || {
            Err(failed(
                rusqlite::ffi::SQLITE_BUSY,
                "database is locked at COMMIT (a test asked)",
            ))
        };
        match self {
            CommitFault::ErrorAfterCommit => {
                tx.execute_batch("COMMIT")?;
                Err(failed(
                    rusqlite::ffi::SQLITE_IOERR_FSYNC,
                    "disk I/O error at COMMIT (a test asked)",
                ))
            }
            CommitFault::AutoRolledBack => {
                tx.execute_batch("ROLLBACK")?;
                Err(failed(
                    rusqlite::ffi::SQLITE_IOERR_FSYNC,
                    "disk I/O error at COMMIT (a test asked)",
                ))
            }
            CommitFault::BusyLeftOpen => busy(),
            CommitFault::BusyRollbackStaysOpen => {
                inner.rollback_stays_open.store(true, Ordering::Release);
                busy()
            }
            CommitFault::PanicAfterCommit => {
                tx.execute_batch("COMMIT")?;
                panic!("the thread that committed the batch stops (a test asked)");
            }
        }
    }
}

/// Insert `entry`, whose record serializes to `record_json`.
pub(super) fn insert_entry(
    tx: &Connection,
    entry: &AuditEntry,
    record_json: &str,
) -> Result<(), AuditError> {
    let r = &entry.record;
    tx.prepare_cached(
        "INSERT INTO audit (seq, prev_hash, entry_hash, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
         ?18, ?19)",
    )?
    .execute(params![
        seq_to_i64(entry.seq)?,
        entry.prev_hash,
        entry.entry_hash,
        fmt_time(r.at)?,
        r.decision.as_str(),
        r.reason,
        r.originating_subject,
        serde_json::to_string(&r.agents)?,
        usize_to_i64(r.chain_depth),
        r.chain_digest,
        serde_json::to_string(&r.leases)?,
        r.server,
        r.tool,
        r.arguments_digest,
        r.session_id,
        entry.policy_ids_column()?,
        record_json,
        r.kind.as_str(),
        r.chain_id,
    ])?;
    Ok(())
}

/// The chain engine's view of one SQLite write transaction: the connection it is open on.
pub(super) struct SqliteTx<'a> {
    pub(super) conn: &'a Connection,
    /// The log, for the test hook that fails a prune step on purpose
    /// (`SqliteAudit::fail_prune_at_step`); `None` for an append.
    pub(super) log: Option<&'a SqliteAudit>,
}

impl ChainTx for SqliteTx<'_> {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        head_link(self.conn)
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        newest_checkpoint_seq(self.conn)
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        insert_entry(self.conn, entry, record_json)
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        checkpoint_at(self.conn, seq)
    }

    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        insert_checkpoint_if_absent(self.conn, cp)
    }

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        super::migrations::min_reader_version(self.conn)
    }
}

impl CheckpointTx for SqliteTx<'_> {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        entry_at_seq(self.conn, seq)
    }

    fn newest_anchor(&mut self) -> Result<Option<super::retention::StoredAnchor>, AuditError> {
        super::retention::newest_anchor(self.conn)
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        first_sealed_row(self.conn, None, after, through)
    }
}

/// The first row in `(after, through]` that is read as a sealed one ([`SEALED_MEMBER`]), in the
/// default chain or in `tenant`'s.
pub(super) fn first_sealed_row(
    conn: &Connection,
    tenant: Option<&str>,
    after: u64,
    through: u64,
) -> Result<Option<u64>, AuditError> {
    let (after, through) = (seq_to_i64(after)?, seq_to_i64(through)?);
    let min: Option<i64> = match tenant {
        None => conn
            .prepare_cached(
                "SELECT min(seq) FROM audit \
                 WHERE seq > ?1 AND seq <= ?2 AND instr(record_json, ?3) > 0",
            )?
            .query_row(params![after, through, SEALED_MEMBER], |r| r.get(0))?,
        Some(t) => conn
            .prepare_cached(
                "SELECT min(seq) FROM tenant_audit \
                 WHERE seq > ?1 AND seq <= ?2 AND instr(record_json, ?3) > 0 AND tenant = ?4",
            )?
            .query_row(params![after, through, SEALED_MEMBER, t], |r| r.get(0))?,
    };
    Ok(min.and_then(|s| u64::try_from(s).ok()))
}

impl SqliteAudit {
    /// Open (or create) the log at `path` with [`Durability::Normal`]. Pass `":memory:"` for a
    /// private in-memory log.
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(path, Durability::default())
    }

    /// Open (or create) the log at `path` in WAL mode with the given durability.
    ///
    /// # Errors
    ///
    /// [`AuditError::Database`] when the file cannot be opened or the schema cannot be created, and
    /// [`AuditError::Storage`] when the file cannot be switched to WAL mode or holds a log this
    /// version refuses (see [`from_connection`](Self::from_connection)).
    pub fn open_with(path: impl AsRef<Path>, durability: Durability) -> Result<Self, AuditError> {
        Self::from_connection(open_connection(path.as_ref(), durability)?)
    }

    /// A log in a private in-memory database, gone when the value is dropped.
    ///
    /// # Errors
    ///
    /// As [`from_connection`](Self::from_connection); a fresh in-memory database should not fail.
    pub fn open_in_memory() -> Result<Self, AuditError> {
        Self::from_connection(open_memory_connection()?)
    }

    /// Wrap an existing connection, bringing its file to
    /// [`SCHEMA_VERSION`](crate::SCHEMA_VERSION) first (see [`schema`](Self::schema)).
    ///
    /// The migration runs on this connection, before the read-only reader connection is
    /// opened, so the reader never sees a file mid-migration and never migrates. On a file
    /// that is already current (a [`SqliteLeaseStore`](super::SqliteLeaseStore) on the same
    /// file migrated it) it only reads `user_version`.
    ///
    /// # Errors
    ///
    /// [`AuditError::SchemaTooNew`] when a newer attenuo wrote the file. [`AuditError::Storage`]
    /// when its `min_reader_version` is above [`READER_VERSION`](crate::READER_VERSION) (it
    /// holds records of a format only a newer attenuo reads), when the log predates records
    /// with `kind` and `chain_id`, or was written with another
    /// entry hash construction than [`ENTRY_HASH_VERSION`](crate::log::ENTRY_HASH_VERSION),
    /// such as one written before RFC 8785 canonical JSON (SR-20): there is no migration for
    /// those, start a new file; or when a migration fails (the file stays at the version
    /// before it). [`AuditError::Database`] when the schema cannot be read or written (a
    /// read-only or foreign database, for example).
    pub fn from_connection(conn: Connection) -> Result<Self, AuditError> {
        let reader = super::reader_of(&conn);
        Self::from_connection_reading(conn, reader)
    }

    /// Tests only (`testing` feature): [`open`](Self::open) as a build whose reader version
    /// is `reader` would: an older one, or one that reads a format this build refuses.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn open_reading_for_tests(path: impl AsRef<Path>, reader: u32) -> Result<Self, AuditError> {
        Self::from_connection_reading(
            open_connection(path.as_ref(), Durability::default())?,
            reader,
        )
    }

    /// [`from_connection`](Self::from_connection) for a build that reads records of the format
    /// `reader`.
    fn from_connection_reading(mut conn: Connection, reader: u32) -> Result<Self, AuditError> {
        crate::signer_wait::store_opens();
        let schema = migrate(&mut conn)?;
        check_entry_hash(&conn, false)?;
        check_reader_version(&conn, reader)?;
        let relaxed_sync = relaxed_sync_of(&conn)?;
        let file = file_of(&conn);
        // After the migration: the reader only ever sees a current file.
        let reader = open_reader(&conn)?.map(Mutex::new);
        Ok(Self {
            inner: Arc::new(Inner {
                conn: Arc::new(Mutex::new(conn)),
                checkpointing: None,
                chain_keys: crate::chain_keys::ChainKeys::default(),
                signer: super::signer::SignerState::default(),
                unsigned_tail: AtomicU64::new(0),
                #[cfg(test)]
                max_tail: AtomicU64::new(0),
                #[cfg(test)]
                inline_signer: false,
                #[cfg(test)]
                fail_signer_spawn: false,
                activity: Arc::new(Activity::default()),
                relaxed_sync,
                gate: WriteGate::for_file(file.as_deref()),
                file,
                append_queue: DEFAULT_APPEND_QUEUE,
                queued: std::sync::atomic::AtomicUsize::new(0),
                append_timeout: crate::signer_wait::default_append_timeout(),
                shed: ShedCounters::default(),
                delivery_sink: None,
                unfit_notes: Mutex::default(),
                shares: crate::chain_share::ChainShares::default(),
                single: super::single_writer::SingleWriter::default(),
                sealing: crate::record_seal::SealingSlot::default(),
                #[cfg(test)]
                probe: None,
                #[cfg(test)]
                take_gate: None,
                #[cfg(test)]
                store_hook: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                prune_fail_at: AtomicU8::new(0),
                #[cfg(any(test, feature = "testing"))]
                verify_walk_hook: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                export_page_hook: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                prune_hook: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                prune_signed_hook: Mutex::new(None),
                #[cfg(test)]
                prune_committed_hook: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                commit_fault: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                commits_to_skip: Mutex::new(0),
                #[cfg(any(test, feature = "testing"))]
                prune_commit_fault: Mutex::new(None),
                #[cfg(any(test, feature = "testing"))]
                lookup_fails: std::sync::atomic::AtomicBool::new(false),
                #[cfg(any(test, feature = "testing"))]
                rollback_stays_open: std::sync::atomic::AtomicBool::new(false),
            }),
            writer: OnceLock::new(),
            signer: OnceLock::new(),
            wal: None,
            reader,
            schema,
            held: None,
        })
    }

    /// The file's schema version and whether this open migrated it (for the start-up log).
    pub fn schema(&self) -> SchemaState {
        self.schema
    }

    /// Have SQLite overwrite what a change of this connection deletes with zeros
    /// (`secure_delete`), so that a clear value replaced by a sealed one, or a row that was
    /// deleted, does not stay readable in the database file. For a store with customer-held
    /// keys. The copies SQLite keeps in the write-ahead log go with its next reset.
    ///
    /// # Errors
    ///
    /// The database refuses the setting.
    pub fn secure_delete(&self) -> Result<(), AuditError> {
        super::secure_delete(&*self.inner.conn.lock()?)
    }

    /// Tests: whether [`secure_delete`](Self::secure_delete) is on.
    ///
    /// # Errors
    ///
    /// A store fault.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn secure_delete_is_on_for_tests(&self) -> Result<bool, AuditError> {
        super::secure_delete_is_on(&*self.inner.conn.lock()?)
    }

    /// Keep `held` until this store is closed: it is dropped after the store's drop has
    /// joined its threads (the writer, the checkpoint signer, the WAL checkpointer) and
    /// closed its connections, the last close's WAL checkpoint included. For what must outlive
    /// every write to the file, whoever drops the store last (a server's single-writer fence).
    #[must_use]
    pub fn hold_until_closed(mut self, held: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        self.held = Some(held);
        self
    }

    /// The connection queries run on: the read-only reader when there is one, else the
    /// writer's connection. Only reads go through here.
    pub(super) fn read_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AuditError> {
        match &self.reader {
            Some(r) => Ok(r.lock()?),
            None => Ok(self.inner.conn.lock()?),
        }
    }

    /// The newest seq and every stored checkpoint, read in one read transaction: the snapshot
    /// a whole-log verify walks. A checkpoint is written in the same transaction as the entry
    /// it names or after it, so in one snapshot a checkpoint past the newest seq means the log
    /// was truncated, never that an append was half seen.
    ///
    /// The prune anchors are read in the same transaction (oldest first), so a prune is seen
    /// whole or not at all.
    pub(super) fn verify_snapshot(
        &self,
    ) -> Result<(i64, Vec<Checkpoint>, Vec<super::retention::StoredAnchor>), AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let upper: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM audit", [], |r| r.get(0))?;
        let checkpoints: Vec<Checkpoint> = {
            let mut stmt = tx.prepare_cached(
                "SELECT seq, head_hash, at, kid, signature FROM checkpoints ORDER BY seq",
            )?;
            let rows = stmt.query_map([], checkpoint_from_row)?;
            rows.collect::<Result<_, _>>()?
        };
        let anchors = super::retention::all_anchors(&tx)?;
        tx.commit()?;
        Ok((upper, checkpoints, anchors))
    }

    /// Every entry with `seq <= upper`, in order, read [`VERIFY_PAGE`] rows at a time, each
    /// page under the read lock for just that page. A row that cannot be decoded comes back
    /// as its error ([`AuditError::Corrupt`]) in its place; a failed query ends the walk
    /// with that error.
    /// With `after`, only entries with `seq > after` (a log pruned through `after`).
    pub(super) fn entries_through(
        &self,
        after: Option<u64>,
        upper: i64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + '_ {
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq \
             LIMIT ?3"
        );
        let mut next: i64 = after.map_or(i64::MIN, |a| {
            i64::try_from(a).unwrap_or(i64::MAX).saturating_add(1)
        });
        let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
            std::collections::VecDeque::new();
        let mut done = false;
        std::iter::from_fn(move || loop {
            if let Some(item) = page.pop_front() {
                return Some(item);
            }
            if done {
                return None;
            }
            let read = (|| -> Result<(), AuditError> {
                let conn = self.read_conn()?;
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query(params![next, upper, VERIFY_PAGE])?;
                let mut n = 0;
                while let Some(row) = rows.next()? {
                    n += 1;
                    // The raw seq pages on even when the row does not decode.
                    let seq: i64 = row.get(0)?;
                    next = seq.saturating_add(1);
                    page.push_back(entry_from_row(row));
                }
                if n < VERIFY_PAGE || next > upper {
                    done = true;
                }
                Ok(())
            })();
            if let Err(e) = read {
                done = true;
                page.push_back(Err(e));
            }
        })
    }

    /// Move WAL checkpoints off the writer: the writer connection stops checkpointing on
    /// commit (`wal_autocheckpoint=0`) and a background thread with its own connection runs
    /// `PRAGMA wal_checkpoint(PASSIVE)` every `interval`, or sooner after
    /// [`WAL_CHECKPOINT_COMMITS`] commits, plus `TRUNCATE` when the writer is idle and once
    /// more when the store is dropped. Under continuous load a round that finds the WAL past
    /// 64 MB pauses appends for a short catch-up pass so the WAL starts over instead of
    /// growing, and should the background thread still fall behind, the writer checkpoints
    /// itself once the WAL holds [`WAL_WRITER_BACKSTOP_FRAMES`] frames, so the WAL is
    /// bounded whatever the load. See `[audit] wal_checkpoint_seconds`.
    ///
    /// A zero `interval` changes nothing (SQLite checkpoints on the writer, every 1,000
    /// pages), and so does a store that is not a file in WAL mode, such as an in-memory one.
    /// Readers are unaffected: every read goes through the store's own connections, which see
    /// every committed row whether or not it has been copied into the database file yet.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the pragmas cannot be read or set or the checkpointer's own
    /// connection cannot be opened, and [`AuditError::Storage`] when its thread cannot be started.
    /// A zero interval or a store that is not a WAL file is `Ok`, unchanged.
    pub fn with_wal_checkpoints(mut self, interval: Duration) -> Result<Self, AuditError> {
        if interval.is_zero() || self.wal.is_some() {
            return Ok(self);
        }
        let (path, synchronous) = {
            let conn = self.inner.conn.lock()?;
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            let path = conn
                .path()
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .filter(|_| mode.eq_ignore_ascii_case("wal"));
            let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
            (path, synchronous)
        };
        let Some(path) = path else {
            return Ok(self);
        };
        let conn = Connection::open(&path)?;
        let file = self.inner.file.clone().unwrap_or_else(|| path.clone());
        // Checkpoints sync the WAL and the database file as this setting says.
        conn.pragma_update(None, "synchronous", synchronous)?;
        conn.busy_timeout(Duration::ZERO)?;
        let (kick, msgs) = mpsc::sync_channel(1);
        let activity = Arc::clone(&self.inner.activity);
        let _ = activity.wal_kick.set(kick.clone());
        {
            let mut writer = self.inner.conn.lock()?;
            writer.pragma_update(None, "wal_autocheckpoint", 0)?;
            // After the pragma: setting `wal_autocheckpoint` installs SQLite's own hook.
            writer.wal_hook(Some(note_wal_pages))?;
        }
        self.wal = Some(WalCheckpointer::start(
            conn,
            Arc::clone(&self.inner.conn),
            interval,
            activity,
            (kick, msgs),
            file,
        )?);
        Ok(self)
    }

    /// What the background WAL checkpointer has done since the store was opened (for
    /// metrics). `None` when [`with_wal_checkpoints`](Self::with_wal_checkpoints) started no
    /// checkpointer (a zero interval, or a store that is not a file in WAL mode).
    pub fn wal_stats(&self) -> Option<WalStats> {
        self.wal
            .as_ref()
            .map(|_| self.inner.activity.wal_stats.snapshot())
    }
}

impl SqliteAudit {
    /// Checkpoint the WAL into the database file now and truncate it (`TRUNCATE`), waiting
    /// up to the busy timeout for the locks that takes. `None` for a store that is not a
    /// file in WAL mode. [`AuditLog::flush_storage`] is this; dropping the store does it too.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the checkpoint fails, including when its locks are not
    /// free within the busy timeout. A store that is not a WAL file is `Ok(None)`.
    pub fn checkpoint_wal(&self) -> Result<Option<WalCheckpoint>, AuditError> {
        if let Some(wal) = &self.wal {
            return wal.truncate().map(Some);
        }
        let conn = self.inner.conn.lock()?;
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Ok(None);
        }
        wal_checkpoint(&conn, "TRUNCATE").map(Some)
    }
}

impl AuditLog for SqliteAudit {
    fn flush_storage(&self) -> Result<Option<StorageFlush>, AuditError> {
        Ok(self
            .checkpoint_wal()?
            .map(|done| StorageFlush::new(done.complete(), format!("{done:?}"))))
    }

    fn set_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<String, AuditError> {
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        // No key of a tenant's chain signs the store's own (once own keys are required), from
        // the check to the swap.
        let _changing = self.inner.chain_keys.changing();
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &[signer.kid()],
        )?;
        c.known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(signer.kid(), signer.public_key());
        let mut current = c
            .signer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(std::mem::replace(&mut *current, signer).kid())
    }

    fn checkpoint_signer_kid(&self) -> Option<String> {
        self.inner.checkpointing.as_ref().map(|c| c.signer().kid())
    }

    /// As the default, with a key of a tenant's chain refused at once
    /// ([`crate::AuditChainsIn::chain_check_kids`]); the swap checks it again.
    fn prepare_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<crate::SignerSwap<'_>, AuditError> {
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &[signer.kid()],
        )?;
        Ok(crate::SignerSwap::new(move || {
            self.set_checkpoint_signer(signer)
        }))
    }

    /// Plans nothing (the SQLite log keeps every checkpoint row as signed), but refuses a key
    /// of a tenant's chain as the default does not ([`crate::AuditChainsIn::chain_check_kids`]).
    fn plan_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        let kids: Vec<String> = keys.kids().map(str::to_owned).collect();
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &kids,
        )?;
        Ok(crate::CheckpointTrust::default())
    }

    /// As [`plan_checkpoint_trust`](Self::plan_checkpoint_trust).
    fn listed_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        self.plan_checkpoint_trust(keys)
    }

    fn signing_kids(&self) -> Result<std::collections::BTreeSet<String>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT kid FROM checkpoints WHERE {RETAINED_CHECKPOINT} \
             UNION SELECT kid FROM audit_anchors"
        ))?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut kids: std::collections::BTreeSet<String> = rows.collect::<Result<_, _>>()?;
        // The tenants' chains that the store's signer signs (plan PR 7): a chain under its own
        // keys answers for its own. Where own keys are required there is no other, so their
        // tables are not read.
        if self.inner.chain_keys.own_required() {
            return Ok(kids);
        }
        let mut stmt = conn.prepare_cached(
            "SELECT tenant, kid FROM tenant_checkpoints \
             UNION SELECT tenant, kid FROM tenant_audit_anchors",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (tenant, kid) = row?;
            let own = attenuo_core::TenantId::parse(&tenant)
                .map_or(true, |t| self.inner.chain_keys.is_own(&t));
            if !own {
                kids.insert(kid);
            }
        }
        Ok(kids)
    }

    fn checkpoint_signed(&self, now: OffsetDateTime) -> Result<Checkpoint, AuditError> {
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        // The head now, and its checkpoint if it has one already.
        let head = {
            let mut conn = self.inner.conn.lock()?;
            let tx = conn.transaction()?;
            let (seq, hash) = head_link(&tx)?;
            match checkpoint_at(&tx, seq)? {
                Some(existing) if existing.head_hash == hash => return Ok(existing),
                // Never sign over a conflict: the log and an earlier checkpoint disagree.
                Some(_) => {
                    return Err(AuditError::Corrupt {
                        seq,
                        detail: "a stored checkpoint disagrees with the log at its seq".into(),
                    })
                }
                None => seq,
            }
        };
        // Asked of the signer, which signs the head it reads then (this one or a later one),
        // with `now`; waited for within the signing budget, holding no lock.
        let deadline = self.inner.signer.caller_deadline();
        self.request_pass(deadline, Some(now))?;
        let conn = self.inner.conn.lock()?;
        let signed = conn
            .prepare_cached(
                "SELECT seq, head_hash, at, kid, signature FROM checkpoints WHERE seq >= ?1 \
                 ORDER BY seq LIMIT 1",
            )?
            .query_row([seq_to_i64(head)?], checkpoint_from_row)
            .optional()?;
        signed.ok_or_else(|| {
            AuditError::Signer(attenuo_token::SignerError::new(
                self.inner.signer_backend(),
                attenuo_token::SignerErrorKind::Timeout,
                crate::signer_wait::HEAD_NOT_COVERED,
            ))
        })
    }

    fn checkpoint_if_new(&self, now: OffsetDateTime) -> Result<Option<Checkpoint>, AuditError> {
        let (head, last) = {
            let conn = self.inner.conn.lock()?;
            let head: i64 =
                conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM audit", [], |r| r.get(0))?;
            let last: i64 =
                conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM checkpoints", [], |r| {
                    r.get(0)
                })?;
            (head, last)
        };
        if head == 0 || head <= last {
            return Ok(None);
        }
        self.checkpoint_signed(now).map(Some)
    }

    fn settle_checkpoints(&self) -> Result<(), AuditError> {
        SqliteAudit::settle_checkpoints(self)
    }

    fn checkpoints_between(&self, from: u64, to: u64) -> Result<Vec<Checkpoint>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
                 WHERE seq >= ?1 AND seq <= ?2 AND {RETAINED_CHECKPOINT} ORDER BY seq"
        ))?;
        let rows = stmt.query_map(
            [
                i64::try_from(from).unwrap_or(i64::MAX),
                i64::try_from(to).unwrap_or(i64::MAX),
            ],
            checkpoint_from_row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn verify_chain_signed(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError> {
        let (upper, checkpoints, anchors) = self.verify_snapshot()?;
        let report = self.verify_signed_from(upper, &checkpoints, &anchors, keys)?;
        if report.ok {
            return Ok(report);
        }
        // The walk reads its entries a page at a time, each page in its own read transaction,
        // so a prune that commits (and deletes rows) meanwhile can look like a break. When the
        // anchors changed since the snapshot, walk once more from a new one.
        let again = self.verify_snapshot()?;
        if again.2 == anchors {
            return Ok(report);
        }
        self.verify_signed_from(again.0, &again.1, &again.2, keys)
    }

    fn open_entry(&self, entry: &AuditEntry) -> Result<DecisionRecord, AuditError> {
        self.inner.sealing.open(&ChainRef::default_chain(), entry)
    }

    fn holds_sealed(&self, from: u64, through: u64) -> Result<bool, AuditError> {
        chain_engine::holds_sealed(through, |through| {
            let conn = self.read_conn()?;
            let mut tx = SqliteTx {
                conn: &conn,
                log: None,
            };
            chain_engine::look_for_sealed(&mut tx, from, through)
        })
    }

    fn open_page(
        &self,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        let chain = ChainRef::default_chain();
        self.inner.sealing.open_page(&chain, entries, until)
    }

    fn seals_records(&self) -> bool {
        self.inner.sealing.seals(&ChainRef::default_chain())
    }

    fn range_filtered(
        &self,
        from_seq: u64,
        to_seq: u64,
        filter: &RecordFilter,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.entries_matching(
            from_seq,
            to_seq,
            &EntryFilter::from(filter),
            Order::Ascending,
            limit,
        )
    }

    fn entries_matching(
        &self,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        let direction = match order {
            Order::Ascending => "ASC",
            Order::Descending => "DESC",
        };
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE seq >= ?1 AND seq <= ?2 \
             AND (?3 IS NULL OR kind IN (SELECT value FROM json_each(?3))) \
             AND (?4 IS NULL OR decision = ?4) \
             AND (?5 IS NULL OR reason = ?5) \
             AND (?6 IS NULL OR originating_subject IN (SELECT value FROM json_each(?6))) \
             AND (?7 IS NULL OR EXISTS (SELECT 1 FROM json_each(?7) p \
                  WHERE agents LIKE p.value ESCAPE '\\')) \
             AND (?8 IS NULL OR leases LIKE ?8 ESCAPE '\\') \
             AND (?9 IS NULL OR server IN (SELECT value FROM json_each(?9))) \
             AND (?10 IS NULL OR tool IN (SELECT value FROM json_each(?10))) \
             AND (?11 IS NULL OR chain_id = ?11) \
             AND (?15 IS NULL OR arguments_digest = ?15) \
             AND (?12 IS NULL OR julianday(at) >= julianday(?12) - 1.0 / 86400) \
             AND (?13 IS NULL OR julianday(at) <= julianday(?13) + 1.0 / 86400) \
             AND {RETAINED} \
             ORDER BY seq {direction} LIMIT ?14"
        );
        let kinds = if filter.kinds.is_empty() {
            None
        } else {
            let names: Vec<&str> = filter.kinds.iter().map(|k| k.as_str()).collect();
            Some(serde_json::to_string(&names)?)
        };
        let decision = filter.decision.as_ref().map(attenuo_core::Decision::as_str);
        let search = Search::new(filter, &self.inner.sealing, &ChainRef::default_chain())?;
        let list = |of: &Option<Vec<String>>| of.as_ref().map(serde_json::to_string).transpose();
        let (subject, server) = (list(&search.subject)?, list(&search.server)?);
        let (tool, agent) = (list(&search.tool)?, list(&search.agent_patterns()?)?);
        // The column holds a JSON array of strings: look for the element as a quoted string.
        let lease = match &filter.lease {
            Some(l) => Some(like_contains(&serde_json::to_string(&l.0)?)),
            None => None,
        };
        let since = filter.since.map(fmt_time).transpose()?;
        let until = filter.until.map(fmt_time).transpose()?;
        let batch = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut lo = i64::try_from(lo).unwrap_or(i64::MAX);
        let mut hi = i64::try_from(hi).unwrap_or(i64::MAX);
        while lo <= hi {
            let rows = {
                let conn = self.read_conn()?;
                query_entries(
                    &conn,
                    &sql,
                    &[
                        &lo,
                        &hi,
                        &kinds,
                        &decision,
                        &filter.reason,
                        &subject,
                        &agent,
                        &lease,
                        &server,
                        &tool,
                        &filter.chain_id,
                        &since,
                        &until,
                        &batch,
                        &filter.arguments_digest,
                    ],
                )?
            };
            let read_all = rows.len() < limit;
            for entry in rows {
                // A seq read from an INTEGER column fits in i64.
                let seq = seq_to_i64(entry.seq)?;
                match order {
                    Order::Ascending => lo = seq + 1,
                    Order::Descending => hi = seq - 1,
                }
                if search.matches(&entry.record) {
                    out.push(entry);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
            }
            if read_all {
                break;
            }
        }
        Ok(out)
    }

    fn entry_at(&self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        let sql = format!("SELECT {ENTRY_COLUMNS} FROM audit WHERE seq = ?1 AND {RETAINED}");
        let conn = self.read_conn()?;
        Ok(query_entries(&conn, &sql, &[&seq])?.pop())
    }

    fn entry_by_record_id(&self, id: &str) -> Result<Option<AuditEntry>, AuditError> {
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE {RECORD_ID_EXPR} = ?1 AND {RETAINED} \
             ORDER BY seq"
        );
        let conn = self.read_conn()?;
        let found = query_entries(&conn, &sql, &[&id])?;
        // Record ids are random UUIDs, so one row at most is expected; take the first whose
        // decoded record really has that id.
        Ok(found.into_iter().find(|e| e.record.id.to_string() == id))
    }

    fn checkpoints_before(&self, before: u64, limit: usize) -> Result<Vec<Checkpoint>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
                 WHERE seq < ?1 AND {RETAINED_CHECKPOINT} ORDER BY seq DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(
            [
                i64::try_from(before).unwrap_or(i64::MAX),
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
            checkpoint_from_row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn checkpoint_covering(&self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
                 WHERE seq >= ?1 AND {RETAINED_CHECKPOINT} ORDER BY seq LIMIT 1"
        ))?;
        Ok(stmt.query_row([seq], checkpoint_from_row).optional()?)
    }

    fn first_entry_after(
        &self,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let Ok(after) = i64::try_from(after) else {
            return Ok(None);
        };
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit \
             WHERE kind = ?1 AND tool IN (SELECT value FROM json_each(?2)) AND decision = ?3 \
             AND seq > ?4 AND {RETAINED} \
             ORDER BY seq LIMIT 1"
        );
        let chain = ChainRef::default_chain();
        let tools = self.inner.sealing.stored_as(&chain, TagField::Tool, tool)?;
        let tools = serde_json::to_string(&tools)?;
        let mut found = query_entries(
            &*self.read_conn()?,
            &sql,
            &[&kind.as_str(), &tools, &decision.as_str(), &after],
        )?;
        Ok(found.pop())
    }

    fn issuance_records(
        &self,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let wanted: BTreeSet<&LeaseId> = leases.iter().copied().collect();
        let mut found: BTreeMap<LeaseId, AuditEntry> = BTreeMap::new();
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE chain_id = ?1 \
             AND kind IN ('root_token', 'exchange') AND {RETAINED} ORDER BY seq"
        );
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query([chain_id])?;
        while let Some(row) = rows.next()? {
            let entry = entry_from_row(row)?;
            let Some(last) = entry.record.leases.last() else {
                continue;
            };
            if wanted.contains(last) && !found.contains_key(last) {
                found.insert(last.clone(), entry);
            }
        }
        Ok(found.into_values().collect())
    }

    fn append_with_slack(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(&ChainRef::default_chain(), record, true, true)
    }
}

impl SqliteAudit {
    /// Number of retained entries (all of them for a log never pruned).
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the count query fails.
    pub fn len(&self) -> Result<u64, AuditError> {
        let conn = self.read_conn()?;
        // Every row, counted on the smallest covering index as before retention, less the
        // rows a prune still has to delete (none once its deletes are done), counted on the
        // primary key: a `WHERE seq > ...` on the whole count would walk the table instead.
        let n: i64 = conn.query_row(LEN_SQL, [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Whether the log has no entries.
    ///
    /// # Errors
    ///
    /// As [`len`](Self::len).
    pub fn is_empty(&self) -> Result<bool, AuditError> {
        Ok(self.len()? == 0)
    }

    /// The shared state, for the builders. They run before the first append starts the writer
    /// thread (which holds the other reference), so the `Arc` is still unique.
    pub(super) fn inner_mut(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.inner).expect("SqliteAudit builders must run before any append")
    }

    /// Bound the appends that wait for the writer thread: at most `queue` (at least 1) wait at
    /// once, and each waits at most `timeout` for the writer to take it. A full queue, or a
    /// wait that runs out, fails the append with [`AuditError::Overloaded`] (counted in
    /// [`append_stats`](Self::append_stats)) and the record is never written, so a writer
    /// stuck on a hung disk turns into failed appends, and denied decisions, instead of an
    /// ever-growing number of blocked threads. The appends of the one batch the writer has
    /// taken wait for its commit without a deadline, so their outcome is never a guess
    /// (SR-102). Group commit is unchanged: what reaches the writer is batched and committed in
    /// queue order. An append committed inline, on the caller's thread (when nothing waits
    /// and the connection is free), has no deadline: a thread cannot be taken out of a stuck
    /// write, and it holds the connection, so every later append goes to the queue and is
    /// bounded there. Defaults: [`DEFAULT_APPEND_QUEUE`], [`DEFAULT_APPEND_TIMEOUT`]. Call it
    /// before the first append.
    pub fn with_append_limits(mut self, queue: usize, timeout: Duration) -> Self {
        let inner = self.inner_mut();
        inner.append_queue = queue.max(1);
        inner.append_timeout = timeout;
        self
    }

    /// Tests: a caller waits at most `wait` for a pass of the checkpoint signer, in place of
    /// [`SIGNING_BUDGET`]: for a test about that wait.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_signer_wait(self, wait: Duration) -> Self {
        self.set_signer_wait(wait);
        self
    }

    /// Tests: [`Self::with_signer_wait`] on a log that is in use.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn set_signer_wait(&self, wait: Duration) {
        self.inner.signer.set_caller_wait(wait);
    }

    /// How many appends were shed so far ([`with_append_limits`](Self::with_append_limits)).
    pub fn append_stats(&self) -> AppendStats {
        AppendStats {
            queue_full: self.inner.shed.queue_full.load(Ordering::Relaxed),
            timeouts: self.inner.shed.timeouts.load(Ordering::Relaxed),
            single_writer_latched: self.inner.single.latched(),
            single_writer_marker_unwritten: self.inner.single.marker_unwritten(),
        }
    }

    /// Turn on the single-writer latch (ADR-0038, `single_writer.rs`): the head of the log as
    /// it is now is taken as this store's own, and from then on every write of this store to
    /// the log (an append batch, both transactions of a checkpoint signer pass, both
    /// transactions of a prune and every prune step) checks, in its transaction before it
    /// writes, that the head is still the one this store wrote last. When it is not, and it is
    /// not a batch of this store whose commit had an unknown outcome, another process wrote to
    /// the log (an append, a prune, or a head moved back or replaced, as when the file is
    /// restored under a running server): the store latches, writes nothing more to the log and
    /// refuses every append, pass and prune with [`AuditError::SingleWriterLatched`]
    /// ([`append_stats`](Self::append_stats) says where it latched). It never chains onto,
    /// overwrites or removes the other writer's rows. Writes that touch no log row (the export
    /// cursors, marking an anchor shipped) are not checked.
    ///
    /// When it latches, the store writes a marker into the file (`latch_marker.rs`), and a
    /// store that turns the latch on finds it and starts latched: the latch holds across
    /// restarts until an operator clears it with [`single_writer_latch`](super::single_writer_latch)
    /// (`attenuo audit single-writer`), with the server stopped. A process that stopped before
    /// the marker was written leaves none, and the next store trusts the file as it is.
    ///
    /// A second store on the same file, in this process or another, is another writer. Off by
    /// default, so that several stores may share one file (tools and tests); a store with the
    /// latch off ignores the marker. The server turns it on for the one store it writes
    /// through.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, a store fault
    /// reading the head, or [`AuditError::Storage`] when the marker row is there but is not a
    /// marker (the file was changed by hand).
    pub fn with_single_writer(self) -> Result<Self, AuditError> {
        {
            let mut conn = self.inner.conn.lock()?;
            match super::latch_marker::read(&conn)? {
                Some(marker) => self.inner.single.restore(&marker),
                None => self.inner.single.enable_with(
                    head_link(&conn)?,
                    super::tenant_chain::tenant_heads(&conn)?,
                    self.inner.file.clone(),
                ),
            }
            // An operator acknowledged a latch: its record goes into the log now, before any
            // signer pass or prune; if that fails, the next append tries again, and nothing is
            // signed or pruned until it is in.
            //
            // In a store of sealed records it waits for the first append, which has the keys it
            // may have to be sealed with: they are not here yet.
            if !super::latch_marker::read_acknowledgements(&conn)?.is_empty() {
                self.inner.single.acks_found();
                let sealed = super::migrations::min_reader_version(&conn)?
                    >= attenuo_core::RECORD_FORMAT_SEALED;
                if sealed {
                    tracing::warn!(
                        "attenuo-audit: the acknowledgement of a single-writer latch is written \
                         into the audit log with the next append; no checkpoint is signed and \
                         no prune runs until it is in"
                    );
                } else if let Err(e) = self.inner.record_acknowledgements(&mut conn) {
                    tracing::error!(
                        error = %e,
                        "attenuo-audit: the acknowledgement of a single-writer latch could not \
                         be written into the audit log at open; the next append tries again, \
                         and no checkpoint is signed and no prune runs until it is in"
                    );
                }
            }
        }
        Ok(self)
    }

    /// Seal the records of the tenants `sealing` has a sealer for, from now on
    /// ([`crate::record_seal`]). Given once, after the log is open: the tenants' key rings read
    /// this log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when it was given before.
    pub fn set_record_sealing(
        &self,
        sealing: Arc<dyn crate::record_seal::RecordSealing>,
    ) -> Result<(), AuditError> {
        self.inner.sealing.set(sealing)
    }

    /// Sign checkpoints with `signer`: one every `every` appended entries (0 turns the
    /// automatic ones off), plus whatever [`checkpoint_signed`](Self::checkpoint_signed) and
    /// [`checkpoint_if_new`](Self::checkpoint_if_new) are asked for.
    pub fn with_checkpointing(mut self, signer: attenuo_token::DetachedSigner, every: u64) -> Self {
        let known = std::iter::once((signer.kid(), signer.public_key())).collect();
        self.inner_mut().checkpointing = Some(Checkpointing {
            signer: std::sync::RwLock::new(signer),
            known: Mutex::new(known),
            every,
            on_created: None,
            on_anchor: None,
        });
        self
    }

    /// Call `hook` once for every checkpoint this log creates (not for repeat requests that
    /// return an existing one), after the commit that wrote it, which ran with
    /// `synchronous=FULL`: the checkpoint and every entry it covers are on disk (SR-50). For
    /// metrics, or to ship checkpoints off the host. No effect before
    /// [`with_checkpointing`](Self::with_checkpointing).
    ///
    /// The hook runs on the signer's thread, or in a prune for the checkpoint that the prune
    /// signs itself, and should only queue: while it runs, nothing else of the log is signed.
    /// It must not prune this log, and must not wait for a checkpoint of it.
    pub fn with_checkpoint_hook(
        mut self,
        hook: impl Fn(&Checkpoint) + Send + Sync + 'static,
    ) -> Self {
        if let Some(c) = self.inner_mut().checkpointing.as_mut() {
            c.on_created = Some(Arc::new(hook));
        }
        self
    }

    /// Call `hook` once for every prune anchor this log signs
    /// ([`prune_through`](Self::prune_through)), after the commit that wrote it, which ran with
    /// `synchronous=FULL`. The server ships it off the host with the checkpoints. No effect
    /// before [`with_checkpointing`](Self::with_checkpointing).
    ///
    /// The hook runs in the prune, before any checkpoint of the chain at or past the prune's
    /// record is handed to the checkpoint hook, and should only queue. It must not prune this
    /// log, and must not wait for a checkpoint of it: the signer hands none of this chain over
    /// until the hook has returned.
    pub fn with_anchor_hook(
        mut self,
        hook: impl Fn(&crate::checkpoint::Anchor) + Send + Sync + 'static,
    ) -> Self {
        if let Some(c) = self.inner_mut().checkpointing.as_mut() {
            c.on_anchor = Some(Arc::new(hook));
        }
        self
    }

    /// The newest checkpoint, if any.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails or a row has the wrong shape.
    pub fn last_checkpoint(&self) -> Result<Option<Checkpoint>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
             ORDER BY seq DESC LIMIT 1",
        )?;
        let cp = stmt.query_row([], checkpoint_from_row).optional()?;
        Ok(cp)
    }

    pub(super) fn verify_signed_from(
        &self,
        upper: i64,
        checkpoints: &[Checkpoint],
        anchors: &[super::retention::StoredAnchor],
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        #[cfg(any(test, feature = "testing"))]
        self.run_verify_walk_hook();
        if anchors.is_empty() {
            return verify_with_checkpoints(
                self.entries_through(None, upper),
                checkpoints,
                keys,
                Start::Genesis,
            );
        }
        chain_engine::verify_pruned(
            |after| self.entries_through(after, upper),
            checkpoints,
            anchors,
            keys,
        )
    }

    /// Tests: run `f` against the underlying connection while holding its lock.
    ///
    /// For tests (deliberate tampering, faults) and measurements only: the `testing` feature
    /// gates it, so the server and the CLI cannot write through it. Anything written through
    /// here bypasses the chain, which `verify_chain` will report.
    ///
    /// With the single-writer latch on ([`with_single_writer`](Self::with_single_writer)), the
    /// head is checked before `f` runs (a write of another process latches the store then).
    /// The head `f` leaves is taken as the store's own only when `f` changed rows and no other
    /// connection committed to the file while it ran (`PRAGMA data_version`): a row another
    /// process wrote meanwhile is never adopted, and the next write finds it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or whatever `f`
    /// returns.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn with_connection<R>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.inner.conn.lock()?;
        let watching = self.inner.single.watching();
        // Read before the check, so that a commit of another connection after it shows.
        let before = if watching {
            data_version(&conn).ok().map(|v| (v, conn.total_changes()))
        } else {
            None
        };
        // A write of another process before this call is not taken as the store's own: it
        // latches here (the next append is refused), as it would in the next write.
        if watching {
            let _ = self.inner.check_single_writer_head(&conn);
        }
        let out = f(&mut conn);
        if let Some((version, changes)) = before {
            let wrote = conn.total_changes() != changes;
            let alone = data_version(&conn).is_ok_and(|v| v == version);
            if wrote && alone && self.inner.single.watching() {
                // Only this connection committed since the check: the head it leaves is
                // its own. Not read when it cannot be (the closure broke the table, say):
                // the next write checks.
                if let Ok(head) = head_link(&conn) {
                    self.inner.single.adopt(head);
                }
            }
        }
        out
    }

    /// Entries for one originating subject, newest first, at most `limit`: also the sealed ones
    /// of a log with a record sealing ([`SqliteAudit::set_record_sealing`]).
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a key of a sealed log cannot be had,
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when a row cannot be
    /// decoded.
    pub fn by_subject(&self, subject: &str, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE originating_subject = ?1 AND {RETAINED} \
             ORDER BY seq DESC LIMIT ?2"
        );
        let chain = ChainRef::default_chain();
        let field = TagField::Subject;
        let subjects = self.inner.sealing.stored_as(&chain, field, subject)?;
        let conn = self.read_conn()?;
        let mut found = Vec::new();
        for subject in &subjects {
            found.extend(query_entries(
                &conn,
                &sql,
                &[subject, &usize_to_i64(limit)],
            )?);
        }
        found.sort_unstable_by_key(|e| std::cmp::Reverse(e.seq));
        found.truncate(limit);
        Ok(found)
    }

    /// Every entry bound to one delegation chain, in order.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when a row cannot be
    /// decoded.
    pub fn by_chain(&self, chain_digest: &str) -> Result<Vec<AuditEntry>, AuditError> {
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE chain_digest = ?1 AND {RETAINED} ORDER BY seq"
        );
        let conn = self.read_conn()?;
        query_entries(&conn, &sql, &[&chain_digest])
    }

    /// Every entry whose chain held `lease`, in order.
    ///
    /// v0 note: `leases` is stored as a JSON array of strings and this is a `LIKE` on that text
    /// (the id is matched as a quoted JSON string so `l1` does not match `l10`). It is a full scan;
    /// a join table is the upgrade path when volume demands an index.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when a candidate row
    /// cannot be decoded.
    pub fn by_lease(&self, lease: &LeaseId) -> Result<Vec<AuditEntry>, AuditError> {
        let pattern = like_contains(&serde_json::to_string(&lease.0)?);
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE leases LIKE ?1 ESCAPE '\\' AND {RETAINED} \
             ORDER BY seq"
        );
        let conn = self.read_conn()?;
        let candidates = query_entries(&conn, &sql, &[&pattern])?;
        // Confirm against the decoded record; LIKE is only a prefilter.
        Ok(candidates
            .into_iter()
            .filter(|e| e.record.leases.contains(lease))
            .collect())
    }

    /// The checkpoint signer's state now: the unsigned tail and whether the signer is failing
    /// (`audit_unsigned_tail` and `audit_checkpoint_signer_failing` in the server's metrics).
    pub fn signer_stats(&self) -> SignerStats {
        let v = self.inner.signer.view();
        SignerStats {
            unsigned_tail: self.inner.unsigned_tail.load(Ordering::Relaxed),
            failing: v.failing,
            failed_passes: v.failed_passes,
            refused_rows: v.refused_rows,
            latched_at: v.latched_at,
            hook_panics: v.hook_panics,
        }
    }

    /// Start the checkpoint signer's thread now, if it is not running yet: its first pass
    /// signs whatever the store owes from before (a crash between an append's commit and its
    /// checkpoint), with no append needed. The first append or checkpoint request starts it
    /// otherwise, but for the record of [`KEY_DROP_TOOL`](crate::KEY_DROP_TOOL) that a setting
    /// of the config file causes. Call it after the builders. No effect without
    /// [`with_checkpointing`](Self::with_checkpointing).
    pub fn start_checkpoint_signer(&self) {
        self.ensure_signer();
    }

    /// [`AuditLog::settle_checkpoints`]: ask the signer for every checkpoint the log owes now
    /// and wait for its pass, at most [`SIGNING_BUDGET`]. For tests and tools that need the
    /// checkpoints of what they just appended; the server never waits for them.
    ///
    /// # Errors
    ///
    /// [`AuditError::Signer`] when the signer gave no usable signature, or none within the
    /// budget; [`AuditError::Corrupt`] when the log does not hold together where a checkpoint
    /// is owed; [`AuditError::Storage`] when the signatures could not be stored. `Ok` without
    /// [`with_checkpointing`](Self::with_checkpointing).
    pub fn settle_checkpoints(&self) -> Result<(), AuditError> {
        if self.inner.checkpointing.is_none() {
            return Ok(());
        }
        self.request_pass(self.inner.signer.caller_deadline(), None)
    }

    /// Start the signer's thread once, after noting the head it counts from (see
    /// [`Inner::observe_head`]) under the connection's lock, so that its first pass and the
    /// first append agree on it.
    pub(super) fn ensure_signer(&self) {
        if self.inner.checkpointing.is_none() {
            return;
        }
        #[cfg(test)]
        if self.inner.inline_signer {
            return;
        }
        self.signer.get_or_init(|| {
            if let Ok(conn) = self.inner.conn.lock() {
                self.inner.observe_head(&conn);
            }
            super::signer::SignerThread::start(Arc::clone(&self.inner))
        });
    }

    /// Ask for a pass of the signer (with a checkpoint of the head at `head_request`, if set)
    /// and wait for it until `deadline`.
    pub(super) fn request_pass(
        &self,
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.inner.inline_signer {
            if let Some(now) = head_request {
                self.inner.signer.ask_head(now);
            }
            return self
                .inner
                .sign_pass(super::signer::Conn::Lock(&self.inner.conn), Some(deadline))
                .map_err(|e| e.to_audit());
        }
        self.ensure_signer();
        self.inner
            .signer
            .request_and_wait(deadline, head_request, self.inner.signer_backend())
    }

    /// Tests: appends handed to the writer thread and not answered yet.
    #[cfg(test)]
    pub(super) fn pending_appends(&self) -> usize {
        self.inner.activity.pending.load(Ordering::Acquire)
    }

    /// Appends in the writer's queue, not yet taken into a batch (tests).
    #[cfg(test)]
    pub(super) fn queued_appends(&self) -> usize {
        self.inner.queued.load(Ordering::Acquire)
    }

    /// [`AuditSink::append`] and [`AuditSink::append_synced`], on `chain`.
    pub(super) fn append_with(
        &self,
        chain: &ChainRef,
        record: DecisionRecord,
        sync: bool,
        slack: bool,
    ) -> Result<AuditEntry, AuditError> {
        // Written before the key in force signs anything: the caller starts the signer after it.
        if !chain_engine::is_key_drop_of_config(&record) {
            self.ensure_signer();
        }
        // A tenant's chain at its share of the writer is refused here, before its keys are
        // asked for, and before the record queues or takes the connection
        // (`crate::chain_share`); the place is given back on return.
        //
        // Sealed here, on the caller's thread and with no lock held: getting the keys ready may
        // call the key service, read the key rows and append the keys' own records. It holds no
        // place of the tenants' total meanwhile.
        let sealing = &self.inner.sealing;
        let asks = sealing.needs_keys(chain, &record)
            || sealing.is_set() && self.inner.single.ack_pending(chain.tenant());
        let (_share, (_ack_keys, record)) =
            self.inner.shares.hold_with_keys(chain, slack, asks, || {
                let ack_keys = self.inner.ready_acknowledgements(chain, &record)?;
                Ok((ack_keys, sealing.item(chain, record)?))
            })?;
        // A record that may use the slack (an operator's revocation or reload) never queues
        // behind the writer: a batch at the bound may be waiting there for the signer, with
        // the connection let go. It takes the connection itself and commits at once (ADR-0037
        // section 6). Such records are rare, so they lose nothing by skipping group commit.
        if slack {
            let conn = self.inner.conn.lock()?;
            let mut out = self
                .inner
                .append_guarded_in(conn, chain, vec![record], sync, &[slack]);
            return out
                .pop()
                .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()));
        }
        let activity = &self.inner.activity;
        // Nothing queued for the writer and the connection free: commit on this thread and
        // skip the hand-off. Anything else (a batch in progress, appends waiting, a reader
        // holding the lock) goes to the writer, so group commit works as before under load.
        if activity.pending.load(Ordering::Acquire) == 0 {
            // Behind the checkpoint signer, when it wants the connection.
            self.inner.signer.yield_to_signer();
            match self.inner.conn.try_lock() {
                Ok(conn) => {
                    let mut out =
                        self.inner
                            .append_guarded_in(conn, chain, vec![record], sync, &[slack]);
                    return out
                        .pop()
                        .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()));
                }
                Err(TryLockError::Poisoned(_)) => return Err(AuditError::Poisoned),
                Err(TryLockError::WouldBlock) => {}
            }
        }
        activity.pending.fetch_add(1, Ordering::AcqRel);
        let result = self
            .writer
            .get_or_init(|| Writer::start(Arc::clone(&self.inner)))
            .append(&self.inner, chain.clone(), record, sync, slack);
        activity.pending.fetch_sub(1, Ordering::AcqRel);
        result
    }
}

impl AuditSink for SqliteAudit {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(&ChainRef::default_chain(), record, false, false)
    }

    /// The record's batch commits with `synchronous=FULL` (at `durability = "full"` every
    /// batch does). Under load, the records appended meanwhile share that commit and its
    /// `fsync`, as at `full` (group commit).
    fn append_synced(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(&ChainRef::default_chain(), record, true, false)
    }

    fn sync_file(&self) -> Option<&Path> {
        self.inner.file.as_deref()
    }

    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        head_in(&tx)
    }

    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let sql = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE seq >= ?1 AND {RETAINED} ORDER BY seq \
             LIMIT ?2"
        );
        let conn = self.read_conn()?;
        query_entries(
            &conn,
            &sql,
            &[
                &i64::try_from(from_seq).unwrap_or(i64::MAX),
                &usize_to_i64(limit),
            ],
        )
    }

    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        let (upper, _, anchors) = self.verify_snapshot()?;
        // A row that cannot be decoded (corrupt JSON, column/JSON disagreement) surfaces as
        // `AuditError::Corrupt`, which `verify_entries` reports as a break at that seq.
        match anchors.last() {
            None => verify_entries(self.entries_through(None, upper)),
            // Without keys the anchor's signature cannot be checked: the chain is walked from
            // where it says the log starts. `verify_chain_signed` checks the anchor.
            Some(a) => crate::log::walk_entries(
                &crate::chain::ChainRef::default_chain(),
                self.entries_through(Some(a.anchor.through_seq), upper),
                Some((
                    a.anchor.through_seq.saturating_add(1),
                    a.anchor.through_hash.clone(),
                )),
                |_| {},
            )
            .map(|mut r| {
                r.unauthenticated_start = Some(a.anchor.through_seq);
                r
            }),
        }
    }

    fn checkpoint(&self) -> Result<(u64, String), AuditError> {
        Ok(match self.head()? {
            Some(h) => (h.seq, h.entry_hash),
            None => (0, GENESIS_HASH.to_string()),
        })
    }
}

#[cfg(any(test, feature = "testing"))]
impl SqliteAudit {
    /// Tests and measurements: park the background WAL checkpointer for as long as the guard
    /// lives (it locks its own connection first thing in a round, so every round blocks).
    /// `None` without [`with_wal_checkpoints`](Self::with_wal_checkpoints).
    #[doc(hidden)]
    pub fn park_wal_checkpointer(&self) -> Option<std::sync::MutexGuard<'_, Connection>> {
        self.wal.as_ref().map(|w| w.conn.lock().unwrap())
    }

    /// Tests: wait until the background WAL checkpointer has handled every message sent to it
    /// before this call (the syncs ahead of checkpoints that the appends so far asked for, and
    /// any round they queued). The channel is first in, first out, so what the checkpointer
    /// has done by then is final for those appends: a test can assert that something did
    /// *not* happen without sleeping. Returns at once without
    /// [`with_wal_checkpoints`](Self::with_wal_checkpoints).
    #[doc(hidden)]
    pub fn settle_wal_checkpointer(&self) {
        let Some(w) = self.wal.as_ref() else { return };
        let (done, settled) = mpsc::sync_channel(1);
        w.msgs
            .send(WalMsg::Settle(done))
            .expect("the WAL checkpointer is running");
        settled.recv().expect("the WAL checkpointer answers");
    }

    /// Tests: run `f` once, at the start of the next signed verify's walk, after it has read
    /// its snapshot (to make a prune overlap the walk).
    #[doc(hidden)]
    pub fn on_next_verify_walk(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.verify_walk_hook.lock().unwrap() = Some(Box::new(f));
    }

    /// Tests: run `f` once, before the next `write_export` reads its first page (to make a
    /// prune land while an export is written).
    #[doc(hidden)]
    pub fn on_next_export_page(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.export_page_hook.lock().unwrap() = Some(Box::new(f));
    }

    /// Tests: run `f` once, at the start of the next `prune_through_expecting`, before it
    /// takes the log's lock (to make another prune commit first).
    #[doc(hidden)]
    pub fn on_next_prune(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.prune_hook.lock().unwrap() = Some(Box::new(f));
    }

    /// Tests: run `f` once, in the next prune, after it has signed and before its
    /// transaction (to move the log, or take a guard away, between the two). The prune holds
    /// the log's lock then: `f` writes through another store on the same file.
    #[doc(hidden)]
    pub fn on_next_prune_signed(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.prune_signed_hook.lock().unwrap() = Some(Box::new(f));
    }

    pub(super) fn run_prune_signed_hook(&self) {
        let hook = self.inner.prune_signed_hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    pub(super) fn run_prune_hook(&self) {
        let hook = self.inner.prune_hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    pub(super) fn run_export_page_hook(&self) {
        let hook = self.inner.export_page_hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    fn run_verify_walk_hook(&self) {
        let hook = self.inner.verify_walk_hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    /// Tests: make the next append's `COMMIT` fail as `fault` says, and, when
    /// `lookup_answers` is false, make the lookup of its first record id that follows give no
    /// answer (ADR-0037 section 10). Once each.
    #[doc(hidden)]
    pub fn fail_next_commit(&self, fault: CommitFault, lookup_answers: bool) {
        *self.inner.commit_fault.lock().unwrap() = Some(fault);
        self.inner
            .lookup_fails
            .store(!lookup_answers, Ordering::Release);
    }

    /// Tests: [`fail_next_commit`](Self::fail_next_commit) for the append after the next
    /// `skip` ones.
    #[doc(hidden)]
    pub fn fail_commit_after(&self, skip: usize, fault: CommitFault, lookup_answers: bool) {
        self.fail_next_commit(fault, lookup_answers);
        *self.inner.commits_to_skip.lock().unwrap() = skip;
    }

    /// Tests: wait until the single-writer latch's marker is written (or could not be), if
    /// the latch closed. Dropping the store waits too.
    #[doc(hidden)]
    pub fn wait_for_single_writer_marker(&self) {
        self.inner
            .single
            .wait_for_marker(std::time::Duration::from_secs(30));
    }

    /// Tests: how many tries to write the single-writer latch's marker failed.
    #[doc(hidden)]
    pub fn single_writer_marker_failed_tries(&self) -> u64 {
        self.inner.single.marker_failed_tries()
    }

    /// Tests: make the next prune transaction's `COMMIT` fail as `fault` says, once.
    #[doc(hidden)]
    pub fn fail_next_prune_commit(&self, fault: CommitFault) {
        *self.inner.prune_commit_fault.lock().unwrap() = Some(fault);
    }

    /// Tests: the next rollback of a transaction left open on the writer's connection leaves
    /// it open.
    #[doc(hidden)]
    pub fn keep_next_rollback_open(&self) {
        self.inner
            .rollback_stays_open
            .store(true, Ordering::Release);
    }

    /// Tests and measurements: the pauses the WAL checkpointers have imposed so far.
    #[doc(hidden)]
    pub fn wal_timings(&self) -> WalTimings {
        self.inner.activity.timings.lock().unwrap().clone()
    }

    /// Tests and measurements: whether the background checkpointer syncs the database file
    /// before its locked pass (on by default), for an A/B on one build.
    #[doc(hidden)]
    pub fn set_wal_presync(&self, on: bool) {
        self.inner.activity.no_presync.store(!on, Ordering::Relaxed);
    }

    /// Tests and measurements: how many entries before a signed checkpoint the WAL is synced
    /// off the request path ([`CHECKPOINT_PRESYNC_LEAD`](super::CHECKPOINT_PRESYNC_LEAD) by default; 0 turns it off).
    #[doc(hidden)]
    pub fn set_checkpoint_presync_lead(&self, lead: u64) {
        self.inner
            .activity
            .presync_lead
            .store(lead.saturating_add(1), Ordering::Relaxed);
    }
}

#[cfg(test)]
impl SqliteAudit {
    /// Log every commit (with its `synchronous` level) into `log`, the log a test's
    /// checkpoint hook writes to as well.
    pub(super) fn with_probe(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
        self.inner_mut().probe = Some(log);
        self
    }

    /// Run `f` once, in the next prune of any chain, after its commit, once it let the
    /// connection go and before it calls its hooks (to have a pass run between the two).
    pub(super) fn on_next_prune_committed(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.prune_committed_hook.lock().unwrap() = Some(Box::new(f));
    }

    pub(super) fn run_prune_committed_hook(&self) {
        let hook = self.inner.prune_committed_hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    /// Run the signer's passes on the caller's thread (see [`Inner::inline_signer`]).
    pub(super) fn with_inline_signer(mut self) -> Self {
        self.inner_mut().inline_signer = true;
        self
    }

    /// Serve at most `cap` tenant chains in each signer pass.
    pub(super) fn with_chains_per_pass(self, cap: usize) -> Self {
        self.inner.signer.set_chains_per_pass(cap);
        self
    }

    /// Make the signer's thread fail to spawn (see [`Inner::fail_signer_spawn`]).
    pub(super) fn with_signer_spawn_failure(mut self) -> Self {
        self.inner_mut().fail_signer_spawn = true;
        self
    }

    /// Stop the writer at `gate` after it takes each batch (see [`TakeGate`]).
    pub(super) fn with_take_gate(mut self, gate: Arc<TakeGate>) -> Self {
        self.inner_mut().take_gate = Some(gate);
        self
    }

    /// Send every later append to the writer thread, as if one were already waiting there.
    pub(super) fn never_inline(&self) {
        self.inner.activity.pending.fetch_add(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod waiting_tests {
    use super::*;
    use attenuo_core::TenantId;
    use std::sync::atomic::AtomicUsize;

    fn job(chain: &ChainRef, n: i64) -> Job {
        let (reply, _) = mpsc::sync_channel(1);
        Job {
            chain: chain.clone(),
            record: super::super::tests::record(n).into(),
            sync: false,
            slack: false,
            reply,
            claim: Arc::new(AtomicU8::new(WAITING)),
        }
    }

    fn names(batch: &[Job]) -> Vec<String> {
        batch
            .iter()
            .map(|j| match j.chain.tenant() {
                Some(t) => format!("{t}{}", j.record.record.at.second()),
                None => format!("d{}", j.record.record.at.second()),
            })
            .collect()
    }

    /// A flood of one chain's jobs takes no more than its turn: each batch takes one job of
    /// every chain in turn, each chain's jobs in the order they came, and the next batch
    /// starts past the chain the last one started with (ADR-0039 section 6, point 6).
    #[test]
    fn a_batch_takes_one_job_of_each_chain_in_turn() {
        let (a, b) = (
            ChainRef::of(&TenantId::parse("a-flood").unwrap()),
            ChainRef::of(&TenantId::parse("b-quiet").unwrap()),
        );
        let d = ChainRef::default_chain();
        let queued = AtomicUsize::new(0);
        let mut w = Waiting::default();
        for n in 0..10 {
            w.push(job(&a, n));
            queued.fetch_add(1, Ordering::AcqRel);
        }
        w.push(job(&b, 0));
        w.push(job(&d, 0));
        queued.fetch_add(2, Ordering::AcqRel);
        let first = w.take_batch(4, &queued);
        assert_eq!(first.len(), 4);
        let got = names(&first);
        assert!(got.contains(&"b-quiet0".to_string()), "{got:?}");
        assert!(got.contains(&"d0".to_string()), "{got:?}");
        assert_eq!(queued.load(Ordering::Acquire), 8);
        // A's jobs in their order, whatever the turn.
        let rest = w.take_batch(100, &queued);
        let a_order: Vec<String> = names(&first)
            .into_iter()
            .chain(names(&rest))
            .filter(|n| n.starts_with("a-flood"))
            .collect();
        let want: Vec<String> = (0..10).map(|n| format!("a-flood{n}")).collect();
        assert_eq!(a_order, want);
        assert!(w.is_empty());
        assert_eq!(queued.load(Ordering::Acquire), 0);
    }

    /// The batch after starts past the chain the last batch started with, so no chain is
    /// always first.
    #[test]
    fn the_next_batch_starts_past_the_last_first_chain() {
        let chains: Vec<ChainRef> = ["a", "b", "c"]
            .iter()
            .map(|t| ChainRef::of(&TenantId::parse(t).unwrap()))
            .collect();
        let queued = AtomicUsize::new(0);
        let mut w = Waiting::default();
        let mut firsts = Vec::new();
        for round in 0..3 {
            for c in &chains {
                w.push(job(c, round));
                queued.fetch_add(1, Ordering::AcqRel);
            }
            let batch = w.take_batch(1, &queued);
            firsts.push(batch[0].chain.tenant().unwrap().to_string());
        }
        assert_eq!(firsts, ["a", "b", "c"]);
    }
}
