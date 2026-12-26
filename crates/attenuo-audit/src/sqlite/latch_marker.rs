//! The single-writer latch kept across restarts (ADR-0038): when the latch closes, the store
//! writes a marker into the file, and a store that opens the file with the latch on and finds
//! the marker starts latched. Only an operator clears it, offline, with
//! [`single_writer_latch`] (the `attenuo audit single-writer` command), and the next server
//! writes that acknowledgement into the log.
//!
//! **The marker.** One `audit_meta` row, key `single_writer_latch`, whose value is the JSON of
//! a [`SingleWriterMarker`]: where this store had left the head, and where it found it. It is
//! written in its own small transaction with `synchronous=FULL`, and touches no audit row, so
//! the chain, the checkpoints and every export stay as they are. The first marker is kept: a
//! later latch on the same file (another store with the latch on, before an operator cleared
//! the first) does not overwrite it. A running store reads the marker only when it turns the
//! latch on, at open. `audit_meta` is the key and value table every file has had since schema
//! version 1, so the row needs no migration, and a build from before it ignores the row.
//!
//! **When.** The latch closes inside a transaction of the store, and the marker cannot be
//! written there: that transaction writes nothing, and it may be a read transaction while
//! another process holds the file's write lock. So the store hands the marker to a thread of
//! its own, which takes the write gate and tries until the marker commits, with a short busy
//! timeout per try and a growing pause between tries, logging each failure (at most once a
//! minute) and keeping [`AppendStats`](super::AppendStats) `single_writer_marker_unwritten`
//! set until it commits. When the store is dropped, the thread makes one last try with the
//! full busy timeout and stops. A server that stops before the marker commits (a crash, a
//! kill, or a write lock held past its last try) leaves no marker, and its next start trusts
//! the file as before: that case cannot be detected from the file.
//!
//! **Acknowledged.** [`single_writer_latch`] with the head seq as it is now replaces the
//! marker with an entry in the `audit_meta` row `single_writer_acknowledged` (a JSON array of
//! [`SingleWriterInfo`]): the marker's contents, the head acknowledged, and the time. The
//! next store that turns the latch on appends one record per entry
//! ([`ACKNOWLEDGE_TOOL`]) and removes the row, in one transaction, before it signs anything.
//! A marker that names a tenant's chain (ADR-0039 section 6) is acknowledged with the head
//! seq of that chain, its entry names the chain (`chain`), and its record goes in that chain.
//!
//! **Off.** A store without the latch ignores both rows: tools that read the file (verify,
//! export, backup) and tests that share it work as before.
//!
//! **Trust.** Anyone who can write the file can delete the marker (the next start is then
//! clean) or plant one (the next start is latched), as they can change rows. The marker keeps
//! a server honest about what it saw; it is not a defence against whoever owns the file.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use attenuo_core::{Decision, DecisionRecord, RecordKind, SingleWriterInfo, ToolCall};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::connection::{WriteGate, BUSY_TIMEOUT};
use crate::error::AuditError;

/// The `audit_meta` key of the marker.
pub const SINGLE_WRITER_MARKER_KEY: &str = "single_writer_latch";

/// The `audit_meta` key of the acknowledgements not yet written into the log.
pub const SINGLE_WRITER_ACK_KEY: &str = "single_writer_acknowledged";

/// The tool of the record a store appends for an acknowledgement (kind `admin`, server
/// `attenuo`, reason [`ACKNOWLEDGE_REASON`], with [`DecisionRecord::single_writer`]).
pub const ACKNOWLEDGE_TOOL: &str = "admin.audit.single_writer.acknowledge";

/// The `reason` of an acknowledgement record.
pub const ACKNOWLEDGE_REASON: &str = "single_writer_acknowledged";

/// The `originating_subject` of an acknowledgement record: the operator, through the CLI.
pub const ACKNOWLEDGE_SUBJECT: &str = "urn:attenuo:operator:cli";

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
    /// The tenant whose chain's head was found moved (ADR-0039 section 6); absent for the
    /// default chain, so a default chain's marker reads as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
}

fn meta(conn: &Connection, key: &str) -> Result<Option<String>, AuditError> {
    Ok(conn
        .query_row("SELECT value FROM audit_meta WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()?)
}

fn parse_marker(v: &str) -> Result<SingleWriterMarker, AuditError> {
    serde_json::from_str(v).map_err(|e| {
        AuditError::Storage(format!(
            "audit_meta `{SINGLE_WRITER_MARKER_KEY}` is not a single-writer latch marker \
             ({e}); the file was changed outside attenuo. Show and remove it with `attenuo \
             audit single-writer --acknowledge-unreadable`, with the server stopped"
        ))
    })
}

/// The marker of the file `conn` is open on, if any.
///
/// # Errors
///
/// [`AuditError::Storage`] when the row is there but is not a marker (the file was changed
/// outside attenuo): a store with the latch on then refuses to open, which keeps it closed.
pub(super) fn read(conn: &Connection) -> Result<Option<SingleWriterMarker>, AuditError> {
    meta(conn, SINGLE_WRITER_MARKER_KEY)?
        .map(|v| parse_marker(&v))
        .transpose()
}

/// The acknowledgements not yet written into the log.
///
/// # Errors
///
/// [`AuditError::Storage`] when the row is there but does not parse.
pub(super) fn read_acknowledgements(
    conn: &Connection,
) -> Result<Vec<SingleWriterInfo>, AuditError> {
    match meta(conn, SINGLE_WRITER_ACK_KEY)? {
        None => Ok(Vec::new()),
        Some(v) => serde_json::from_str(&v).map_err(|e| {
            AuditError::Storage(format!(
                "audit_meta `{SINGLE_WRITER_ACK_KEY}` is not a list of acknowledgements ({e}); \
                 the file was changed outside attenuo"
            ))
        }),
    }
}

/// Remove the acknowledgements row (in the transaction that appends their records).
pub(super) fn remove_acknowledgements(conn: &Connection) -> Result<(), AuditError> {
    conn.execute(
        "DELETE FROM audit_meta WHERE key = ?1",
        [SINGLE_WRITER_ACK_KEY],
    )?;
    Ok(())
}

/// Keep only `acks` in the acknowledgements row (in the transaction that appends the records
/// of the others).
pub(super) fn keep_acknowledgements(
    conn: &Connection,
    acks: &[SingleWriterInfo],
) -> Result<(), AuditError> {
    conn.execute(
        "UPDATE audit_meta SET value = ?2 WHERE key = ?1",
        rusqlite::params![SINGLE_WRITER_ACK_KEY, serde_json::to_string(acks)?],
    )?;
    Ok(())
}

/// The record that writes `info` into the log.
pub(super) fn acknowledgement_record(info: &SingleWriterInfo) -> DecisionRecord {
    let arguments = serde_json::to_value(info).unwrap_or(serde_json::Value::Null);
    let call = ToolCall::new("attenuo", ACKNOWLEDGE_TOOL, arguments);
    DecisionRecord {
        id: Uuid::new_v4(),
        at: time::OffsetDateTime::now_utc(),
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: ACKNOWLEDGE_REASON.to_string(),
        originating_subject: ACKNOWLEDGE_SUBJECT.to_string(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&serde_json::Value::Null),
        leases: Vec::new(),
        server: call.server.clone(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: Some(info.clone()),
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

/// Write `marker` into `file` in its own transaction, unless a marker is there already,
/// waiting at most `busy` for the file's write lock.
fn write(file: &Path, marker: &SingleWriterMarker, busy: Duration) -> Result<(), AuditError> {
    let conn = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(busy)?;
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

/// The busy timeout of each try but the last.
const TRY_BUSY: Duration = Duration::from_secs(1);
/// The first pause between tries; it doubles up to [`MAX_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(50);
const MAX_PAUSE: Duration = Duration::from_secs(5);
/// At most one error log per this long, after the first.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What the store keeps of the marker's thread.
#[derive(Debug, Default)]
pub(super) struct MarkerState {
    /// Set while a latch's marker is not yet in the file.
    pub(super) unwritten: Arc<AtomicBool>,
    /// Failed tries, for tests and the logs.
    pub(super) failed_tries: Arc<AtomicU64>,
}

/// The running thread: dropping `stop` (or sending on it) asks for the last try; `done`
/// hears when it has stopped.
#[derive(Debug)]
pub(super) struct MarkerThread {
    pub(super) stop: mpsc::Sender<()>,
    pub(super) done: mpsc::Receiver<()>,
}

/// Write `marker` into `file` on a thread of its own, trying until it commits or the store
/// asks it to stop (the caller may hold a transaction on the file). `None` when the thread
/// could not start: the caller makes its one last try itself.
pub(super) fn persist(
    file: PathBuf,
    marker: SingleWriterMarker,
    state: &MarkerState,
) -> Option<MarkerThread> {
    state.unwritten.store(true, Ordering::Release);
    let (stop, stop_rx) = mpsc::channel::<()>();
    let (done_tx, done) = mpsc::channel();
    let unwritten = Arc::clone(&state.unwritten);
    let failed = Arc::clone(&state.failed_tries);
    let spawned = std::thread::Builder::new()
        .name("attenuo-audit-latch".into())
        .spawn(move || {
            let mut pause = FIRST_PAUSE;
            let mut last = false;
            let mut logged: Option<Instant> = None;
            loop {
                let busy = if last { BUSY_TIMEOUT } else { TRY_BUSY };
                match write(&file, &marker, busy) {
                    Ok(()) => {
                        unwritten.store(false, Ordering::Release);
                        if logged.is_some() {
                            tracing::warn!(
                                "attenuo-audit: the single-writer latch marker is written now"
                            );
                        }
                        break;
                    }
                    Err(e) => {
                        let tries = failed.fetch_add(1, Ordering::AcqRel) + 1;
                        if last || logged.is_none_or(|t| t.elapsed() >= LOG_EVERY) {
                            logged = Some(Instant::now());
                            tracing::error!(
                                error = %e,
                                tries,
                                last_try = last,
                                "attenuo-audit: the single-writer latch is closed, but its \
                                 marker is not written to the audit database yet, so a restart \
                                 would not know of it (tried again until it is written). Do \
                                 not restart this server before every other writer is found \
                                 and stopped"
                            );
                        }
                        if last {
                            break;
                        }
                    }
                }
                match stop_rx.recv_timeout(pause) {
                    Err(mpsc::RecvTimeoutError::Timeout) => pause = (pause * 2).min(MAX_PAUSE),
                    // Asked to stop, or the store is gone: one last try.
                    _ => last = true,
                }
            }
            let _ = done_tx.send(());
        });
    match spawned {
        Ok(_) => Some(MarkerThread { stop, done }),
        Err(e) => {
            tracing::error!(
                error = %e,
                "attenuo-audit: the single-writer latch is closed, but the thread that writes \
                 its marker could not start; the store tries once more when it is dropped"
            );
            None
        }
    }
}

/// The one try a store makes itself when its marker thread could not start.
pub(super) fn last_try(file: &Path, marker: &SingleWriterMarker, state: &MarkerState) {
    match write(file, marker, BUSY_TIMEOUT) {
        Ok(()) => state.unwritten.store(false, Ordering::Release),
        Err(e) => tracing::error!(
            error = %e,
            "attenuo-audit: the single-writer latch marker could not be written to the audit \
             database, so the next start will not know of the latch. Do not start a server \
             before every other writer is found and stopped"
        ),
    }
}

/// How many rows after the marker's expected seq a report lists.
pub const FOREIGN_ROWS_SHOWN: usize = 100;

/// One row of the log after the marker's expected seq.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignRow {
    /// Its seq.
    pub seq: u64,
    /// Its entry hash.
    pub entry_hash: String,
    /// Its time, as stored.
    pub at: String,
    /// Its kind, as stored.
    pub kind: String,
    /// Its tool, as stored.
    pub tool: String,
    /// Its decision, as stored.
    pub decision: String,
}

/// What [`single_writer_latch`] found in the file, and what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleWriterReport {
    /// The database file, resolved.
    pub path: PathBuf,
    /// The marker, as it was when the command started.
    pub marker: Option<SingleWriterMarker>,
    /// The marker row's text when it does not parse.
    pub unreadable_marker: Option<String>,
    /// The head of the log now, `(seq, entry_hash)`.
    pub head: Option<(u64, String)>,
    /// Rows above the marker's expected seq: the other writer's records (and anything
    /// written after them).
    pub rows_after_expected: u64,
    /// The first [`FOREIGN_ROWS_SHOWN`] of them, in seq order.
    pub foreign_rows: Vec<ForeignRow>,
    /// Whether the row at the marker's expected seq still has the expected hash. `false` when
    /// the latch closed because the head moved back or its row was replaced.
    pub expected_row_intact: bool,
    /// Acknowledgements already made that no server has written into the log yet, this
    /// run's included.
    pub pending_acknowledgements: usize,
    /// What happened to the marker.
    pub outcome: Acknowledged,
}

/// What [`single_writer_latch`] is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleWriterAck {
    /// Show, change nothing.
    Show,
    /// Acknowledge the marker, accepting the log as it is up to this head seq, which must be
    /// the head seq now.
    Head(u64),
    /// As [`Head`](Self::Head), and accept a marker row that does not parse as one.
    HeadUnreadable(u64),
}

/// What [`single_writer_latch`] did with the marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acknowledged {
    /// No acknowledgement was asked for: the file was not changed.
    NotAsked,
    /// There was no marker: the file was not changed.
    NoMarker,
    /// The acknowledged head seq is not the head seq now: the file was not changed.
    WrongHead,
    /// The marker row does not parse, and the unreadable flag was not given: the file was not
    /// changed.
    UnreadableNotNamed,
    /// The marker is replaced by an acknowledgement, which the next server writes into the
    /// log before it signs anything.
    Acknowledged,
}

/// Keep `acks` as the acknowledgements not yet in the log, and remove the marker, in `tx`.
fn acknowledge(tx: &Connection, acks: &[SingleWriterInfo]) -> Result<(), AuditError> {
    tx.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![SINGLE_WRITER_ACK_KEY, serde_json::to_string(acks)?],
    )?;
    tx.execute(
        "DELETE FROM audit_meta WHERE key = ?1",
        [SINGLE_WRITER_MARKER_KEY],
    )?;
    Ok(())
}

/// Is there a regular file at `path`, and is it an attenuo database ([`check_attenuo`])? For an
/// offline command, before it takes the fence.
pub(super) fn check_file(path: &Path) -> Result<(), AuditError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => check_attenuo(path),
        Ok(_) => Err(AuditError::Storage(format!(
            "{} is not a regular file",
            path.display()
        ))),
        Err(e) => Err(AuditError::Storage(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

/// Is the file at `path` an attenuo database (it has the `audit` and `audit_meta` tables)?
/// Read through a read-only connection, before the fence's lock file is made.
fn check_attenuo(path: &Path) -> Result<(), AuditError> {
    super::fence::check_beside(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('audit', \
         'audit_meta')",
        [],
        |r| r.get(0),
    )?;
    if tables == 2 {
        Ok(())
    } else {
        Err(AuditError::Storage(format!(
            "{} is not an attenuo database (no audit log tables)",
            path.display()
        )))
    }
}

/// Show the single-writer latch marker of the database at `path`, with the server stopped,
/// and acknowledge it when asked with the head seq as it is now.
///
/// The command takes the server's writer fence (`<db>.lock`), so it refuses while a server
/// runs on the file. Acknowledging replaces the marker with an entry of the
/// `single_writer_acknowledged` row, in one transaction: the next server appends a record of
/// it to the log before it signs anything. Nothing else changes. An operator who acknowledges
/// says that the rows after the marker's expected seq have been looked at, and that the next
/// server may go on from the head as it is and sign those rows with its key.
///
/// # Errors
///
/// [`AuditError::Fenced`] when the server (or another holder) has the fence;
/// [`AuditError::Storage`] when the path cannot be read, is not a regular file or not an
/// attenuo database, or the acknowledgements row does not parse; [`AuditError::Database`]
/// when the file cannot be read or written.
pub fn single_writer_latch(
    path: &Path,
    ask: SingleWriterAck,
) -> Result<SingleWriterReport, AuditError> {
    let path = super::fence::resolve(path);
    check_file(&path)?;
    let _fence = super::WriterFence::acquire(&path)?;
    let mut conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // A file that may hold records of a format this build does not read is neither read
    // nor written here, as at every other open.
    super::migrations::check_reader_version(&tx, super::reader_of(&tx))?;
    let raw = meta(&tx, SINGLE_WRITER_MARKER_KEY)?;
    let (marker, unreadable_marker) = match raw.as_deref().map(parse_marker) {
        None => (None, None),
        Some(Ok(m)) => (Some(m), None),
        Some(Err(_)) => (None, raw.clone()),
    };
    // A latch found on a tenant's chain (ADR-0039 section 6): its rows, its head and the
    // record of its acknowledgement are that chain's.
    if let Some((m, chain)) = marker.as_ref().and_then(|m| Some((m, m.chain.clone()?))) {
        let head: Option<(u64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = ?1 \
                 ORDER BY seq DESC LIMIT 1",
                [chain.as_str()],
                |r| Ok((u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0), r.get(1)?)),
            )
            .optional()?;
        let from = i64::try_from(m.expected_seq).unwrap_or(i64::MAX);
        let after: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tenant_audit WHERE tenant = ?1 AND seq > ?2",
            params![chain.as_str(), from],
            |r| r.get(0),
        )?;
        let foreign_rows = {
            let mut stmt = tx.prepare(
                "SELECT seq, entry_hash, at, kind, tool, decision FROM tenant_audit \
                 WHERE tenant = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            )?;
            let limit = i64::try_from(FOREIGN_ROWS_SHOWN).unwrap_or(i64::MAX);
            let rows = stmt
                .query_map(params![chain.as_str(), from, limit], |r| {
                    Ok(ForeignRow {
                        seq: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                        entry_hash: r.get(1)?,
                        at: r.get(2)?,
                        kind: r.get(3)?,
                        tool: r.get(4)?,
                        decision: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        let intact = m.expected_seq == 0
            || tx
                .query_row(
                    "SELECT entry_hash FROM tenant_audit WHERE tenant = ?1 AND seq = ?2",
                    params![chain.as_str(), from],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .as_deref()
                == Some(m.expected_hash.as_str());
        let mut acks = read_acknowledgements(&tx)?;
        let head_seq = head.as_ref().map_or(0, |h| h.0);
        let outcome = match ask {
            SingleWriterAck::Show => Acknowledged::NotAsked,
            SingleWriterAck::Head(h) | SingleWriterAck::HeadUnreadable(h) if h != head_seq => {
                Acknowledged::WrongHead
            }
            SingleWriterAck::Head(_) | SingleWriterAck::HeadUnreadable(_) => {
                acks.push(SingleWriterInfo {
                    expected_seq: Some(m.expected_seq),
                    expected_hash: Some(m.expected_hash.clone()),
                    found_seq: Some(m.found_seq),
                    found_hash: Some(m.found_hash.clone()),
                    latched_at: Some(m.at.clone()),
                    unreadable_marker_sha256: None,
                    head_seq,
                    head_hash: head.as_ref().map(|h| h.1.clone()).unwrap_or_default(),
                    acknowledged_at: super::fmt_time(time::OffsetDateTime::now_utc())?,
                    chain: Some(chain.clone()),
                });
                acknowledge(&tx, &acks)?;
                Acknowledged::Acknowledged
            }
        };
        tx.commit()?;
        return Ok(SingleWriterReport {
            path,
            marker,
            unreadable_marker,
            head,
            rows_after_expected: u64::try_from(after).unwrap_or(0),
            foreign_rows,
            expected_row_intact: intact,
            pending_acknowledgements: acks.len(),
            outcome,
        });
    }
    let head = super::log::head_link(&tx).ok().filter(|(seq, _)| *seq > 0);
    let mut acks = read_acknowledgements(&tx)?;
    let (rows_after_expected, foreign_rows, expected_row_intact) = match &marker {
        Some(m) => {
            let from = i64::try_from(m.expected_seq).unwrap_or(i64::MAX);
            let after: i64 =
                tx.query_row("SELECT COUNT(*) FROM audit WHERE seq > ?1", [from], |r| {
                    r.get(0)
                })?;
            let rows = {
                let mut stmt = tx.prepare(
                    "SELECT seq, entry_hash, at, kind, tool, decision FROM audit WHERE seq > ?1 \
                     ORDER BY seq LIMIT ?2",
                )?;
                let limit = i64::try_from(FOREIGN_ROWS_SHOWN).unwrap_or(i64::MAX);
                let rows = stmt
                    .query_map(params![from, limit], |r| {
                        Ok(ForeignRow {
                            seq: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                            entry_hash: r.get(1)?,
                            at: r.get(2)?,
                            kind: r.get(3)?,
                            tool: r.get(4)?,
                            decision: r.get(5)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            let hash: Option<String> = tx
                .query_row("SELECT entry_hash FROM audit WHERE seq = ?1", [from], |r| {
                    r.get(0)
                })
                .optional()?;
            (
                u64::try_from(after).unwrap_or(0),
                rows,
                hash.as_deref() == Some(m.expected_hash.as_str()),
            )
        }
        None => (0, Vec::new(), false),
    };
    let head_seq = head.as_ref().map_or(0, |h| h.0);
    let outcome = match ask {
        SingleWriterAck::Show => Acknowledged::NotAsked,
        SingleWriterAck::Head(_) | SingleWriterAck::HeadUnreadable(_) if raw.is_none() => {
            Acknowledged::NoMarker
        }
        SingleWriterAck::Head(_) if unreadable_marker.is_some() => Acknowledged::UnreadableNotNamed,
        SingleWriterAck::Head(h) | SingleWriterAck::HeadUnreadable(h) if h != head_seq => {
            Acknowledged::WrongHead
        }
        SingleWriterAck::Head(_) | SingleWriterAck::HeadUnreadable(_) => {
            let info = SingleWriterInfo {
                expected_seq: marker.as_ref().map(|m| m.expected_seq),
                expected_hash: marker.as_ref().map(|m| m.expected_hash.clone()),
                found_seq: marker.as_ref().map(|m| m.found_seq),
                found_hash: marker.as_ref().map(|m| m.found_hash.clone()),
                latched_at: marker.as_ref().map(|m| m.at.clone()),
                unreadable_marker_sha256: unreadable_marker
                    .as_ref()
                    .map(|v| attenuo_core::digest::sha256_bytes(v.as_bytes())),
                head_seq,
                head_hash: head.as_ref().map(|h| h.1.clone()).unwrap_or_default(),
                acknowledged_at: super::fmt_time(time::OffsetDateTime::now_utc())?,
                chain: None,
            };
            acks.push(info);
            acknowledge(&tx, &acks)?;
            Acknowledged::Acknowledged
        }
    };
    tx.commit()?;
    Ok(SingleWriterReport {
        path,
        marker,
        unreadable_marker,
        head,
        rows_after_expected,
        foreign_rows,
        expected_row_intact,
        pending_acknowledgements: acks.len(),
        outcome,
    })
}
