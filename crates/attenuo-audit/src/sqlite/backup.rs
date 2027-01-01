//! A consistent copy of the database file while the server runs (`attenuo audit backup`).
//!
//! The server keeps the audit log, the lease registry, the run-limit counters, the approvals,
//! the single-use credential markers and the notice outbox in one SQLite file in WAL mode. A
//! plain copy of that file while the server writes is not safe: the newest commits are in the
//! `-wal` file, and a copy of the three files taken at slightly different moments can be torn.
//! [`backup`] takes the copy through SQLite itself, as a reader, so the server keeps running:
//!
//! 1. Refuse when `out` is one of the database's own files (the file itself, its `-wal`,
//!    `-shm` or `-journal`, the writer's `.lock`), in any spelling of its directory, when
//!    `out` exists, or when its directory does not. Remove partial files that an earlier
//!    backup to the same name left behind when its process died.
//! 2. Open the database read-write without creating it, with `query_only` on and SQLite's
//!    checkpoint on close turned off, so this connection writes nothing to the file or its
//!    WAL. It takes no lock the server waits for: in WAL mode a reader never blocks the
//!    writer. Refuse a file that is not at [`SCHEMA_VERSION`] (a newer attenuo wrote it, or
//!    this one has not migrated it yet) or that is not an attenuo audit file.
//! 3. Open one read transaction, read the schema version, the entry count and the head in it,
//!    and copy every page into a new file next to `out` with SQLite's online backup API, in
//!    one step inside that same transaction. The copy is that snapshot, whatever the server
//!    commits meanwhile. Nothing else runs inside the transaction, so it is as short as the
//!    page copy.
//! 4. Switch the copy out of WAL mode (`journal_mode=DELETE`), so it is one self-contained
//!    file; the server switches it back when it opens it. Run `PRAGMA integrity_check` on it,
//!    check that its schema version, entry count and head are those of step 3, and record its
//!    state (the same record `audit compact` makes: the chain walk, the anchors, a SHA-256 of
//!    every row of every table). Check that every stored checkpoint and prune anchor fits
//!    the entries without keys (seq at or below the head, `head_hash` equal to the entry
//!    hash at that seq, the anchor rules after a prune); signatures are checked only by
//!    `audit verify`, which has the keys. Check that every run's span count
//!    (`run_span_counts`) equals the rows of its span index.
//! 5. Mark the copy as a backup ([`restored`](super::restored)), so that the first server on it
//!    knows that it is a restored one. This is the one row in which the copy differs from the
//!    snapshot; the record of step 4 is from before it.
//! 6. Flush the copy to disk, give it mode 0600 (it holds what the database holds), and put it
//!    at `out` without replacing anything there.
//!
//! The read transaction keeps the server's WAL checkpoints from passing it, so the `-wal`
//! file grows while the pages are copied. Under heavy load the WAL can reach the writer's
//! backstop ([`WAL_WRITER_BACKSTOP_FRAMES`](super::WAL_WRITER_BACKSTOP_FRAMES)), and then each
//! audit commit waits for this reader (up to the busy timeout) until the copy ends. See
//! `docs/guides/backup-restore.md` for what was measured.

use std::path::{Path, PathBuf};

use super::span_counts::SpanCountMismatch;
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::compact::state;
use super::migrations::{check_entry_hash, check_reader_version, user_version, SCHEMA_VERSION};
use super::CompactError;
use super::CompactState;
use crate::error::AuditError;

/// How long [`backup`] waits for SQLite by default when another connection holds a lock it
/// needs (only while the WAL index is being rebuilt; readers never wait for the writer).
pub const BACKUP_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// What [`backup`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupReport {
    /// The database that was copied, symbolic links resolved.
    pub source: PathBuf,
    /// The copy.
    pub out: PathBuf,
    /// Size of the copy in bytes.
    pub bytes: u64,
    /// SHA-256 (hex) of the copy's bytes, for the record of where it is kept.
    pub sha256: String,
    /// The newest signed checkpoint in the copy, if any that reads: `(seq, head_hash)`. Compare it with
    /// the checkpoints shipped off the host.
    pub newest_checkpoint: Option<(u64, String)>,
    /// The state of the copy, from before it was marked as one: the snapshot of the source
    /// taken in one read transaction.
    pub state: CompactState,
    /// Stored checkpoints and anchors, of every chain, that do not fit the entries, checked
    /// without keys (see the module documentation). Empty when they all fit.
    pub checkpoint_problems: Vec<String>,
    /// The runs whose span count (`run_span_counts`) differs from the rows of their span index
    /// in the copy. Empty when they all agree. A server that opens the copy recounts them.
    pub span_count_problems: Vec<SpanCountMismatch>,
    /// Partial files of earlier backups to the same name whose process had died, removed
    /// before this one started.
    pub removed_partials: Vec<PathBuf>,
}

impl BackupReport {
    /// Every hash chain of the copy verifies, their checkpoints and anchors fit their entries,
    /// and every run's span count fits its span index. This says nothing about the signatures: run
    /// `audit verify` for those.
    #[must_use]
    pub fn consistent(&self) -> bool {
        self.state.chain.ok
            && self.state.tenant_chains.iter().all(|c| c.chain.ok)
            && self.checkpoint_problems.is_empty()
            && self.span_count_problems.is_empty()
    }
}

/// Why [`backup`] stopped. For [`BackupError::Refused`] and [`BackupError::Mismatch`], and
/// for [`BackupError::Failed`] before the copy is placed, nothing is left at `out`. A failure
/// after the copy is placed at `out` (reading it back for its digest, or flushing its
/// directory) is [`BackupError::Failed`] and leaves the complete copy there; its message says
/// so.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A check before the copy refused.
    #[error("{detail}")]
    Refused {
        /// A stable code: `same_file`, `out_exists`, `no_directory`, `not_attenuo` or
        /// `schema_version`.
        code: &'static str,
        /// For people.
        detail: String,
    },
    /// The copy's schema version, entry count or head differs from the snapshot's, or it fails
    /// `PRAGMA integrity_check`. It was deleted.
    #[error("the copy does not match the database: {}", mismatches.join("; "))]
    Mismatch {
        /// What differs, one item each.
        mismatches: Vec<String>,
    },
    /// Anything else: the file cannot be opened or read, the copy cannot be written.
    #[error(transparent)]
    Failed(#[from] AuditError),
}

impl From<rusqlite::Error> for BackupError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Failed(AuditError::from(e))
    }
}

impl From<CompactError> for BackupError {
    fn from(e: CompactError) -> Self {
        match e {
            CompactError::Refused { detail, .. } => Self::Mismatch {
                mismatches: vec![detail],
            },
            CompactError::Failed(e) => Self::Failed(e),
            other => Self::Failed(AuditError::Storage(other.to_string())),
        }
    }
}

fn refuse(code: &'static str, detail: impl Into<String>) -> BackupError {
    BackupError::Refused {
        code,
        detail: detail.into(),
    }
}

fn io_err(what: &str, path: &Path, e: &std::io::Error) -> BackupError {
    BackupError::Failed(AuditError::Storage(format!(
        "{what} {}: {e}",
        path.display()
    )))
}

/// Copy the database at `source` to the new file `out` (see the module documentation for the
/// steps). The server may be running.
///
/// # Errors
///
/// [`BackupError::Refused`] when a check before the copy fails, [`BackupError::Mismatch`] when
/// the copy does not match the snapshot it was taken from, and [`BackupError::Failed`] when a
/// file cannot be opened, read or written. Nothing is left at `out` on an error, except a
/// failure after the copy was placed (see [`BackupError`]). A backup killed part way leaves a
/// partial file `.<name>.partial-<pid>` next to `out`; the next backup to the same name
/// removes it once that process is gone.
pub fn backup(source: &Path, out: &Path) -> Result<BackupReport, BackupError> {
    backup_with_timeout(source, out, BACKUP_BUSY_TIMEOUT)
}

/// [`backup`] with a busy timeout of your own.
///
/// # Errors
///
/// As [`backup`].
pub fn backup_with_timeout(
    source: &Path,
    out: &Path,
    busy_timeout: Duration,
) -> Result<BackupReport, BackupError> {
    let source = super::fence::resolve(source);
    match std::fs::metadata(&source) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(
                AuditError::Storage(format!("{} is not a regular file", source.display())).into(),
            )
        }
        Err(e) => return Err(io_err("cannot read", &source, &e)),
    }
    let out = super::fence::resolve(out);
    if let Some(what) = database_file(&source, &out) {
        return Err(refuse(
            "same_file",
            format!(
                "{} is {what} of the database {}; a backup never writes there",
                out.display(),
                source.display()
            ),
        ));
    }
    if out.symlink_metadata().is_ok() {
        return Err(refuse(
            "out_exists",
            format!("{} exists; a backup never replaces a file", out.display()),
        ));
    }
    let dir = match out.parent() {
        Some(d) if d.is_dir() => d.to_path_buf(),
        _ => {
            return Err(refuse(
                "no_directory",
                format!("the directory of {} does not exist", out.display()),
            ))
        }
    };
    super::fence::check_beside(&source)?;
    let src = Connection::open_with_flags(
        &source,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    src.busy_timeout(busy_timeout)?;
    // A reader only: no write, and no checkpoint of the server's WAL when this closes.
    src.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    src.pragma_update(None, "query_only", true)?;

    let found = user_version(&src)?;
    if found != SCHEMA_VERSION {
        return Err(refuse(
            "schema_version",
            if found > SCHEMA_VERSION {
                format!(
                    "the file is at schema version {found}, written by a newer attenuo; this \
                     one reads version {SCHEMA_VERSION}. Back it up with the attenuo version \
                     the server runs"
                )
            } else {
                format!(
                    "the file is at schema version {found}; this attenuo reads version \
                     {SCHEMA_VERSION}. Back it up with the attenuo version the server runs"
                )
            },
        ));
    }
    check_entry_hash(&src, false).map_err(|e| refuse("not_attenuo", e.to_string()))?;
    check_reader_version(&src, crate::log::reader_for(&source.to_string_lossy()))
        .map_err(|e| refuse("schema_version", e.to_string()))?;

    let name = out
        .file_name()
        .map_or_else(|| "backup".into(), |n| n.to_string_lossy().into_owned());
    let removed_partials = remove_stale_partials(&dir, &name);
    let tmp = dir.join(format!(".{name}.partial-{}", std::process::id()));
    let result = copy_and_check(&src, &tmp);
    drop(src);
    let (before, newest_checkpoint, checkpoint_problems, span_count_problems) = match result {
        Ok(v) => v,
        Err(e) => {
            remove_partial(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = finish(&tmp, &out, &dir) {
        remove_partial(&tmp);
        return Err(e);
    }
    let (bytes, sha256) = digest_file(&out).map_err(|e| placed(&out, &e))?;
    Ok(BackupReport {
        source,
        out,
        bytes,
        sha256,
        newest_checkpoint,
        state: before,
        checkpoint_problems,
        span_count_problems,
        removed_partials,
    })
}

/// Steps 3 to 5: the snapshot's record, the copy into `tmp`, the checks on it and its mark.
type Checked = (
    CompactState,
    Option<(u64, String)>,
    Vec<String>,
    Vec<SpanCountMismatch>,
);

fn copy_and_check(src: &Connection, tmp: &Path) -> Result<Checked, BackupError> {
    create_private(tmp)?;
    let mut dst = Connection::open_with_flags(
        tmp,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    // One read transaction, kept as short as possible: it holds back the server's WAL
    // checkpoints. Inside it, only the head and the entry count are read and the pages are
    // copied; the backup step reuses a read transaction already open on its source
    // connection, so both see the same snapshot. The full record (every row of every table,
    // the chain walk) is made on the copy afterwards, outside the transaction.
    // The time of the mark: what happens from here on may be missing from the copy.
    let taken_at = time::OffsetDateTime::now_utc();
    src.execute_batch("BEGIN DEFERRED")?;
    let snapshot = (|| -> Result<Marker, BackupError> {
        #[allow(unused_mut)]
        let mut marker = marker(src)?;
        #[cfg(test)]
        hooks::between(&mut marker);
        let copy = Backup::new(src, &mut dst)?;
        match copy.step(-1)? {
            StepResult::Done => {}
            other => {
                return Err(AuditError::Storage(format!(
                    "the online backup did not finish in one step ({other:?})"
                ))
                .into())
            }
        }
        Ok(marker)
    })();
    let end = src.execute_batch("COMMIT");
    let seen = snapshot?;
    end?;

    let mode: String = dst.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(BackupError::Mismatch {
            mismatches: vec![format!(
                "the copy stays in journal mode `{mode}`, not `delete`"
            )],
        });
    }
    let mut mismatches = Vec::new();
    let check: Vec<String> = dst
        .prepare("PRAGMA integrity_check(20)")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if check != ["ok"] {
        mismatches.push(format!(
            "PRAGMA integrity_check on the copy did not answer ok: {}",
            check.join(" | ")
        ));
    }
    let mut copied = marker(&dst)?;
    copied.journal_mode.clone_from(&seen.journal_mode);
    if copied != seen {
        mismatches.push(format!(
            "the snapshot had {seen:?} and the copy has {copied:?} (schema version, entries, head)"
        ));
    }
    // Before the walk below, which can fail on a damaged copy and hide what is wrong with it.
    if !mismatches.is_empty() {
        return Err(BackupError::Mismatch { mismatches });
    }
    // The full record (the chain walk, a digest of every table) is made on the copy. The
    // copy is in rollback-journal mode on purpose; report the source's mode.
    let mut before = state(&dst)?;
    before.journal_mode.clone_from(&seen.journal_mode);
    let problems = checkpoint_problems(&dst)?;
    let span_counts: Vec<SpanCountMismatch> = super::span_counts::mismatches(&dst, None)?
        .into_iter()
        .map(|(_, m)| m)
        .collect();
    // One that does not read is among the problems.
    let newest = dst
        .prepare("SELECT seq, head_hash FROM checkpoints ORDER BY seq DESC LIMIT 1")?
        .query_map([], |r| Ok(checkpoint_at(r)))?
        .next()
        .transpose()?
        .and_then(Result::ok);
    // Last: the record above is the snapshot's, and the mark is the copy's alone.
    let head = before.head_seq.zip(before.head_hash.as_deref());
    super::restored::mark_copy(&dst, head, taken_at)?;
    dst.close().map_err(|(_, e)| BackupError::from(e))?;
    Ok((
        before,
        newest.map(|(s, h)| (u64::try_from(s).unwrap_or(0), h)),
        problems,
        span_counts,
    ))
}

/// What `out` is among the database's own files, if it is one: the file itself, the files
/// SQLite keeps next to it (`-wal`, `-shm`, `-journal`) or the writer's `.lock`. The
/// directories are compared as found on disk (the same directory under another spelling, a
/// symbolic link or a bind mount), and the names without regard to ASCII case, so a
/// case-insensitive file system is covered too. `out` does not exist yet when this matters,
/// so a hard link to one of them is refused as `out_exists`.
fn database_file(source: &Path, out: &Path) -> Option<&'static str> {
    let (Some(sdir), Some(sname)) = (source.parent(), source.file_name()) else {
        return None;
    };
    let (Some(odir), Some(oname)) = (out.parent(), out.file_name()) else {
        return None;
    };
    if !same_dir(sdir, odir) {
        return None;
    }
    let (sname, oname) = (sname.to_string_lossy(), oname.to_string_lossy());
    [
        ("", "the file"),
        ("-wal", "the write-ahead log"),
        ("-shm", "the shared-memory index"),
        ("-journal", "the rollback journal"),
        (".lock", "the writer's lock file"),
    ]
    .into_iter()
    .find(|(suffix, _)| oname.eq_ignore_ascii_case(&format!("{sname}{suffix}")))
    .map(|(_, what)| what)
}

fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    false
}

/// Remove `.<name>.partial-<pid>` (and its `-journal`, `-wal`, `-shm`) in `dir` for every
/// `pid` that is not this process and no longer runs. Where it cannot be told whether a
/// process runs (not Linux), nothing is removed.
fn remove_stale_partials(dir: &Path, name: &str) -> Vec<PathBuf> {
    let prefix = format!(".{name}.partial-");
    let own = std::process::id();
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return removed;
    };
    for entry in entries.flatten() {
        let file = entry.file_name();
        let Some(rest) = file.to_str().and_then(|f| f.strip_prefix(&prefix)) else {
            continue;
        };
        let digits = rest.split('-').next().unwrap_or_default();
        let Ok(pid) = digits.parse::<u32>() else {
            continue;
        };
        let suffix = &rest[digits.len()..];
        if !["", "-journal", "-wal", "-shm"].contains(&suffix) || pid == own || runs(pid) {
            continue;
        }
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_file()) && std::fs::remove_file(&path).is_ok() {
            removed.push(path);
        }
    }
    removed.sort();
    removed
}

fn runs(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/proc").join(pid.to_string()).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

/// The tables one chain's entries, checkpoints and anchors are in, and the rows of it in them.
struct ChainRows<'a> {
    conn: &'a Connection,
    audit: &'static str,
    checkpoints: &'static str,
    anchors: &'static str,
    /// The name the chain is kept under; `None` for the default chain, whose tables hold no
    /// other.
    tenant: Option<&'a str>,
    /// The hash a checkpoint of the empty chain (seq 0) names.
    genesis: String,
}

impl ChainRows<'_> {
    /// The condition that keeps a statement to this chain: `?1` is the tenant.
    fn own(&self) -> &'static str {
        if self.tenant.is_some() {
            "tenant = ?1"
        } else {
            // The default chain's tables have no such column; `?1` is bound to NULL.
            "?1 IS NULL"
        }
    }

    fn text_at(&self, column: &str, table: &str, seq: i64) -> rusqlite::Result<Option<String>> {
        self.conn
            .prepare_cached(&format!(
                "SELECT {column} FROM {table} WHERE {} AND seq = ?2",
                self.own()
            ))?
            .query_row(rusqlite::params![self.tenant, seq], |r| r.get(0))
            .optional()
    }

    fn entry_hash(&self, seq: i64) -> rusqlite::Result<Option<String>> {
        self.text_at("entry_hash", self.audit, seq)
    }

    fn head(&self) -> rusqlite::Result<i64> {
        self.conn
            .prepare_cached(&format!(
                "SELECT COALESCE(MAX(seq), 0) FROM {} WHERE {}",
                self.audit,
                self.own()
            ))?
            .query_row([self.tenant], |r| r.get(0))
    }
}

/// The checkpoints and anchors of every chain of `conn` against its entries, without keys: what
/// `audit verify` would report about them, other than the signatures. One line per problem,
/// which names the chain when it is not the default one.
fn checkpoint_problems(conn: &Connection) -> Result<Vec<String>, BackupError> {
    let mut problems = chain_problems(&ChainRows {
        conn,
        audit: "audit",
        checkpoints: "checkpoints",
        anchors: "audit_anchors",
        tenant: None,
        genesis: crate::log::GENESIS_HASH.to_string(),
    })?;
    // `None` for a name that is no text.
    let names: Vec<Option<String>> = conn
        .prepare(
            "SELECT tenant FROM tenant_checkpoints UNION SELECT tenant FROM tenant_audit_anchors \
             ORDER BY 1",
        )?
        .query_map([], |r| Ok(r.get_ref(0)?.as_str().ok().map(str::to_owned)))?
        .collect::<Result<_, _>>()?;
    for name in names {
        let Some(name) = name else {
            problems.push("a stored checkpoint or anchor of a tenant names no chain".into());
            continue;
        };
        let whose = super::compact::chain_name(&name);
        let Ok(tenant) = crate::chains::stored_chain_tenant(&name) else {
            problems.push(format!("{whose}: no chain is kept under this name"));
            continue;
        };
        let found = chain_problems(&ChainRows {
            conn,
            audit: "tenant_audit",
            checkpoints: "tenant_checkpoints",
            anchors: "tenant_audit_anchors",
            tenant: Some(&name),
            genesis: super::tenant_chain::stored_chain(conn, &tenant)?.genesis_hash(),
        })?;
        problems.extend(found.into_iter().map(|p| format!("{whose}: {p}")));
    }
    Ok(problems)
}

/// Whether `e` says that a stored value does not read as its column's type, rather than that
/// the file could not be read.
pub(super) fn wrong_type(e: &rusqlite::Error) -> bool {
    use rusqlite::Error::{
        FromSqlConversionFailure, IntegralValueOutOfRange, InvalidColumnType, Utf8Error,
    };
    matches!(
        e,
        FromSqlConversionFailure(..)
            | IntegralValueOutOfRange(..)
            | InvalidColumnType(..)
            | Utf8Error(..)
    )
}

/// The `(seq, head_hash)` of a checkpoint's row, or what does not read in it.
fn checkpoint_at(row: &rusqlite::Row<'_>) -> Result<(i64, String), String> {
    let seq = row
        .get::<_, i64>(0)
        .map_err(|_| "the seq of a stored checkpoint is no number".to_owned())?;
    let hash = row
        .get(1)
        .map_err(|_| format!("the hash of the stored checkpoint at seq {seq} is no text"))?;
    Ok((seq, hash))
}

/// [`checkpoint_problems`] of one chain. A value of another type than its column's is a problem
/// of the damaged file, not a failure: the copy is kept to show it. (The walk of the chains,
/// which [`compact`](super::compact()) shares, still fails on such a value in an anchor it
/// starts from.)
fn chain_problems(rows: &ChainRows<'_>) -> Result<Vec<String>, BackupError> {
    let mut problems = Vec::new();
    match find_problems(rows, &mut problems) {
        Err(e) if wrong_type(&e) => {
            problems.push(format!("a stored checkpoint or anchor does not read: {e}"));
        }
        other => other?,
    }
    Ok(problems)
}

fn find_problems(rows: &ChainRows<'_>, problems: &mut Vec<String>) -> rusqlite::Result<()> {
    let head = rows.head()?;

    type AnchorRow = (i64, String, i64, String, Option<i64>);
    let anchors: Vec<AnchorRow> = rows
        .conn
        .prepare(&format!(
            "SELECT through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq \
             FROM {} WHERE {} ORDER BY through_seq",
            rows.anchors,
            rows.own()
        ))?
        .query_map([rows.tenant], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut previous = None;
    for (through, _, prune_seq, _, prev) in &anchors {
        if *prev != previous {
            problems.push(format!(
                "the anchor through seq {through} names previous_through_seq {prev:?}, but the \
                 anchor before it is through {previous:?}"
            ));
        }
        if prune_seq <= through {
            problems.push(format!(
                "the anchor through seq {through} has its prune record at seq {prune_seq}, not \
                 after it"
            ));
        }
        previous = Some(*through);
    }
    let floor = anchors.last().map_or(0, |a| a.0);
    if let Some((through, through_hash, prune_seq, prune_hash, _)) = anchors.last() {
        if *prune_seq > head {
            problems.push(format!(
                "the newest anchor's prune record is at seq {prune_seq}, past the head {head}"
            ));
        } else if rows.entry_hash(*prune_seq)?.as_ref() != Some(prune_hash) {
            problems.push(format!(
                "the newest anchor's prune record at seq {prune_seq} is not the entry the \
                 anchor names"
            ));
        }
        match rows.text_at("head_hash", rows.checkpoints, *through) {
            // Named with the checkpoints below, which start at this one.
            Err(e) if wrong_type(&e) => {}
            Err(e) => return Err(e),
            Ok(None) => problems.push(format!(
                "no stored checkpoint at the newest anchor's through_seq {through}"
            )),
            Ok(Some(h)) if &h != through_hash => problems.push(format!(
                "the checkpoint at seq {through} names another hash than the anchor through it"
            )),
            Ok(Some(_)) => {}
        }
    }

    let checkpoints: Vec<Result<(i64, String), String>> = rows
        .conn
        .prepare(&format!(
            "SELECT seq, head_hash FROM {} WHERE {} AND seq >= ?2 ORDER BY seq",
            rows.checkpoints,
            rows.own()
        ))?
        .query_map(rusqlite::params![rows.tenant, floor], |r| {
            Ok(checkpoint_at(r))
        })?
        .collect::<Result<_, _>>()?;
    for checkpoint in checkpoints {
        let (seq, hash) = match checkpoint {
            Ok(c) => c,
            Err(problem) => {
                problems.push(problem);
                continue;
            }
        };
        if !anchors.is_empty() && seq == floor {
            continue; // checked with the anchor above
        }
        if seq > head {
            problems.push(format!(
                "a stored checkpoint at seq {seq} is past the head {head} (the log is shorter \
                 than what was signed)"
            ));
            continue;
        }
        let actual = if seq == 0 {
            Some(rows.genesis.clone())
        } else {
            rows.entry_hash(seq)?
        };
        match actual {
            Some(h) if h == hash => {}
            Some(_) => problems.push(format!(
                "the stored checkpoint at seq {seq} names another hash than the entry at that seq"
            )),
            None => problems.push(format!(
                "a stored checkpoint at seq {seq} has no entry at that seq"
            )),
        }
    }
    Ok(())
}

/// An error after the copy was placed at `out`: the copy is complete and stays there.
fn placed(out: &Path, e: &BackupError) -> BackupError {
    BackupError::Failed(AuditError::Storage(format!(
        "the copy was written to {} and is complete, but {e}",
        out.display()
    )))
}

/// What is read inside the source's read transaction and compared with the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Marker {
    schema_version: u32,
    entries: i64,
    head: Option<(i64, String)>,
    journal_mode: String,
}

fn marker(conn: &Connection) -> Result<Marker, BackupError> {
    let head: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    Ok(Marker {
        schema_version: user_version(conn)?,
        entries: conn.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))?,
        head,
        journal_mode: journal_mode.to_ascii_lowercase(),
    })
}

/// A new, empty file only the owner can read.
fn create_private(path: &Path) -> Result<(), BackupError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
        .map(drop)
        .map_err(|e| io_err("cannot create", path, &e))
}

/// Step 5: flush `tmp`, put it at `out` without replacing anything, flush the directory.
fn finish(tmp: &Path, out: &Path, dir: &Path) -> Result<(), BackupError> {
    std::fs::File::open(tmp)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("cannot flush", tmp, &e))?;
    match crate::fsutil::place_no_replace(tmp, out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(refuse(
                "out_exists",
                format!(
                    "{} appeared during the backup; it was left alone",
                    out.display()
                ),
            ))
        }
        Err(e) => return Err(io_err("cannot place the backup at", out, &e)),
    }
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| placed(out, &io_err("its directory could not be flushed:", dir, &e)))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn remove_partial(tmp: &Path) {
    let _ = std::fs::remove_file(tmp);
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = tmp.as_os_str().to_owned();
        name.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}

fn digest_file(path: &Path) -> Result<(u64, String), BackupError> {
    let mut f = std::fs::File::open(path).map_err(|e| io_err("cannot read", path, &e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n =
            std::io::Read::read(&mut f, &mut buf).map_err(|e| io_err("cannot read", path, &e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        bytes += n as u64;
    }
    Ok((bytes, hex::encode(h.finalize())))
}

/// A test hook run inside the source's read transaction, after the snapshot's marker is read
/// and before the pages are copied.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::RefCell;

    use super::Marker;

    /// What the hook may do to the marker: only the entry count, for a test of the compare.
    pub(in crate::sqlite) struct Seen<'a>(&'a mut Marker);

    impl Seen<'_> {
        pub(in crate::sqlite) fn add_entries(&mut self, n: i64) {
            self.0.entries += n;
        }
    }

    type Hook = Box<dyn FnMut(&mut Seen<'_>)>;

    thread_local! {
        static BETWEEN: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` in the next backups on this thread, until [`clear`].
    pub(in crate::sqlite) fn set(hook: impl FnMut(&mut Seen<'_>) + 'static) {
        BETWEEN.with(|b| *b.borrow_mut() = Some(Box::new(hook)));
    }

    pub(in crate::sqlite) fn clear() {
        BETWEEN.with(|b| *b.borrow_mut() = None);
    }

    pub(super) fn between(marker: &mut Marker) {
        BETWEEN.with(|b| {
            if let Some(h) = b.borrow_mut().as_mut() {
                h(&mut Seen(marker));
            }
        });
    }
}
