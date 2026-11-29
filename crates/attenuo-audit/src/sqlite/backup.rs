//! A consistent copy of the database file while the server runs (`attenuo audit backup`).
//!
//! The server keeps the audit log, the lease registry, the run-limit counters, the approvals,
//! the single-use credential markers and the notice outbox in one SQLite file in WAL mode. A
//! plain copy of that file while the server writes is not safe: the newest commits are in the
//! `-wal` file, and a copy of the three files taken at slightly different moments can be torn.
//! [`backup`] takes the copy through SQLite itself, as a reader, so the server keeps running:
//!
//! 1. Refuse when `out` exists, or its directory does not.
//! 2. Open the database read-write without creating it, with `query_only` on and SQLite's
//!    checkpoint on close turned off, so this connection writes nothing to the file or its
//!    WAL. It takes no lock the server waits for: in WAL mode a reader never blocks the
//!    writer. Refuse a file that is not at [`SCHEMA_VERSION`] (a newer attenuo wrote it, or
//!    this one has not migrated it yet) or that is not an attenuo audit file.
//! 3. Open one read transaction, record the state of the file in it (the same record `audit
//!    compact` makes: the head, the chain walk, the anchors, a SHA-256 of every row of every
//!    table), and copy every page into a new file next to `out` with SQLite's online backup
//!    API, in one step inside that same transaction. The copy is the snapshot the record was
//!    made of, whatever the server commits meanwhile.
//! 4. Switch the copy out of WAL mode (`journal_mode=DELETE`), so it is one self-contained
//!    file; the server switches it back when it opens it. Run `PRAGMA integrity_check` on it
//!    and record its state again. Everything must equal the record of step 3.
//! 5. Flush the copy to disk, give it mode 0600 (it holds what the database holds), and put it
//!    at `out` without replacing anything there.
//!
//! The read transaction keeps the server's WAL checkpoints from passing it, so the `-wal`
//! file grows while a large file is copied; it is checkpointed again after. The copy and the
//! checks read the whole file twice, so on a large file this takes a while (see
//! `docs/guides/backup-restore.md`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::compact::{differences, state};
use super::migrations::{check_entry_hash, user_version, SCHEMA_VERSION};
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
    /// The newest signed checkpoint in the copy, if any: `(seq, head_hash)`. Compare it with
    /// the checkpoints shipped off the host.
    pub newest_checkpoint: Option<(u64, String)>,
    /// The state of the snapshot, as recorded in the source's read transaction; the copy
    /// matched it.
    pub state: CompactState,
}

/// Why [`backup`] stopped. No file is left at `out` in any of these cases.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A check before the copy refused.
    #[error("{detail}")]
    Refused {
        /// A stable code: `out_exists`, `no_directory`, `not_attenuo`, `schema_version` or
        /// `same_file`.
        code: &'static str,
        /// For people.
        detail: String,
    },
    /// The copy differs from the snapshot, or fails `PRAGMA integrity_check`. It was deleted.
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
        Self::Failed(AuditError::Sqlite(e))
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
/// file cannot be opened, read or written. `out` is never left behind on an error.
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
    for suffix in ["-wal", "-shm", ".lock"] {
        let mut name = source.as_os_str().to_owned();
        name.push(suffix);
        if out == Path::new(&name) {
            return Err(refuse(
                "same_file",
                format!("{} belongs to the database", out.display()),
            ));
        }
    }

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

    let name = out
        .file_name()
        .map_or_else(|| "backup".into(), |n| n.to_string_lossy().into_owned());
    let tmp = dir.join(format!(".{name}.partial-{}", std::process::id()));
    let result = copy_and_check(&src, &tmp);
    drop(src);
    let (before, newest_checkpoint) = match result {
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
    let (bytes, sha256) = digest_file(&out)?;
    Ok(BackupReport {
        source,
        out,
        bytes,
        sha256,
        newest_checkpoint,
        state: before,
    })
}

/// Steps 3 and 4: the snapshot's record, the copy into `tmp` and the checks on it.
fn copy_and_check(
    src: &Connection,
    tmp: &Path,
) -> Result<(CompactState, Option<(u64, String)>), BackupError> {
    create_private(tmp)?;
    let mut dst = Connection::open_with_flags(
        tmp,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    // One read transaction: the record and the copy see the same snapshot. The backup step
    // reuses a read transaction that is already open on its source connection.
    src.execute_batch("BEGIN DEFERRED")?;
    let snapshot = (|| -> Result<CompactState, BackupError> {
        let before = state(src)?;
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
        Ok(before)
    })();
    let end = src.execute_batch("COMMIT");
    let before = snapshot?;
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
    let mut after = state(&dst)?;
    // The copy is in rollback-journal mode on purpose; everything else must be equal.
    after.journal_mode.clone_from(&before.journal_mode);
    mismatches.extend(differences(&before, &after));
    if !mismatches.is_empty() {
        return Err(BackupError::Mismatch { mismatches });
    }
    let newest: Option<(i64, String)> = dst
        .query_row(
            "SELECT seq, head_hash FROM checkpoints ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    dst.close().map_err(|(_, e)| BackupError::from(e))?;
    Ok((
        before,
        newest.map(|(s, h)| (u64::try_from(s).unwrap_or(0), h)),
    ))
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
        .map_err(|e| io_err("cannot flush the directory", dir, &e))?;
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
