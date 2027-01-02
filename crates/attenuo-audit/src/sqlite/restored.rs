//! The mark of a backup copy, and what the first server on a restored one does about it.
//!
//! A SQLite file put back from a backup is the state of the day of the backup: a lease revoked
//! since is live again, and so is a console session that was ended, and a user's sign-in at a
//! tool that was deleted. The file alone does not show that it is old. So
//! [`backup`](super::backup()) marks the copy it writes (never the database it reads), and the
//! first server that starts on a marked file knows that it is a restored one. Before it serves,
//! it ends the access the file brings back:
//!
//! 1. [`SqliteLeaseStore::end_restored_access`], in one transaction: every lease of every
//!    tenant that is not revoked is revoked, with what a revocation deletes of its run (span
//!    index, usage counters), every console session is deleted, every sign-in in progress is
//!    cancelled, and every connection of a user at a tool ([`crate::user_connections`]), of
//!    every tenant, is deleted. The mark then says what was ended ([`BackupMark::ended`]), so
//!    a later start does not do it again.
//! 2. The server writes a record of it into the audit log, and then removes the mark
//!    ([`SqliteLeaseStore::forget_backup_mark`]). When the record cannot be written, the mark
//!    stays and the next start writes it: the access is ended either way. A stop between the
//!    record and the removal gives a second record, never none. Only an operator who marks the
//!    file again before the record is written (`--end-access`) has one record for both.
//!
//! **The mark.** One `audit_meta` row, key [`BACKUP_MARK_KEY`], whose value is the JSON of a
//! [`BackupMark`]. `audit_meta` is the key and value table every file has had since schema
//! version 1, so the row needs no migration, and a build from before it ignores the row. A row
//! that does not read counts as a mark: the access is ended.
//!
//! **What has no mark.** A copy made by another tool (stop and copy, a volume snapshot,
//! `sqlite3 .backup`) or by an attenuo from before the mark. [`backup_mark`] (the
//! `attenuo audit restore-mark` command) sets one by hand, with the server stopped. It also
//! works on a file of any schema version, before the server migrates it, and turns the ending
//! off for a copy that lost nothing, such as one made to move a stopped server
//! to another host.
//!
//! **What it does not undo.** Counters, windows, labels, single-use markers and the accounts of
//! the console's identity provider stay as the backup had them
//! (`docs/guides/backup-restore.md`). The leases get no reason: a tenant's reasons may be
//! sealed, and this runs with no key. For the same reason the connections are deleted without
//! being opened, and no tool is asked to end the login a connection held.
//!
//! **Trust.** Whoever can write the file can delete the mark, as they can change rows. It keeps
//! an operator from bringing old access back without knowing; it is no defence against whoever
//! owns the file.

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::connection::BUSY_TIMEOUT;
use super::{fmt_time, SqliteLeaseStore};
use crate::budget::USAGE_KINDS;
use crate::error::AuditError;

/// The `audit_meta` key of the mark.
pub const BACKUP_MARK_KEY: &str = "backup_copy";

/// How far the cancel counter of the console's sign-ins goes up at a restore, at least. The
/// browser keeps a sign-in in progress with the counter it started at, and the file has the
/// counter of the day of the backup. So the step is larger than all the revocations since: one
/// that started after the backup, and was cancelled after it, does not match the counter again.
const RESTORED_CANCEL_STEP: i64 = 1 << 32;

/// The step of one restore: [`RESTORED_CANCEL_STEP`] and a random part of 32 bits, so that two
/// restores of the same backup do not come to the same counter.
fn restored_cancel_step() -> Result<i64, AuditError> {
    use aws_lc_rs::rand::SecureRandom;
    let mut random = [0u8; 4];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| AuditError::Storage("could not make the counter of a restore".into()))?;
    Ok(RESTORED_CANCEL_STEP + i64::from(u32::from_be_bytes(random)))
}

/// What the next server does with the access in a marked file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoredAccess {
    /// Every lease is revoked, every console session is ended and every connection of a user at
    /// a tool is deleted.
    End,
    /// Nothing is ended: an operator said that the copy lost nothing.
    Keep,
}

/// What a server ended on a marked file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedAccess {
    /// When (RFC 3339, UTC). The `revoked_at` of every lease it revoked.
    pub at: String,
    /// How many leases it revoked, of every tenant.
    pub leases: u64,
    /// How many console sessions it deleted, those that had run out included.
    pub console_sessions: u64,
    /// How many connections of users at tools it deleted, of every tenant, those that needed a
    /// new sign-in included. Zero in a mark that does not say: such a file had no table of them.
    #[serde(default)]
    pub user_connections: u64,
}

/// The mark of a copy. A member that a build does not know is ignored, and lost when it writes
/// the mark again; an [`access`](Self::access) it does not know ends the access. So what an older
/// build must not misread has to be a new value of `access`, not a new member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMark {
    /// When the copy was taken (RFC 3339, UTC); absent when an operator set the mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_at: Option<String>,
    /// The seq of the head of the default audit chain in the copy; absent for an empty log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<u64>,
    /// The entry hash of that head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    /// What the next server does.
    pub access: RestoredAccess,
    /// What a server ended, once it did; its record is then not in the audit log yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<EndedAccess>,
    /// Whether an operator asked for the access to be ended ([`BackupMarkAsk::EndAccess`]). Every
    /// import of the file is refused then, a dry run too, until a server ended it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_operator: bool,
}

/// What [`SqliteLeaseStore::end_restored_access`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredStart {
    /// The mark as it is afterwards. Its record is not in the audit log yet.
    pub mark: BackupMark,
    /// Whether this call ended the access. `false` when an operator had it kept, or an earlier
    /// start ended it.
    pub ended_now: bool,
}

impl BackupMark {
    /// A mark that ends the access, of a copy nothing is known about: an operator's, or a row
    /// that does not read, which counts as one.
    fn unknown() -> Self {
        Self {
            taken_at: None,
            head_seq: None,
            head_hash: None,
            access: RestoredAccess::End,
            ended: None,
            by_operator: true,
        }
    }

    /// Whether the next server still has access to end.
    #[must_use]
    pub fn ends_access(&self) -> bool {
        self.access == RestoredAccess::End && self.ended.is_none()
    }
}

/// The mark of the file `conn` is open on. A row that does not read (planted or damaged) is a
/// mark that ends the access.
fn read(conn: &Connection) -> Result<Option<BackupMark>, AuditError> {
    let value = conn
        .query_row(
            "SELECT value FROM audit_meta WHERE key = ?1",
            [BACKUP_MARK_KEY],
            |r| Ok(r.get_ref(0)?.as_str().ok().map(str::to_owned)),
        )
        .optional()?;
    Ok(value.map(|v| parse(v.as_deref().unwrap_or_default())))
}

/// The mark in the row's value; one that does not read ends the access.
pub(super) fn parse(value: &str) -> BackupMark {
    serde_json::from_str(value).unwrap_or_else(|_| BackupMark::unknown())
}

fn write(conn: &Connection, mark: &BackupMark) -> Result<(), AuditError> {
    conn.execute(
        "INSERT INTO audit_meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![BACKUP_MARK_KEY, serde_json::to_string(mark)?],
    )?;
    Ok(())
}

/// Mark `copy`, a backup taken at `now` whose default chain ends at `head`. The mark of a copy
/// of a copy that no server has started on stays: it names the older state.
pub(super) fn mark_copy(
    copy: &Connection,
    head: Option<(u64, &str)>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    if read(copy)?.is_some_and(|m| m.ends_access()) {
        return Ok(());
    }
    write(
        copy,
        &BackupMark {
            taken_at: Some(fmt_time(now)?),
            head_seq: head.map(|h| h.0),
            head_hash: head.map(|h| h.1.to_owned()),
            access: RestoredAccess::End,
            ended: None,
            by_operator: false,
        },
    )
}

impl SqliteLeaseStore {
    /// End the access a restored backup brings back, when the file is marked as one (see
    /// [`BackupMark`]). For a server at its start, before it serves. The server
    /// owes the audit log a record of what it returns; `None` for a file with no mark, where
    /// nothing is written.
    ///
    /// # Errors
    ///
    /// A store fault. Nothing was ended then.
    pub fn end_restored_access(
        &self,
        now: OffsetDateTime,
    ) -> Result<Option<RestoredStart>, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut mark) = read(&tx)? else {
            return Ok(None);
        };
        if !mark.ends_access() {
            return Ok(Some(RestoredStart {
                mark,
                ended_now: false,
            }));
        }
        let at = fmt_time(now)?;
        let leases = tx.execute(
            "UPDATE leases SET revoked_at = ?1 WHERE revoked_at IS NULL",
            [&at],
        )?;
        // What a revocation deletes with a lease (`leases::revoke_subtree`), for all of them.
        tx.execute("DELETE FROM run_spans", [])?;
        tx.execute("DELETE FROM run_span_counts", [])?;
        for sql in [
            "DELETE FROM budget_counters WHERE kind IN (?1, ?2, ?3)",
            "DELETE FROM budget_charges WHERE kind IN (?1, ?2, ?3)",
        ] {
            tx.execute(sql, USAGE_KINDS)?;
        }
        let console_sessions = super::console::delete_everything(&tx, restored_cancel_step()?)?;
        let user_connections = tx.execute("DELETE FROM user_connections", [])?;
        mark.ended = Some(EndedAccess {
            at,
            leases: leases as u64,
            console_sessions: console_sessions as u64,
            user_connections: user_connections as u64,
        });
        write(&tx, &mark)?;
        tx.commit()?;
        Ok(Some(RestoredStart {
            mark,
            ended_now: true,
        }))
    }

    /// Remove the mark, once the record of what was done is in the audit log.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn forget_backup_mark(&self) -> Result<(), AuditError> {
        let _gate = self.gate.hold();
        let conn = self.conn.lock()?;
        conn.execute("DELETE FROM audit_meta WHERE key = ?1", [BACKUP_MARK_KEY])?;
        Ok(())
    }
}

/// What [`backup_mark`] is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupMarkAsk {
    /// Show, change nothing.
    Show,
    /// Mark the file as a restored copy whose access the next server ends.
    EndAccess,
    /// Let the next server keep the access of a marked file.
    KeepAccess,
}

/// What [`backup_mark`] found, and what it left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupMarkReport {
    /// The database file, resolved.
    pub path: PathBuf,
    /// The mark now.
    pub mark: Option<BackupMark>,
    /// Whether the command changed it.
    pub changed: bool,
}

/// Show the mark of the database at `path`, with the server stopped, and set or change it when
/// asked. It takes the server's writer fence (`<db>.lock`), so it refuses while a server runs
/// on the file, and changes nothing but the mark.
///
/// [`BackupMarkAsk::KeepAccess`] changes nothing on a file with no mark, or whose access a
/// server has ended already: the report's mark says which.
///
/// # Errors
///
/// [`AuditError::Fenced`] when the server (or another holder) has the fence;
/// [`AuditError::Storage`] when the path cannot be read, is not a regular file or not an
/// attenuo database; [`AuditError::Database`] when the file cannot be read or written.
pub fn backup_mark(path: &Path, ask: BackupMarkAsk) -> Result<BackupMarkReport, AuditError> {
    let path = super::fence::resolve(path);
    super::latch_marker::check_file(&path)?;
    let _fence = super::WriterFence::acquire(&path)?;
    let mut conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // As at every other open of a file this build may not read. A file from before the gate
    // has no version to check: the server migrates it at its start, and the mark stays.
    if super::migrations::user_version(&tx)? >= super::migrations::READER_GATE_VERSION {
        super::migrations::check_reader_version(&tx, super::reader_of(&tx))?;
    }
    let found = read(&tx)?;
    let wanted = match (ask, &found) {
        (BackupMarkAsk::EndAccess, Some(m)) if !(m.ends_access() && m.by_operator) => {
            Some(BackupMark {
                access: RestoredAccess::End,
                ended: None,
                by_operator: true,
                ..m.clone()
            })
        }
        (BackupMarkAsk::EndAccess, None) => Some(BackupMark::unknown()),
        (BackupMarkAsk::KeepAccess, Some(m)) if m.ends_access() => Some(BackupMark {
            access: RestoredAccess::Keep,
            by_operator: false,
            ..m.clone()
        }),
        _ => None,
    };
    if let Some(mark) = &wanted {
        write(&tx, mark)?;
    }
    tx.commit()?;
    Ok(BackupMarkReport {
        path,
        changed: wanted.is_some(),
        mark: wanted.or(found),
    })
}
