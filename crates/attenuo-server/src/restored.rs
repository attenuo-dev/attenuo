//! The start of a server on a restored SQLite backup (`attenuo_audit::BackupMark`).
//!
//! `attenuo audit backup` marks the copy it writes. The first server on a marked file revokes
//! every lease, ends every console session and deletes every user's sign-in at a tool before it
//! serves, because the file cannot say what was ended after the backup was taken. It says so in
//! the log and writes one record into the audit log: tool [`RESTORE_TOOL`], in the platform chain
//! when tenancy is on, else in the default chain.

use attenuo_audit::{
    AuditError, AuditSink, AuditStore, BackupMark, ChainOptions, RestoredAccess, RestoredStart,
};
use attenuo_core::{Decision, TenantId};
use serde_json::json;
use time::OffsetDateTime;

use crate::operators::AdminIdentity;

#[cfg(test)]
#[path = "restored_tests.rs"]
mod restored_tests;

/// The tool of the record.
pub(crate) const RESTORE_TOOL: &str = "admin.store.restored";

/// The `originating_subject` of the record. Under the reserved `urn:attenuo:` prefix, and not
/// under `urn:attenuo:admin`, so it cannot be an operator's.
pub(crate) const RESTORE_SUBJECT: &str = "urn:attenuo:restore";

/// The reason of the record when the access was ended.
pub(crate) const ACCESS_ENDED: &str = "restored_access_ended";

/// The reason of the record when an operator had the server keep it.
pub(crate) const ACCESS_KEPT: &str = "restored_access_kept";

/// Say what the start did on a restored backup, in the log and in the audit log, and then have
/// `forget` remove the mark. `chain` is the platform chain when the store's own records go
/// there, `None` for the default chain.
///
/// A record that cannot be written does not stop the start: the access is ended, the mark
/// stays in the file, and the next start writes the record.
pub(crate) fn record_at_start(
    path: &str,
    audit: &dyn AuditStore,
    start: &RestoredStart,
    chain: Option<&TenantId>,
    now: OffsetDateTime,
    forget: impl FnOnce() -> Result<(), AuditError>,
) {
    let mark = &start.mark;
    let taken_at = mark.taken_at.as_deref().unwrap_or("unknown");
    let ended = mark.ended.as_ref();
    let reason = match mark.access {
        RestoredAccess::End if !start.ended_now => {
            tracing::warn!(
                path,
                taken_at,
                ended_at = ended.map(|e| e.at.as_str()),
                "this database is a restored backup whose access an earlier start ended; its \
                 audit record is still to be written. No lease is revoked at this start"
            );
            ACCESS_ENDED
        }
        RestoredAccess::End => {
            tracing::warn!(
                path,
                taken_at,
                head_seq = mark.head_seq,
                leases = ended.map(|e| e.leases),
                console_sessions = ended.map(|e| e.console_sessions),
                user_connections = ended.map(|e| e.user_connections),
                "this database is a restored backup: a revocation made after it was taken is \
                 not in it, so every lease in it is revoked, every console session is ended and \
                 every user's sign-in at a tool is deleted. Agents, operators and users sign in \
                 again. What else a restore brings back is in \
                 docs/guides/backup-restore.md"
            );
            ACCESS_ENDED
        }
        RestoredAccess::Keep => {
            tracing::warn!(
                path,
                taken_at,
                head_seq = mark.head_seq,
                "an operator kept the access in this copy of a database, as one that lost \
                 nothing: NO lease was revoked, no console session ended and no user's sign-in at \
                 a tool deleted at this start. Wrong \
                 for a restore: stop the server, run `attenuo audit restore-mark --db <this file> \
                 --end-access`, and start it again"
            );
            ACCESS_KEPT
        }
    };
    if let Err(e) = record(audit, mark, reason, chain, now).and_then(|()| forget()) {
        tracing::error!(
            path,
            error = %e,
            "the audit record of the restored backup could not be written, or its mark not \
             removed; the next start tries again. No lease is revoked a second time"
        );
    }
}

fn record(
    audit: &dyn AuditStore,
    mark: &BackupMark,
    reason: &str,
    chain: Option<&TenantId>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let mut record = crate::routes::admin_record(
        &AdminIdentity::legacy(),
        RESTORE_TOOL,
        Decision::Allow,
        reason,
        Vec::new(),
        json!({
            "taken_at": mark.taken_at,
            "head_seq": mark.head_seq,
            "head_hash": mark.head_hash,
            "ended": mark.ended,
        }),
        now,
    );
    record.originating_subject = RESTORE_SUBJECT.to_owned();
    if let Some(chain) = chain {
        audit.chain_append(chain, record, ChainOptions::default())?;
    } else {
        AuditSink::append(audit, record)?;
    }
    Ok(())
}
