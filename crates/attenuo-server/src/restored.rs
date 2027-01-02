//! The start of a server on a restored SQLite backup (`attenuo_audit::BackupMark`).
//!
//! `attenuo audit backup` marks the copy it writes. The first server on a marked file revokes
//! every lease, ends every console session and deletes every user's sign-in at a tool before it
//! serves, because the file cannot say what was ended after the backup was taken. It says so in
//! the log and writes one record into the audit log: tool [`RESTORE_TOOL`], in the platform chain
//! when tenancy is on, else in the default chain.
//!
//! On Postgres there is no mark that a tool sets: the store knows the place its users' sign-ins
//! were written in (`attenuo_audit::postgres`), and a takeover in another place deletes them
//! (`end_sign_ins`), and nothing else. Its record has the same tool, and a reason of its own. A
//! failover of the database can be the cause too: a server that did not live through it cannot
//! tell it from a recovery to an earlier time.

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
// Postgres only: the file says so (`#![cfg(feature = "postgres")]`).
#[cfg(test)]
#[path = "restored_cluster_tests.rs"]
mod restored_cluster_tests;

/// The tool of the record.
pub(crate) const RESTORE_TOOL: &str = "admin.store.restored";

/// The `originating_subject` of the record. Under the reserved `urn:attenuo:` prefix, and not
/// under `urn:attenuo:admin`, so it cannot be an operator's.
pub(crate) const RESTORE_SUBJECT: &str = "urn:attenuo:restore";

/// The reason of the record when the access was ended.
pub(crate) const ACCESS_ENDED: &str = "restored_access_ended";

/// The reason of the record when an operator had the server keep it.
pub(crate) const ACCESS_KEPT: &str = "restored_access_kept";

/// The reason of the record when only the users' sign-ins at tools were ended, as on Postgres,
/// after a restore or anything that looks like one from inside the database.
#[cfg(feature = "postgres")]
pub(crate) const SIGN_INS_ENDED: &str = "restored_sign_ins_ended";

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

/// Users' sign-ins that were ended and have no record in the audit log yet.
#[cfg(feature = "postgres")]
#[derive(Debug)]
pub(crate) struct OwedRecord {
    ended: attenuo_audit::EndedSignIns,
    /// Whether the database keeps that the record is owed, so that a later takeover writes it. It
    /// does not where the system identifier cannot be read.
    remembered: bool,
}

/// At a takeover on Postgres, before the node reads its files again: end the users' sign-ins at
/// tools that were written in another place than the one this database is in. What is still to be
/// recorded is returned for [`record_ended_sign_ins`], which the takeover calls once its promotion
/// is recorded. The sign-ins stay ended when the takeover is refused after this, and the next one
/// writes the record, where the database keeps that it is owed.
///
/// # Errors
///
/// The place cannot be told, or the sign-ins could not be deleted in half of the time that the
/// takeover has left: nothing was deleted, and the takeover fails.
#[cfg(feature = "postgres")]
pub(crate) async fn end_sign_ins(
    state: &std::sync::Arc<crate::state::AppState>,
) -> Result<Option<OwedRecord>, String> {
    let within = state.leadership.takeover_time_left() / 2;
    state
        .blocking(move |s| end_sign_ins_within(s, within))
        .await
}

#[cfg(feature = "postgres")]
fn end_sign_ins_within(
    state: &crate::state::AppState,
    within: std::time::Duration,
) -> Result<Option<OwedRecord>, String> {
    let Some(cluster) = state.leadership.cluster_store() else {
        return Ok(None);
    };
    let started = std::time::Instant::now();
    let found = cluster
        .end_restored_sign_ins(state.now(), state.connect.is_some(), within)
        .map_err(|e| sign_ins_not_ended(&e, started.elapsed() >= within))?;
    if state.connect.is_some() && !found.timeline_known {
        tracing::warn!(
            "the database login may not read the timeline of the database, so a recovery of it to \
             an earlier time does not end the users' sign-ins at tools: grant attenuo_runtime \
             EXECUTE on pg_catalog.pg_current_wal_lsn() and pg_catalog.pg_walfile_name(pg_lsn), \
             and start the servers again, best before users sign in: the first takeover with the \
             right ends the sign-ins there are, once"
        );
    }
    if let Some(ended) = &found.ended {
        tell_ended_sign_ins(ended, found.ended_now);
    }
    Ok(found.ended.map(|ended| OwedRecord {
        ended,
        remembered: found.mark_kept,
    }))
}

/// What a takeover that could not look at the sign-ins, or not delete them, is refused with.
#[cfg(feature = "postgres")]
fn sign_ins_not_ended(error: &AuditError, out_of_time: bool) -> String {
    let more = if out_of_time {
        ". They did not go in the time a takeover has for them: with every server stopped, run \
         `TRUNCATE user_connections` as the owner of the table, and start the server again"
    } else {
        ""
    };
    tracing::error!(%error, "takeover refused: the users' sign-ins at tools{more}");
    format!("the users' sign-ins at tools: {error}{more}")
}

/// What is known is that the place is another one, and not what moved it.
#[cfg(feature = "postgres")]
fn tell_ended_sign_ins(ended: &attenuo_audit::EndedSignIns, now: bool) {
    if now {
        tracing::warn!(
            user_connections = ended.user_connections,
            why = ended.why.as_str(),
            "this database is in another place than the one the users' sign-ins at tools were \
             written in, or that place is not known: for example after a restore, a copy, a \
             recovery to an earlier time, or a failover that this server did not live through or \
             that can lose commits. A sign-in that ended since may be back in it, so every user's \
             sign-in at a tool is deleted, and users sign in again. NO lease was revoked. What \
             `why` says, and what else a restore brings back, is in docs/guides/backup-restore.md"
        );
    } else {
        tracing::warn!(
            ended_at = ended.at.as_str(),
            user_connections = ended.user_connections,
            why = ended.why.as_str(),
            "an earlier takeover deleted the users' sign-ins at tools, as the database was in \
             another place than the one they were written in; its audit record is still to be \
             written. No lease was revoked"
        );
    }
}

/// Write the record of the sign-ins that [`end_sign_ins`] found ended, at the new epoch, and then
/// forget that it is owed. A record that cannot be written fails no takeover: the sign-ins are
/// ended, and the next takeover writes it, or the log says that it is lost.
#[cfg(feature = "postgres")]
pub(crate) async fn record_ended_sign_ins(
    state: &std::sync::Arc<crate::state::AppState>,
    owed: OwedRecord,
) {
    state.blocking(move |s| write_owed_record(s, &owed)).await;
}

#[cfg(feature = "postgres")]
fn write_owed_record(state: &crate::state::AppState, owed: &OwedRecord) {
    let ended = &owed.ended;
    let record = sign_ins_record(ended, state.now());
    let written = crate::routes::platform_audit(state)
        .map_err(|e| e.detail)
        .and_then(|audit| AuditSink::append(audit.as_ref(), record).map_err(|e| e.to_string()));
    if let Err(error) = written {
        if owed.remembered {
            tracing::error!(
                error,
                "the audit record of the users' sign-ins that were deleted could not be written; \
                 the next takeover writes it"
            );
        } else {
            tracing::error!(
                error,
                ended_at = ended.at.as_str(),
                user_connections = ended.user_connections,
                why = ended.why.as_str(),
                "the audit record of the users' sign-ins that were deleted could not be written, \
                 and it is LOST: the database does not keep that it is owed, as its system \
                 identifier cannot be read. This line is all there is of it"
            );
        }
        return;
    }
    let forgotten = state
        .leadership
        .cluster_store()
        .map_or(Ok(()), attenuo_audit::ClusterStore::forget_ended_sign_ins);
    if let Err(error) = forgotten {
        tracing::error!(
            %error,
            "the audit record of the users' sign-ins that were deleted is written, and the store \
             still says that it is owed; the next takeover writes it a second time"
        );
    }
}

#[cfg(feature = "postgres")]
fn sign_ins_record(
    ended: &attenuo_audit::EndedSignIns,
    now: OffsetDateTime,
) -> attenuo_core::DecisionRecord {
    let mut record = crate::routes::admin_record(
        &AdminIdentity::legacy(),
        RESTORE_TOOL,
        Decision::Allow,
        SIGN_INS_ENDED,
        Vec::new(),
        json!({ "ended": ended }),
        now,
    );
    record.originating_subject = RESTORE_SUBJECT.to_owned();
    record
}
