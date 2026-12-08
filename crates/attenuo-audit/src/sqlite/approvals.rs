//! Approval rows of the lease store.

use attenuo_core::LeaseId;
use rusqlite::{params, Connection, Row};
use time::OffsetDateTime;

use super::parse_time;
use crate::approval::{Approval, ApprovalMethod, ApprovalState, Approver};
use crate::error::AuditError;

/// Columns of an approval row, in the order [`approval_from_row`] reads them.
pub(super) const APPROVAL_COLUMNS: &str =
    "id, chain_id, lease, call_hash, server, tool, arguments, labels, \
     decision_id, chain, created_at, expires_at, state, approver_subject, approver_method, \
     decided_at, consumed_by, jkt, untrusted_args, x5t_s256";

/// How many columns [`APPROVAL_COLUMNS`] names: the index of a column selected after them.
pub(super) const APPROVAL_COLUMN_COUNT: usize = 20;

pub(super) fn approval_from_row(r: &Row<'_>) -> Result<Approval, AuditError> {
    let text = |i: usize| -> Result<String, AuditError> { Ok(r.get::<_, String>(i)?) };
    let opt =
        |i: usize| -> Result<Option<String>, AuditError> { Ok(r.get::<_, Option<String>>(i)?) };
    let approver = match (opt(13)?, opt(14)?) {
        (Some(subject), Some(method)) => Some(Approver {
            subject,
            method: ApprovalMethod::parse(&method)?,
        }),
        _ => None,
    };
    Ok(Approval {
        id: text(0)?,
        chain_id: LeaseId(text(1)?),
        lease: LeaseId(text(2)?),
        call_hash: text(3)?,
        server: text(4)?,
        tool: text(5)?,
        arguments: serde_json::from_str(&text(6)?)?,
        labels: serde_json::from_str(&text(7)?)?,
        decision_id: text(8)?,
        chain: serde_json::from_str(&text(9)?)?,
        created_at: parse_time(&text(10)?)?,
        expires_at: parse_time(&text(11)?)?,
        state: ApprovalState::parse(&text(12)?)?,
        approver,
        decided_at: opt(15)?.as_deref().map(parse_time).transpose()?,
        consumed_by: opt(16)?,
        jkt: opt(17)?,
        untrusted_args: match opt(18)? {
            Some(json) => serde_json::from_str(&json)?,
            None => Vec::new(),
        },
        x5t_s256: opt(19)?,
    })
}

pub(super) fn approval_in(
    conn: &Connection,
    t: &str,
    id: &str,
) -> Result<Option<Approval>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1 AND tenant = ?2"
    ))?;
    let mut rows = stmt.query([id, t])?;
    match rows.next()? {
        Some(r) => Ok(Some(approval_from_row(r)?)),
        None => Ok(None),
    }
}

/// Approvals of one run for one call hash in one state. Expiry is compared in Rust: the
/// stored times are RFC 3339 text, which does not sort as time across offsets.
pub(super) fn approvals_for_call(
    conn: &Connection,
    t: &str,
    chain_id: &LeaseId,
    call_hash: &str,
    state: ApprovalState,
) -> Result<Vec<Approval>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM approvals \
         WHERE chain_id = ?1 AND call_hash = ?2 AND state = ?3 AND tenant = ?4"
    ))?;
    let mut rows = stmt.query(params![chain_id.0, call_hash, state.as_str(), t])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(approval_from_row(r)?);
    }
    Ok(out)
}

/// How many approvals of the run `chain_id` are pending and unexpired at `now`, of a hop whose
/// lease is not revoked (SR-97: the lease rows of a revoked subtree are all marked)
/// ([`crate::MAX_PENDING_APPROVALS_PER_RUN`]). Expiry is compared in Rust, as in
/// [`approvals_for_call`].
pub(super) fn pending_of_run(
    conn: &Connection,
    t: &str,
    chain_id: &LeaseId,
    now: OffsetDateTime,
) -> Result<usize, AuditError> {
    let mut stmt = conn.prepare_cached(
        "SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.chain_id = ?1 AND +a.tenant = ?2 AND a.state = 'pending' AND l.revoked_at IS NULL",
    )?;
    let mut rows = stmt.query(params![chain_id.0, t])?;
    let mut n = 0;
    while let Some(r) = rows.next()? {
        if parse_time(&r.get::<_, String>(0)?)? > now {
            n += 1;
        }
    }
    Ok(n)
}

/// How many approvals of tenant `t` hold a place in its quota of pending approvals at `now`
/// (`rules::holds_a_place`: pending, unexpired, and its hop's lease known and not revoked), read
/// through the partial indexes of the pending approvals (schema 16), from the second of `now`
/// on: an expired approval, still `pending`, is not read. An expiry written in UTC (`Z`) at or
/// past the second after `now` is counted in SQL (`approvals_tenant_pending_idx`); one that
/// ends in the second of `now`, and one written with another offset
/// (`approvals_tenant_pending_offset_idx`, whose text does not sort as time), is read and
/// compared with `now` itself (`quota::second_bounds`).
pub(super) fn pending_of_tenant(
    conn: &Connection,
    t: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let (floor, next) = crate::quota::second_bounds(now);
    let sure: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM approvals a JOIN leases l \
             ON l.id = a.lease AND l.tenant = a.tenant \
             WHERE a.tenant = ?1 AND a.state = 'pending' AND a.expires_at >= ?2 \
             AND substr(a.expires_at, -1) = 'Z' AND l.revoked_at IS NULL",
        )?
        .query_row(params![t, next], |r| r.get(0))?;
    let mut stmt = conn.prepare_cached(
        "SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.tenant = ?1 AND a.state = 'pending' AND a.expires_at >= ?2 \
         AND a.expires_at < ?3 AND substr(a.expires_at, -1) = 'Z' AND l.revoked_at IS NULL \
         UNION ALL SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.tenant = ?1 AND a.state = 'pending' AND substr(a.expires_at, -1) <> 'Z' \
         AND l.revoked_at IS NULL",
    )?;
    let mut rows = stmt.query(params![t, floor, next])?;
    let mut n = u64::try_from(sure).unwrap_or(0);
    while let Some(r) = rows.next()? {
        if parse_time(&r.get::<_, String>(0)?)? > now {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count_matches_the_column_list() {
        assert_eq!(APPROVAL_COLUMNS.split(',').count(), APPROVAL_COLUMN_COUNT);
    }
}
