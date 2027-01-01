//! Approval rows of the lease store.

use attenuo_core::LeaseId;
use rusqlite::{params, Connection, Row};
use time::OffsetDateTime;

use super::parse_time;
use crate::approval::ApprovalState;
use crate::error::AuditError;
use crate::sealed_approvals::ApprovalRow;
use crate::value_seal::ApprovalCells;

/// Columns of an approval row, in the order [`approval_from_row`] reads them.
pub(super) const APPROVAL_COLUMNS: &str =
    "id, chain_id, lease, call_hash, server, tool, arguments, labels, \
     decision_id, chain, created_at, expires_at, state, approver_subject, approver_method, \
     decided_at, consumed_by, jkt, untrusted_args, x5t_s256, index_incomplete, args_left_out";

/// How many columns [`APPROVAL_COLUMNS`] names: the index of a column selected after them.
pub(super) const APPROVAL_COLUMN_COUNT: usize = 22;

pub(super) fn approval_from_row(r: &Row<'_>) -> Result<ApprovalRow, AuditError> {
    let text = |i: usize| -> Result<String, AuditError> { Ok(r.get::<_, String>(i)?) };
    let opt =
        |i: usize| -> Result<Option<String>, AuditError> { Ok(r.get::<_, Option<String>>(i)?) };
    Ok(ApprovalRow {
        id: text(0)?,
        chain_id: LeaseId(text(1)?),
        lease: LeaseId(text(2)?),
        decision_id: text(8)?,
        created_at: parse_time(&text(10)?)?,
        expires_at: parse_time(&text(11)?)?,
        state: ApprovalState::parse(&text(12)?)?,
        approver_method: opt(14)?,
        decided_at: opt(15)?.as_deref().map(parse_time).transpose()?,
        consumed_by: opt(16)?,
        jkt: opt(17)?,
        x5t_s256: opt(19)?,
        index_incomplete: r.get(20)?,
        untrusted_args_left_out: u64::try_from(r.get::<_, i64>(21)?).unwrap_or(0),
        cells: ApprovalCells {
            call_hash: text(3)?,
            server: text(4)?,
            tool: text(5)?,
            arguments: text(6)?,
            labels: text(7)?,
            chain: text(9)?,
            untrusted_args: opt(18)?,
            approver_subject: opt(13)?,
        },
    })
}

pub(super) fn approval_in(
    conn: &Connection,
    t: &str,
    id: &str,
) -> Result<Option<ApprovalRow>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1 AND tenant = ?2"
    ))?;
    let mut rows = stmt.query([id, t])?;
    match rows.next()? {
        Some(r) => Ok(Some(approval_from_row(r)?)),
        None => Ok(None),
    }
}

/// Approvals of one run in one state whose `call_hash` is one of `calls`, the values it can
/// have for one call. Expiry is compared in Rust: the stored times are RFC 3339 text, which
/// does not sort as time across offsets.
pub(super) fn approvals_for_call(
    conn: &Connection,
    t: &str,
    chain_id: &LeaseId,
    calls: &[String],
    state: ApprovalState,
) -> Result<Vec<ApprovalRow>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM approvals \
         WHERE chain_id = ?1 AND call_hash = ?2 AND state = ?3 AND tenant = ?4"
    ))?;
    let mut out = Vec::new();
    for call_hash in calls {
        let mut rows = stmt.query(params![chain_id.0, call_hash, state.as_str(), t])?;
        while let Some(r) = rows.next()? {
            out.push(approval_from_row(r)?);
        }
    }
    Ok(out)
}

/// Approvals of one run in one state, for any call: what an encrypted tenant's write reads
/// before it uses a key.
pub(super) fn approvals_of_run(
    conn: &Connection,
    t: &str,
    chain_id: &LeaseId,
    state: ApprovalState,
) -> Result<Vec<ApprovalRow>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM approvals \
         WHERE chain_id = ?1 AND state = ?2 AND +tenant = ?3 ORDER BY position"
    ))?;
    let mut rows = stmt.query(params![chain_id.0, state.as_str(), t])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(approval_from_row(r)?);
    }
    Ok(out)
}

/// A row of the approvals listing: its position and the approval as stored.
pub(super) type Listed = (u64, ApprovalRow);

/// The rows of a listing statement, which selects [`APPROVAL_COLUMNS`] and then `position`.
fn listed(
    stmt: &mut rusqlite::Statement<'_>,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Listed>, AuditError> {
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let pos: i64 = r.get(APPROVAL_COLUMN_COUNT)?;
        out.push((u64::try_from(pos).unwrap_or(0), approval_from_row(r)?));
    }
    Ok(out)
}

/// How many approvals the run `chain_id` has, of any state, counted no further than `most`:
/// what chooses the way the listing of a run is read. Read from `approvals_call_idx` alone. The
/// tenant is not in that index, and naming it would read every row counted from the table, so
/// it is left out: a run is one tenant's, and rows of another counted with it could only make
/// the listing walk the table sooner, never change what it answers.
pub(super) fn count_of_run(
    conn: &Connection,
    chain_id: &LeaseId,
    most: i64,
) -> Result<i64, AuditError> {
    Ok(conn
        .prepare_cached(
            "SELECT count(*) FROM (SELECT 1 FROM approvals WHERE chain_id = ?1 LIMIT ?2)",
        )?
        .query_row(params![chain_id.0, most], |r| r.get(0))?)
}

/// How many approvals of tenant `t` are in state `pending`, expired ones included, counted no
/// further than `most`: what chooses the way their listing is read. Read from
/// `approvals_tenant_pending_idx` alone.
pub(super) fn count_of_pending(conn: &Connection, t: &str, most: i64) -> Result<i64, AuditError> {
    Ok(conn
        .prepare_cached(
            "SELECT count(*) FROM (SELECT 1 FROM approvals \
             WHERE state = 'pending' AND tenant = ?1 LIMIT ?2)",
        )?
        .query_row(params![t, most], |r| r.get(0))?)
}

/// The listing of one run: at most `limit` of its approvals positioned below `before`, in
/// `state` when given, newest first. Reads every approval the run has in the store through
/// `approvals_call_idx` and sorts them: the unary `+` keeps the planner off the tenant's
/// partial indexes and off a walk of the table by position. For a run of at most
/// `LISTING_INDEX_ROWS` approvals ([`count_of_run`]).
pub(super) fn list_of_run(
    conn: &Connection,
    t: &str,
    chain_id: &LeaseId,
    state: Option<ApprovalState>,
    before: i64,
    limit: i64,
) -> Result<Vec<Listed>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
         WHERE chain_id = ?1 AND +tenant = ?2 AND +position < ?3 \
         AND (?4 IS NULL OR state = ?4) ORDER BY position DESC LIMIT ?5"
    ))?;
    let state = state.as_ref().map(ApprovalState::as_str);
    listed(&mut stmt, params![chain_id.0, t, before, state, limit])
}

/// The listing of tenant `t`'s pending approvals: at most `limit` of those positioned below
/// `before`, newest first. Reads the tenant's rows in state `pending` through
/// `approvals_tenant_pending_idx` (partial, so the state is a literal here) and sorts them; the
/// unary `+` keeps the planner off a walk of the table by position. For a tenant with at most
/// `LISTING_INDEX_ROWS` of them, expired ones included ([`count_of_pending`]).
pub(super) fn list_of_pending(
    conn: &Connection,
    t: &str,
    before: i64,
    limit: i64,
) -> Result<Vec<Listed>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
         WHERE state = 'pending' AND tenant = ?1 AND +position < ?2 \
         ORDER BY position DESC LIMIT ?3"
    ))?;
    listed(&mut stmt, params![t, before, limit])
}

/// The smallest position among the next `rows` approvals below `before`, of any tenant and in
/// any state: the floor of a slice of the listing's walk. `None` when nothing is below.
pub(super) fn slice_floor(
    conn: &Connection,
    before: i64,
    rows: i64,
) -> Result<Option<i64>, AuditError> {
    Ok(conn
        .prepare_cached(
            "SELECT min(position) FROM (SELECT position FROM approvals \
             WHERE position < ?1 ORDER BY position DESC LIMIT ?2)",
        )?
        .query_row(params![before, rows], |r| r.get(0))?)
}

/// The listing within one slice: at most `limit` approvals of tenant `t` positioned below
/// `before` and not below `floor`, of the run `chain_id` and in `state` when given, newest
/// first. A range of the table's b-tree, read from its top.
pub(super) fn list_of_slice(
    conn: &Connection,
    t: &str,
    chain_id: Option<&LeaseId>,
    state: Option<ApprovalState>,
    before: i64,
    floor: i64,
    limit: i64,
) -> Result<Vec<Listed>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
         WHERE position < ?1 AND position >= ?2 AND +tenant = ?3 \
         AND (?4 IS NULL OR chain_id = ?4) AND (?5 IS NULL OR state = ?5) \
         ORDER BY position DESC LIMIT ?6"
    ))?;
    let chain_id = chain_id.map(|c| c.0.as_str());
    let state = state.as_ref().map(ApprovalState::as_str);
    listed(&mut stmt, params![before, floor, t, chain_id, state, limit])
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
