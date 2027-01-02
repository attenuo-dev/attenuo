//! [`ApprovalStore`] on Postgres. Every write that checks the approval's lease takes the root
//! row of the lease's tree first ([`lock_roots`]), as a revocation does, so a revocation and an
//! approval of the same run are ordered; the approval rows come after, `FOR UPDATE`.
//!
//! Every statement names the tenant of the call (`t`, ADR-0039 section 7): an approval of
//! another tenant is not found, not listed and not changed.

use attenuo_core::{LeaseId, TenantId};
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::leases::{get_row, lock_roots};
use super::{fmt_time, get, limit, parse_time, End, PostgresLeaseStore, Tx, Writer};
use crate::approval::{rules, Approval, ApprovalState, ApprovalTake, Approver, Holder};
use crate::error::AuditError;
use crate::sealed_approvals::{
    self, as_pending, changed_since, open_all, open_for_call, ApprovalRow, Created, Seen, Taking,
    Twins,
};
use crate::store::ApprovalStoreIn;
use crate::value_seal::{ApprovalCells, ValueWriter};

/// Columns of an approval row, in the order [`approval_from_row`] reads them (SQLite's).
macro_rules! approval_columns {
    () => {
        "id, chain_id, lease, call_hash, server, tool, arguments, labels, decision_id, chain, \
         created_at, expires_at, state, approver_subject, approver_method, decided_at, \
         consumed_by, jkt, untrusted_args, x5t_s256, index_incomplete, args_left_out"
    };
}

/// How many columns `approval_columns!` names: the index of a column selected after them.
const APPROVAL_COLUMN_COUNT: usize = 22;

fn approval_from_row(r: &Row) -> Result<ApprovalRow, AuditError> {
    let text = |i: usize| -> Result<String, AuditError> { get(r, i) };
    let opt = |i: usize| -> Result<Option<String>, AuditError> { get(r, i) };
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
        index_incomplete: get(r, 20)?,
        untrusted_args_left_out: u64::try_from(get::<i64>(r, 21)?).unwrap_or(0),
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

fn approval_in(
    tx: &mut Tx<'_>,
    t: &str,
    id: &str,
    lock: bool,
) -> Result<Option<ApprovalRow>, AuditError> {
    let row = if lock {
        tx.query_opt(
            concat!(
                "SELECT ",
                approval_columns!(),
                " FROM approvals WHERE id = $1 AND tenant = $2 FOR UPDATE"
            ),
            &[&id, &t],
        )?
    } else {
        tx.query_opt(
            concat!(
                "SELECT ",
                approval_columns!(),
                " FROM approvals WHERE id = $1 AND tenant = $2"
            ),
            &[&id, &t],
        )?
    };
    row.as_ref().map(approval_from_row).transpose()
}

/// The approvals of one run in one state whose `call_hash` is one of `calls`, the values it can
/// have for one call, oldest first for each; with `lock`, each row `FOR UPDATE`. Expiry is compared in Rust, as on SQLite.
fn approvals_for_call(
    tx: &mut Tx<'_>,
    t: &str,
    chain_id: &LeaseId,
    calls: &[String],
    state: ApprovalState,
    lock: bool,
) -> Result<Vec<ApprovalRow>, AuditError> {
    let mut out = Vec::new();
    for call_hash in calls {
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 4] =
            [&chain_id.0, call_hash, &state.as_str(), &t];
        let rows = if lock {
            tx.query(
                concat!(
                    "SELECT ",
                    approval_columns!(),
                    " FROM approvals WHERE chain_id = $1 AND call_hash = $2 AND state = $3 \
                     AND tenant = $4 ORDER BY position FOR UPDATE"
                ),
                &params,
            )?
        } else {
            tx.query(
                concat!(
                    "SELECT ",
                    approval_columns!(),
                    " FROM approvals WHERE chain_id = $1 AND call_hash = $2 AND state = $3 \
                     AND tenant = $4 ORDER BY position"
                ),
                &params,
            )?
        };
        for r in &rows {
            out.push(approval_from_row(r)?);
        }
    }
    Ok(out)
}

/// The approvals of one run in one state, for any call, oldest first: what an encrypted
/// tenant's write reads before it uses a key.
fn approvals_of_run(
    tx: &mut Tx<'_>,
    t: &str,
    chain_id: &LeaseId,
    state: ApprovalState,
) -> Result<Vec<ApprovalRow>, AuditError> {
    let rows = tx.query(
        concat!(
            "SELECT ",
            approval_columns!(),
            " FROM approvals WHERE chain_id = $1 AND state = $2 AND tenant = $3 \
             ORDER BY position"
        ),
        &[&chain_id.0, &state.as_str(), &t],
    )?;
    rows.iter().map(approval_from_row).collect()
}

/// How many approvals of the run `chain_id` are pending and unexpired at `now`, of a hop
/// whose lease is not revoked (SR-97).
fn pending_of_run(
    tx: &mut Tx<'_>,
    t: &str,
    chain_id: &LeaseId,
    now: OffsetDateTime,
) -> Result<usize, AuditError> {
    let rows = tx.query(
        "SELECT a.expires_at FROM approvals a \
         JOIN leases l ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.chain_id = $1 AND a.tenant = $2 AND a.state = 'pending' \
         AND l.revoked_at IS NULL",
        &[&chain_id.0, &t],
    )?;
    let mut n = 0;
    for r in &rows {
        if parse_time(&get::<String>(r, 0)?)? > now {
            n += 1;
        }
    }
    Ok(n)
}

/// How many approvals of tenant `t` hold a place in its quota of pending approvals at `now`
/// (`rules::holds_a_place`: pending, unexpired, and its hop's lease known and not revoked), read
/// through the partial indexes of the pending approvals (schema 16) from the second of `now`
/// on, so an expired approval, still `pending`, is not read: `approvals_tenant_pending_idx` for
/// the expiries written in UTC and `approvals_tenant_pending_offset_idx` for the others, the
/// expiry compared as [`super::leases::live_leases`] compares it.
pub(super) fn pending_of_tenant(
    tx: &mut Tx<'_>,
    t: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let (floor, next) = crate::quota::second_bounds(now);
    let row = tx.query_one(PENDING_OF_TENANT, &[&t, &floor, &next])?;
    super::leases::count_after(&row, now)
}

/// The statement of [`pending_of_tenant`]: `$1` the tenant, `$2` and `$3` the bounds of
/// `quota::second_bounds`.
pub(crate) const PENDING_OF_TENANT: &str =
    "SELECT count(*) FILTER (WHERE utc AND e COLLATE \"C\" >= $3), \
     coalesce(array_agg(e) FILTER (WHERE NOT utc OR e COLLATE \"C\" < $3), '{}') \
     FROM (SELECT a.expires_at AS e, true AS utc FROM approvals a \
     JOIN leases l ON l.id = a.lease AND l.tenant = a.tenant \
     WHERE a.tenant = $1 AND a.state = 'pending' AND a.expires_at COLLATE \"C\" >= $2 \
     AND right(a.expires_at, 1) = 'Z' AND l.revoked_at IS NULL \
     UNION ALL SELECT a.expires_at, false FROM approvals a \
     JOIN leases l ON l.id = a.lease AND l.tenant = a.tenant \
     WHERE a.tenant = $1 AND a.state = 'pending' AND right(a.expires_at, 1) <> 'Z' \
     AND l.revoked_at IS NULL) x";

/// Mark `a` consumed by `decision_id` if it is still granted.
fn consume(
    tx: &mut Tx<'_>,
    t: &str,
    mut a: Approval,
    decision_id: &str,
) -> Result<ApprovalTake, AuditError> {
    let changed = tx.execute(
        "UPDATE approvals SET state = 'consumed', consumed_by = $2 \
         WHERE id = $1 AND tenant = $3 AND state = 'granted'",
        &[&a.id, &decision_id, &t],
    )?;
    if changed != 1 {
        return Ok(ApprovalTake::Nothing);
    }
    a.state = ApprovalState::Consumed;
    a.consumed_by = Some(decision_id.to_owned());
    Ok(ApprovalTake::Consumed(Box::new(a)))
}

impl ApprovalStoreIn for PostgresLeaseStore {
    fn pending_approvals(&self, tenant: &TenantId, n: usize) -> Result<Vec<Approval>, AuditError> {
        let t = tenant.as_str();
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    approval_columns!(),
                    " FROM approvals WHERE state = 'pending' AND tenant = $2 \
                     ORDER BY position LIMIT $1"
                ),
                &[&limit(n), &t],
            )
        })?;
        let rows: Result<Vec<_>, _> = rows.iter().map(approval_from_row).collect();
        open_all(rows?, || self.values(tenant))
    }

    fn create_approval(
        &self,
        tenant: &TenantId,
        approval: &Approval,
    ) -> Result<(Approval, bool), AuditError> {
        create_on(self, tenant, approval)
    }

    fn approval(&self, tenant: &TenantId, id: &str) -> Result<Option<Approval>, AuditError> {
        let t = tenant.as_str();
        // A fenced read (plan section 2): the approval-token signing reads it.
        self.tenant_fenced_snapshot(tenant, |tx| approval_in(tx, t, id, false))?
            .map(|row| row.open(&self.values(tenant)?.reader()?))
            .transpose()
    }

    fn approvals_for_call(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        let t = tenant.as_str();
        if self.sealing.seals(tenant) {
            let rows =
                self.tenant_fenced_snapshot(tenant, |tx| approvals_of_run(tx, t, chain_id, state))?;
            return open_for_call(rows, call_hash, || self.values(tenant));
        }
        let calls = [call_hash.to_owned()];
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            approvals_for_call(tx, t, chain_id, &calls, state, false)
        })?;
        open_all(rows, || self.values(tenant))
    }

    fn approvals(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        n: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        let t = tenant.as_str();
        // `position` is an identity column: it follows creation order and is never given
        // twice, even after the newest rows are deleted.
        let before = before.map_or(i64::MAX, |b| i64::try_from(b).unwrap_or(i64::MAX));
        let chain = chain_id.map(|c| c.0.as_str());
        let state = state.as_ref().map(ApprovalState::as_str);
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    approval_columns!(),
                    ", position FROM approvals WHERE position < $3 \
                     AND ($1::text IS NULL OR chain_id = $1) \
                     AND ($2::text IS NULL OR state = $2) AND tenant = $5 \
                     ORDER BY position DESC LIMIT $4"
                ),
                &[&chain, &state, &before, &limit(n), &t],
            )
        })?;
        let mut positions = Vec::with_capacity(rows.len());
        let mut found = Vec::with_capacity(rows.len());
        for r in &rows {
            let pos: i64 = get(r, APPROVAL_COLUMN_COUNT)?;
            positions.push(u64::try_from(pos).unwrap_or(0));
            found.push(approval_from_row(r)?);
        }
        let found = open_all(found, || self.values(tenant))?;
        Ok(positions.into_iter().zip(found).collect())
    }

    fn decide_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        decide_on(self, tenant, id, grant, approver, now)
    }

    fn take_approval(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        take_on(
            self,
            tenant,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        take_by_id_on(
            self,
            tenant,
            id,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    fn restore_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        decision_id: &str,
    ) -> Result<(), AuditError> {
        restore_on(self, tenant, id, decision_id)
    }

    fn remove_approval(&self, tenant: &TenantId, id: &str) -> Result<(), AuditError> {
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            tx.execute(
                "DELETE FROM approvals WHERE id = $1 AND tenant = $2",
                &[&id, &t],
            )
        })?;
        Ok(())
    }
}

/// [`ApprovalStore::create_approval`] through `w`.
pub(super) fn create_on(
    w: &impl Writer,
    tenant: &TenantId,
    approval: &Approval,
) -> Result<(Approval, bool), AuditError> {
    let t = tenant.as_str();
    sealed_approvals::create(
        approval,
        || {
            if !w.seals(tenant) {
                return Ok(Twins::clear(approval));
            }
            let pending = w.read_first(tenant, |tx| {
                approvals_of_run(tx, t, &approval.chain_id, ApprovalState::Pending)
            })?;
            Twins::look(approval, &pending, || w.values(tenant))
        },
        |twins| {
            w.sealing_write(tenant, |values| {
                w.run_with(tenant, |tx| {
                    let out = create_in(tx, w.quotas(), tenant, approval, twins, values)?;
                    // Nothing is stored for a twin. A unit's transaction then ends here, so
                    // that the twin of an encrypted tenant can be opened.
                    let end = match out {
                        Created::New(_) => End::Commit,
                        _ if twins.by_call_hash() => End::Commit,
                        _ => End::Rollback,
                    };
                    Ok(end(out))
                })
            })
        },
        || w.values(tenant),
    )
}

/// The transaction of [`create_on`].
fn create_in(
    tx: &mut Tx<'_>,
    quotas: &crate::TenantQuotas,
    tenant: &TenantId,
    approval: &Approval,
    twins: &Twins,
    values: &ValueWriter<'_>,
) -> Result<Created, AuditError> {
    let t = tenant.as_str();
    let now = approval.created_at;
    let cap = quotas.cap(tenant, crate::QuotaKind::PendingApprovals);
    // The tenant's quota: its lock after the epoch fence's share lock and before the root
    // row locks (`leases::lock_quota`).
    if cap.is_some() {
        super::leases::lock_quota(tx, t, crate::QuotaKind::PendingApprovals)?;
    }
    lock_roots(tx, t, &[&approval.lease])?;
    let lease_expiry = rules::live_lease(
        &approval.lease,
        get_row(tx, t, &approval.lease)?.as_ref(),
        now,
    )?;
    let pending = ApprovalState::Pending;
    let rows = if twins.by_call_hash() {
        approvals_for_call(tx, t, &approval.chain_id, &twins.calls, pending, false)?
    } else {
        approvals_of_run(tx, t, &approval.chain_id, pending)?
    };
    if let Some(found) = twins.find(approval, rows) {
        return Ok(found);
    }
    let pending = pending_of_run(tx, t, &approval.chain_id, now)?;
    rules::below_pending_cap(&approval.chain_id, pending)?;
    if cap.is_some() {
        crate::quota::within(
            t,
            crate::QuotaKind::PendingApprovals,
            cap,
            pending_of_tenant(tx, t, now)?.saturating_add(1),
        )?;
    }
    let stored = as_pending(approval, lease_expiry);
    let cells = values.approval(&stored)?;
    let created = fmt_time(stored.created_at)?;
    let expires = fmt_time(stored.expires_at)?;
    tx.execute(
        "INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
         labels, decision_id, chain, created_at, expires_at, state, jkt, \
         untrusted_args, x5t_s256, tenant, index_incomplete, args_left_out) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
         $17, $18, $19)",
        &[
            &stored.id,
            &stored.chain_id.0,
            &stored.lease.0,
            &cells.call_hash,
            &cells.server,
            &cells.tool,
            &cells.arguments,
            &cells.labels,
            &stored.decision_id,
            &cells.chain,
            &created,
            &expires,
            &stored.state.as_str(),
            &stored.jkt,
            &cells.untrusted_args,
            &stored.x5t_s256,
            &t,
            &stored.index_incomplete,
            &i64::try_from(stored.untrusted_args_left_out).unwrap_or(i64::MAX),
        ],
    )?;
    Ok(Created::New(Box::new(stored)))
}

/// [`ApprovalStore::decide_approval`] through `w`.
pub(super) fn decide_on(
    w: &impl Writer,
    tenant: &TenantId,
    id: &str,
    grant: bool,
    approver: &Approver,
    now: OffsetDateTime,
) -> Result<Approval, AuditError> {
    let seen = seen_to_decide(w, tenant, id, now)?;
    w.sealing_write(tenant, |values| {
        w.run(tenant, |tx| {
            decide_in(tx, tenant, id, grant, approver, now, &seen, values)
        })
    })
}

/// What [`decide_in`] sees before its transaction: the approval `id` of an encrypted tenant,
/// opened. One that does not open is not decided.
pub(super) fn seen_to_decide(
    w: &impl Writer,
    tenant: &TenantId,
    id: &str,
    now: OffsetDateTime,
) -> Result<Seen, AuditError> {
    if !w.seals(tenant) {
        return Ok(Seen::clear(tenant, ""));
    }
    let row = w
        .read_first(tenant, |tx| approval_in(tx, tenant.as_str(), id, false))?
        .ok_or_else(|| AuditError::UnknownApproval(id.to_owned()))?;
    rules::decidable(&row.facts(), now)?;
    Seen::one(tenant, &row, &w.values(tenant)?)
}

/// [`ApprovalStore::take_approval`] through `w`.
#[allow(clippy::too_many_arguments)]
pub(super) fn take_on(
    w: &impl Writer,
    tenant: &TenantId,
    chain_id: &LeaseId,
    lease: &LeaseId,
    call_hash: &str,
    holder: Holder<'_>,
    decision_id: &str,
    now: OffsetDateTime,
) -> Result<ApprovalTake, AuditError> {
    let t = tenant.as_str();
    let granted = ApprovalState::Granted;
    let taking = Taking {
        chain_id,
        lease,
        call_hash,
        holder,
        now,
    };
    // Read first, in a fenced snapshot rather than a write transaction: almost every call
    // has no granted approval. A row found here is taken, or not, by the write transaction
    // below, which reads the lease and the rows again under their locks.
    let seen = if w.seals(tenant) {
        let rows = w.read_first(tenant, |tx| approvals_of_run(tx, t, chain_id, granted))?;
        taking.look(tenant, rows, || w.values(tenant))?
    } else {
        let seen = Seen::clear(tenant, call_hash);
        let any = w.read_first(tenant, |tx| {
            let rows = approvals_for_call(tx, t, chain_id, &seen.calls, granted, false)?;
            taking.any(&seen, &rows)
        })?;
        any.then_some(seen)
    };
    let Some(seen) = seen else {
        return Ok(ApprovalTake::Nothing);
    };
    take_with(w, tenant, &taking, &seen, decision_id, |tx| {
        approvals_for_call(tx, t, chain_id, &seen.calls, granted, true)
    })
}

/// The transaction of a take: pick among the rows `read` gives and consume the one picked.
fn take_with(
    w: &impl Writer,
    tenant: &TenantId,
    taking: &Taking<'_>,
    seen: &Seen,
    decision_id: &str,
    read: impl Fn(&mut Tx<'_>) -> Result<Vec<ApprovalRow>, AuditError>,
) -> Result<ApprovalTake, AuditError> {
    let t = tenant.as_str();
    w.run_with(tenant, |tx| {
        lock_roots(tx, t, &[taking.lease])?;
        let lease = get_row(tx, t, taking.lease)?;
        let taken = if rules::live_lease(taking.lease, lease.as_ref(), taking.now).is_err() {
            ApprovalTake::Nothing
        } else {
            match taking.pick(seen, read(tx)?)? {
                Ok(a) => consume(tx, t, a, decision_id)?,
                Err(other) => other,
            }
        };
        // A unit's transaction ends here when nothing is taken, so that an encrypted
        // tenant's keys can be used after it.
        Ok(match taken {
            ApprovalTake::Consumed(_) => End::Commit(taken),
            _ if !seen.sealed() => End::Commit(taken),
            _ => End::Rollback(taken),
        })
    })
}

/// [`ApprovalStore::take_approval_by_id`] through `w`.
#[allow(clippy::too_many_arguments)]
pub(super) fn take_by_id_on(
    w: &impl Writer,
    tenant: &TenantId,
    id: &str,
    chain_id: &LeaseId,
    lease: &LeaseId,
    call_hash: &str,
    holder: Holder<'_>,
    decision_id: &str,
    now: OffsetDateTime,
) -> Result<ApprovalTake, AuditError> {
    let t = tenant.as_str();
    let taking = Taking {
        chain_id,
        lease,
        call_hash,
        holder,
        now,
    };
    let read = |tx: &mut Tx<'_>, lock| -> Result<Vec<ApprovalRow>, AuditError> {
        Ok(approval_in(tx, t, id, lock)?.into_iter().collect())
    };
    let seen = if w.seals(tenant) {
        let rows = w.read_first(tenant, |tx| read(tx, false))?;
        match taking.look(tenant, rows, || w.values(tenant))? {
            Some(seen) => seen,
            None => return Ok(ApprovalTake::Nothing),
        }
    } else {
        Seen::clear(tenant, call_hash)
    };
    take_with(w, tenant, &taking, &seen, decision_id, |tx| read(tx, true))
}

/// [`ApprovalStore::restore_approval`] through `w`.
pub(super) fn restore_on(
    w: &impl Writer,
    tenant: &TenantId,
    id: &str,
    decision_id: &str,
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    w.run(tenant, |tx| {
        tx.execute(
            "UPDATE approvals SET state = 'granted', consumed_by = NULL \
             WHERE id = $1 AND tenant = $3 AND state = 'consumed' AND consumed_by = $2",
            &[&id, &decision_id, &t],
        )
    })?;
    Ok(())
}

/// [`ApprovalStore::decide_approval`] in the caller's write transaction (the store's, or a
/// pending record's, `postgres/pending.rs`).
#[allow(clippy::too_many_arguments)]
pub(super) fn decide_in(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    id: &str,
    grant: bool,
    approver: &Approver,
    now: OffsetDateTime,
    seen: &Seen,
    values: &ValueWriter<'_>,
) -> Result<Approval, AuditError> {
    let t = tenant.as_str();
    let unknown = || AuditError::UnknownApproval(id.to_owned());
    let decided = fmt_time(now)?;
    // The lease's root first (as every write to the tree), then the approval's row.
    let lease = approval_in(tx, t, id, false)?.ok_or_else(unknown)?.lease;
    lock_roots(tx, t, &[&lease])?;
    let row = approval_in(tx, t, id, true)?.ok_or_else(unknown)?;
    let whole = seen.whole(&row)?;
    rules::decidable(&row.facts(), now)?;
    let mut a = whole.ok_or_else(|| changed_since(id))?;
    rules::live_lease(&a.lease, get_row(tx, t, &a.lease)?.as_ref(), now)?;
    a.state = if grant {
        ApprovalState::Granted
    } else {
        ApprovalState::Declined
    };
    a.approver = Some(approver.clone());
    a.decided_at = Some(now);
    tx.execute(
        "UPDATE approvals SET state = $2, approver_subject = $3, approver_method = $4, \
         decided_at = $5 WHERE id = $1 AND tenant = $6 AND state = 'pending'",
        &[
            &id,
            &a.state.as_str(),
            &values.approver_subject(id, &approver.subject)?,
            &approver.method.as_str(),
            &decided,
            &t,
        ],
    )?;
    Ok(a)
}
