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
use super::{fmt_time, get, limit, parse_time, PostgresLeaseStore, Tx, Writer};
use crate::approval::{
    rules, Approval, ApprovalFacts, ApprovalMethod, ApprovalState, ApprovalTake, Approver, Holder,
};
use crate::error::AuditError;
use crate::store::ApprovalStoreIn;

/// Columns of an approval row, in the order [`approval_from_row`] reads them (SQLite's).
macro_rules! approval_columns {
    () => {
        "id, chain_id, lease, call_hash, server, tool, arguments, labels, decision_id, chain, \
         created_at, expires_at, state, approver_subject, approver_method, decided_at, \
         consumed_by, jkt, untrusted_args, x5t_s256"
    };
}

/// How many columns `approval_columns!` names: the index of a column selected after them.
const APPROVAL_COLUMN_COUNT: usize = 20;

fn approval_from_row(r: &Row) -> Result<Approval, AuditError> {
    let text = |i: usize| -> Result<String, AuditError> { get(r, i) };
    let opt = |i: usize| -> Result<Option<String>, AuditError> { get(r, i) };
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

fn approval_in(
    tx: &mut Tx<'_>,
    t: &str,
    id: &str,
    lock: bool,
) -> Result<Option<Approval>, AuditError> {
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

/// The approvals of one run for one call hash in one state, oldest first; with `lock`, each
/// row `FOR UPDATE`. Expiry is compared in Rust, as on SQLite.
fn approvals_for_call(
    tx: &mut Tx<'_>,
    t: &str,
    chain_id: &LeaseId,
    call_hash: &str,
    state: ApprovalState,
    lock: bool,
) -> Result<Vec<Approval>, AuditError> {
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 4] =
        [&chain_id.0, &call_hash, &state.as_str(), &t];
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
        rows.iter().map(approval_from_row).collect()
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
        self.tenant_fenced_snapshot(tenant, |tx| approval_in(tx, t, id, false))
    }

    fn approvals_for_call(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            approvals_for_call(tx, t, chain_id, call_hash, state, false)
        })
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
        rows.iter()
            .map(|r| {
                let pos: i64 = get(r, APPROVAL_COLUMN_COUNT)?;
                Ok((u64::try_from(pos).unwrap_or(0), approval_from_row(r)?))
            })
            .collect()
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
    let now = approval.created_at;
    let cap = w.quotas().cap(tenant, crate::QuotaKind::PendingApprovals);
    let calls = [approval.call_hash.clone()];
    w.run(tenant, |tx| {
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
        if let Some(existing) = approvals_for_call(
            tx,
            t,
            &approval.chain_id,
            &approval.call_hash,
            ApprovalState::Pending,
            false,
        )?
        .into_iter()
        .find(|a| rules::reusable(&ApprovalFacts::of(a), approval, &calls, now))
        {
            return Ok((existing, false));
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
        let mut stored = approval.clone();
        stored.state = ApprovalState::Pending;
        stored.approver = None;
        stored.decided_at = None;
        stored.consumed_by = None;
        stored.expires_at = stored.expires_at.min(lease_expiry);
        let arguments = serde_json::to_string(&stored.arguments)?;
        let labels = serde_json::to_string(&stored.labels)?;
        let chain = serde_json::to_string(&stored.chain)?;
        let created = fmt_time(stored.created_at)?;
        let expires = fmt_time(stored.expires_at)?;
        let untrusted = (!stored.untrusted_args.is_empty())
            .then(|| serde_json::to_string(&stored.untrusted_args))
            .transpose()?;
        tx.execute(
            "INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
             labels, decision_id, chain, created_at, expires_at, state, jkt, \
             untrusted_args, x5t_s256, tenant) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
             $17)",
            &[
                &stored.id,
                &stored.chain_id.0,
                &stored.lease.0,
                &stored.call_hash,
                &stored.server,
                &stored.tool,
                &arguments,
                &labels,
                &stored.decision_id,
                &chain,
                &created,
                &expires,
                &stored.state.as_str(),
                &stored.jkt,
                &untrusted,
                &stored.x5t_s256,
                &t,
            ],
        )?;
        Ok((stored, true))
    })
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
    let t = tenant.as_str();
    w.run(tenant, |tx| decide_in(tx, t, id, grant, approver, now))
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
    let calls = [call_hash.to_owned()];
    // Read first, in a fenced snapshot rather than a write transaction: almost every call
    // has no granted approval. A row found here is taken, or not, by the write transaction
    // below, which reads the lease and the rows again under their locks.
    let any = w.read_first(tenant, |tx| {
        Ok(
            approvals_for_call(tx, t, chain_id, call_hash, ApprovalState::Granted, false)?
                .iter()
                .any(|a| rules::usable(&ApprovalFacts::of(a), chain_id, lease, &calls, now)),
        )
    })?;
    if !any {
        return Ok(ApprovalTake::Nothing);
    }
    w.run(tenant, |tx| {
        lock_roots(tx, t, &[lease])?;
        if rules::live_lease(lease, get_row(tx, t, lease)?.as_ref(), now).is_err() {
            return Ok(ApprovalTake::Nothing);
        }
        let mut usable: Vec<Approval> =
            approvals_for_call(tx, t, chain_id, call_hash, ApprovalState::Granted, true)?
                .into_iter()
                .filter(|a| rules::usable(&ApprovalFacts::of(a), chain_id, lease, &calls, now))
                .collect();
        // A request without the binding an approval was asked for with consumes nothing.
        let a = match rules::pick(usable.iter().map(ApprovalFacts::of).enumerate(), holder) {
            Ok(i) => usable.swap_remove(i),
            Err(other) => return Ok(other),
        };
        consume(tx, t, a, decision_id)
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
    let calls = [call_hash.to_owned()];
    w.run(tenant, |tx| {
        lock_roots(tx, t, &[lease])?;
        if rules::live_lease(lease, get_row(tx, t, lease)?.as_ref(), now).is_err() {
            return Ok(ApprovalTake::Nothing);
        }
        let Some(a) = approval_in(tx, t, id, true)?
            .filter(|a| rules::usable(&ApprovalFacts::of(a), chain_id, lease, &calls, now))
        else {
            return Ok(ApprovalTake::Nothing);
        };
        if !holder.satisfies(&a) {
            return Ok(ApprovalTake::OtherHolder(a.id));
        }
        consume(tx, t, a, decision_id)
    })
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
pub(super) fn decide_in(
    tx: &mut Tx<'_>,
    t: &str,
    id: &str,
    grant: bool,
    approver: &Approver,
    now: OffsetDateTime,
) -> Result<Approval, AuditError> {
    let decided = fmt_time(now)?;
    // The lease's root first (as every write to the tree), then the approval's row.
    let lease = approval_in(tx, t, id, false)?
        .ok_or_else(|| AuditError::UnknownApproval(id.to_owned()))?
        .lease;
    lock_roots(tx, t, &[&lease])?;
    let mut a =
        approval_in(tx, t, id, true)?.ok_or_else(|| AuditError::UnknownApproval(id.to_owned()))?;
    rules::decidable(&ApprovalFacts::of(&a), now)?;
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
            &approver.subject,
            &approver.method.as_str(),
            &decided,
            &t,
        ],
    )?;
    Ok(a)
}
