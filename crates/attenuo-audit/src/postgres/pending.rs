//! Pending records on Postgres (ADR-0037 section 5): a revocation, a refund or an approval
//! grant writes its effect and its decision record (into `audit_pending`) in one transaction;
//! the next append drains the pending rows into the chain before its own records
//! ([`drain_in`]), and the drain timer does when nothing is appended (`signer.rs`).
//!
//! **The drain**, under the head's lock, in the append's transaction: the pending rows the
//! statement sees, in id order, at most [`MAX_DRAIN`] ordinary rows and [`MAX_DRAIN`] rows that
//! may take the slack (read apart, so waiting ordinary rows never hide a slack row); each taken
//! while it fits under the bound: an ordinary row under [`ordinary_tail_limit`], a row whose revocation revoked a
//! lease and whose record is [`slack_eligible`] under [`slack_tail_limit`], so at the bound
//! slack rows pass the others. The rows taken are chained first, then the batch; they are
//! deleted in the same transaction, after their entries are inserted (the delete trigger
//! refuses a row whose record, the same JSON, is not in `audit`). A pending row that does not
//! decode, or whose record id is in the log already, fails the append, fail closed: it is
//! never skipped or dropped. The repair is the owner's (ADR-0037's update of PR 6).
//!
//! **The bound** for a refund and a grant ([`check_bound`]), the last step of their
//! transaction: under a transaction advisory lock that orders them, with `audit_head` locked
//! `FOR SHARE` (so no append moves it or drains meanwhile), the unsigned tail (from the newest
//! checkpoint that verifies, `trust.rs`) plus the pending rows, this record's among them, must
//! stay below [`ordinary_tail_limit`], as the drain then takes them all; otherwise the transaction
//! fails with [`AuditError::Signer`] (kind `unavailable`) and nothing is applied. A revocation
//! is never refused. Without automatic checkpoints (`every` unset or 0) there is no bound, as
//! for an append.

use std::time::{Duration, Instant};

use attenuo_core::{DecisionRecord, LeaseId, TenantId};
use time::OffsetDateTime;

use super::log::{pending_json, seq_of, PgChainTx, PostgresAudit, MAX_DRAIN};
use super::trust::Trust;
use super::{fmt_time, get, Tx};
use crate::approval::{Approval, Approver};
use crate::audit_store::AuditLog;
use crate::chain_engine::{self, ChainTx};
use crate::error::AuditError;
use crate::lease::{LeaseSelector, SelectorRevocation};
use crate::log::AuditEntry;
use crate::pending::{PendingRecordsIn, Recorded};
use crate::{ordinary_tail_limit, slack_eligible, slack_tail_limit};

/// The pending rows an append drained.
#[derive(Default)]
pub(super) struct Drained {
    /// Their `id`s, to delete once their entries are inserted.
    pub(super) ids: Vec<i64>,
    /// Their entries, in chain order.
    pub(super) entries: Vec<AuditEntry>,
}

/// Drain the pending rows that fit under the bound into the chain of `ctx` (see the module
/// docs). The head is locked already.
///
/// # Errors
///
/// A store fault, or [`AuditError::Corrupt`] for a pending row that does not decode or names
/// another record id: the append fails, and the row stays.
pub(super) fn drain_in(
    ctx: &mut PgChainTx<'_, '_>,
    every: Option<u64>,
) -> Result<Drained, AuditError> {
    let (head, _) = ctx.head_link()?;
    let rows = ctx.tx.query(
        "SELECT id, record_id, record_json, slack FROM ( \
           (SELECT id, record_id, record_json, slack FROM audit_pending WHERE NOT slack \
            ORDER BY id LIMIT $1) \
           UNION ALL \
           (SELECT id, record_id, record_json, slack FROM audit_pending WHERE slack \
            ORDER BY id LIMIT $1)) p ORDER BY id",
        &[&MAX_DRAIN],
    )?;
    if rows.is_empty() {
        return Ok(Drained::default());
    }
    let limits = match every.filter(|e| *e > 0) {
        Some(every) => {
            let last = ctx.newest_checkpoint_seq()?;
            Some((
                last.saturating_add(ordinary_tail_limit(every)),
                last.saturating_add(slack_tail_limit(every)),
            ))
        }
        None => None,
    };
    let mut ids = Vec::new();
    let mut records = Vec::new();
    let mut next = head;
    for row in &rows {
        let id: i64 = get(row, 0)?;
        let record_id: String = get(row, 1)?;
        let json: String = get(row, 2)?;
        let slack: bool = get(row, 3)?;
        let record: DecisionRecord =
            serde_json::from_str(&json).map_err(|e| AuditError::Corrupt {
                seq: 0,
                detail: format!("pending record {id} does not decode: {e}"),
            })?;
        if record.id.to_string() != record_id {
            return Err(AuditError::Corrupt {
                seq: 0,
                detail: format!("pending record {id} names another record id"),
            });
        }
        // Entry `s` is taken while `s - last` is below the limit, as `append_in` counts.
        let fits = match limits {
            None => true,
            Some((ordinary, slack_limit)) => {
                let limit = if slack && slack_eligible(&record) {
                    slack_limit
                } else {
                    ordinary
                };
                next + 1 < limit
            }
        };
        if fits {
            next += 1;
            ids.push(id);
            records.push(record);
        }
    }
    if records.is_empty() {
        return Ok(Drained::default());
    }
    // A pending record whose id is in the log already is not chained a second time: its row
    // was written beside one that is there (fail closed, as for a row that does not decode).
    let taken: Vec<String> = records.iter().map(|r| r.id.to_string()).collect();
    if let Some(r) = ctx.tx.query_opt(
        "SELECT record_id FROM audit WHERE record_id = ANY($1) LIMIT 1",
        &[&taken],
    )? {
        let id: String = get(&r, 0)?;
        return Err(AuditError::Corrupt {
            seq: 0,
            detail: format!("pending record {id} is in the audit log already"),
        });
    }
    let appended = chain_engine::append_in(ctx, records, None, false).map_err(|(e, _)| e)?;
    Ok(Drained {
        ids,
        entries: appended.entries,
    })
}

/// Delete the drained pending rows, in the append's transaction, after their entries.
///
/// # Errors
///
/// A store fault, or [`AuditError::Storage`] when not every row was there to delete.
pub(super) fn delete_drained(tx: &mut Tx<'_>, ids: &[i64]) -> Result<(), AuditError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids = ids.to_vec();
    let n = tx.execute("DELETE FROM audit_pending WHERE id = ANY($1)", &[&ids])?;
    if usize::try_from(n).ok() != Some(ids.len()) {
        return Err(AuditError::Storage(format!(
            "{} pending records were drained, {n} deleted",
            ids.len()
        )));
    }
    Ok(())
}

/// The bound of a refund or a grant (see the module docs), in its transaction.
///
/// # Errors
///
/// [`AuditError::Signer`] (kind `unavailable`) at the bound; a store fault.
pub(super) fn check_bound(
    tx: &mut Tx<'_>,
    every: Option<u64>,
    backend: &'static str,
    trust: &Trust,
) -> Result<(), AuditError> {
    let Some(every) = every.filter(|e| *e > 0) else {
        return Ok(());
    };
    tx.lock_keys([("audit_pending_bound", vec![])])?;
    tx.query_one("SELECT seq FROM audit_head WHERE id = 1 FOR SHARE", &[])?;
    // New statements, so new snapshots, taken with the head locked.
    let r = tx.query_one(
        "SELECT (SELECT seq FROM audit_head WHERE id = 1), (SELECT count(*) FROM audit_pending)",
        &[],
    )?;
    let head = seq_of(get(&r, 0)?)?;
    let pending = seq_of(get(&r, 1)?)?;
    let last = super::trust::newest_signed_seq(tx, trust)?;
    let tail = head.saturating_sub(last);
    // `pending` counts this record's row: the drain chains every one of them at the seqs
    // after the head, the last at `head + pending`, which must stay below the limit.
    if tail.saturating_add(pending) >= ordinary_tail_limit(every) {
        return Err(AuditError::Signer(attenuo_token::SignerError::new(
            backend,
            attenuo_token::SignerErrorKind::Unavailable,
            format!(
                "the audit log is at its bound of unsigned entries ({tail} unsigned, {pending} \
                 pending); nothing was applied"
            ),
        )));
    }
    Ok(())
}

/// Insert the pending row of `record`, in the effect's transaction: its record id.
fn insert_pending(
    audit: &PostgresAudit,
    tx: &mut Tx<'_>,
    record: &DecisionRecord,
    slack: bool,
    now: OffsetDateTime,
) -> Result<String, AuditError> {
    let (id, json) = pending_json(record);
    super::log::storable(&json)?;
    let at = fmt_time(now)?;
    tx.execute(
        "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
         VALUES ($1, $2, $3, $4)",
        &[&id, &json, &slack, &at],
    )?;
    #[cfg(any(test, feature = "testing"))]
    super::log::take_hook(&audit.inner.hooks.on_pending_insert);
    #[cfg(not(any(test, feature = "testing")))]
    let _ = audit;
    Ok(id)
}

impl PostgresAudit {
    /// One effect on `tenant`'s rows and its pending record, in one write transaction committed with
    /// `synchronous_commit = on`; the drain timer is woken after the commit.
    fn recorded<T>(
        &self,
        tenant: &TenantId,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<(T, DecisionRecord, bool), AuditError>,
        bounded: bool,
        now: OffsetDateTime,
    ) -> Result<Recorded<T>, AuditError> {
        // A pending record drains into the default chain: refused for another tenant until a
        // pending row names its chain and the drain and the delete guard follow it (a schema
        // change, owed: see the plan's PR 5). Nothing is written.
        if !tenant.is_default() {
            return Err(crate::chains::not_served(
                tenant,
                "a pending record (it would drain into the default chain)",
            ));
        }
        self.ensure_threads();
        let every = self.inner.checkpointing.as_ref().map(|c| c.every);
        let backend = self.inner.signer_backend();
        let out = self.inner.store.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let (value, record, slack) = f(tx)?;
            let record_id = insert_pending(self, tx, &record, slack, now)?;
            if bounded {
                check_bound(tx, every, backend, &self.inner.trust)?;
                #[cfg(any(test, feature = "testing"))]
                super::log::take_hook(&self.inner.hooks.after_bound_check);
            }
            Ok(Recorded { value, record_id })
        })?;
        self.inner.drain.wake();
        Ok(out)
    }
}

impl PendingRecordsIn for PostgresAudit {
    fn revoke_recorded(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        let t = tenant.as_str();
        self.recorded(
            tenant,
            |tx| {
                let n = super::leases::revoke_in(tx, t, lease, reason, now)?;
                Ok((n, record(n), n > 0))
            },
            false,
            now,
        )
    }

    fn revoke_selected_recorded(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError> {
        let t = tenant.as_str();
        self.recorded(
            tenant,
            |tx| {
                let r = super::leases::revoke_selected_in(tx, t, selector, reason, now)?;
                let rec = record(&r);
                let revoked = !r.revoked.is_empty();
                Ok((r, rec, revoked))
            },
            false,
            now,
        )
    }

    fn refund_recorded(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        let t = tenant.as_str();
        let when = fmt_time(at)?;
        for _ in 0..2 {
            let mut retry = false;
            let out = self.recorded(
                tenant,
                |tx| match super::budgets::refund_in(tx, t, decision_id, &when)? {
                    super::End::Commit(Some(n)) => Ok((n, record(n), false)),
                    super::End::Commit(None) | super::End::Rollback(_) => {
                        retry = true;
                        Err(AuditError::Storage(
                            "the charges changed while they were refunded".into(),
                        ))
                    }
                },
                true,
                at,
            );
            if retry {
                continue;
            }
            return out;
        }
        Err(AuditError::Storage(format!(
            "the charges of decision `{decision_id}` kept changing while it was refunded"
        )))
    }

    fn grant_approval_recorded(
        &self,
        tenant: &TenantId,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError> {
        let t = tenant.as_str();
        self.recorded(
            tenant,
            |tx| {
                let a = super::approvals::decide_in(tx, t, id, true, approver, now)?;
                let rec = record(&a);
                Ok((a, rec, false))
            },
            true,
            now,
        )
    }

    fn pending_records(&self) -> Result<u64, AuditError> {
        self.inner.store.fenced_snapshot(|tx| {
            seq_of(get(
                &tx.query_one("SELECT count(*) FROM audit_pending", &[])?,
                0,
            )?)
        })
    }

    fn wait_recorded(
        &self,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError> {
        self.ensure_threads();
        let deadline = Instant::now() + timeout;
        // A drain on this thread first: the usual case answers at once. Its error is the
        // timer's to retry.
        let _ = self.inner.drain_now();
        loop {
            let seen = *self
                .inner
                .commits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(e) = self.entry_by_record_id(record_id)? {
                return Ok(Some(e));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.inner.drain.wake();
            // Woken by this handle's next commit; another handle's drain is found within
            // the poll.
            let n = self
                .inner
                .commits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *n == seen {
                let _ = self
                    .inner
                    .committed
                    .wait_timeout(n, left.min(WAIT_POLL))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }
}

/// The longest [`PendingRecords::wait_recorded`] waits between two looks.
const WAIT_POLL: Duration = Duration::from_millis(50);
