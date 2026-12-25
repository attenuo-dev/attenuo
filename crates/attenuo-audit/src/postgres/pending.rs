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

use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, TenantId};
use time::OffsetDateTime;

use super::log::{seq_of, PgChainTx, PostgresAudit, MAX_DRAIN};
use super::tenant_chain::PgTenantTx;
use super::trust::Trust;
use super::{fmt_time, get, Tx, Writer};
use crate::approval::{Approval, Approver};
use tokio_postgres::Row;

use crate::audit_store::AuditLog;
use crate::chain::ChainRef;
use crate::chain_engine::{self, ChainTx, Item};
use crate::error::{AuditError, SealingFault};
use crate::lease::{LeaseSelector, SelectorRevocation};
use crate::log::AuditEntry;
use crate::pending::{PendingRecordsIn, Recorded};
use crate::record_seal::{stays_clear, Ready};
use crate::seal::RecordEnvelope;
use crate::sealed_rows::revoke_until_stable;
use crate::{ordinary_tail_limit, slack_eligible, slack_tail_limit};

/// The pending rows an append drained.
#[derive(Default)]
pub(super) struct Drained {
    /// Their `id`s, to delete once their entries are inserted.
    pub(super) ids: Vec<i64>,
    /// Their entries, in chain order.
    pub(super) entries: Vec<AuditEntry>,
}

/// The pending rows of one chain's transaction: those of its tenant only (`audit_pending`'s
/// `tenant`, schema 15), each drained into that chain and no other.
pub(super) trait DrainTx: ChainTx {
    /// The tenant's pending rows the statement sees, `(id, record_id, record_json, slack)`:
    /// at most [`MAX_DRAIN`] ordinary rows and [`MAX_DRAIN`] slack rows, in id order.
    fn pending_rows(&mut self) -> Result<Vec<Row>, AuditError>;

    /// A record id of `ids` that this chain holds already, if any.
    fn chained_already(&mut self, ids: &[String]) -> Result<Option<String>, AuditError>;

    /// Delete the tenant's pending rows `ids`: how many went.
    fn delete_pending(&mut self, ids: &[i64]) -> Result<u64, AuditError>;
}

/// The pending rows of `tenant` (see [`DrainTx::pending_rows`]).
fn pending_rows_of(tx: &mut Tx<'_>, tenant: &str) -> Result<Vec<Row>, AuditError> {
    tx.query(
        "SELECT id, record_id, record_json, slack FROM ( \
           (SELECT id, record_id, record_json, slack FROM audit_pending \
            WHERE tenant = $2 AND NOT slack ORDER BY id LIMIT $1) \
           UNION ALL \
           (SELECT id, record_id, record_json, slack FROM audit_pending \
            WHERE tenant = $2 AND slack ORDER BY id LIMIT $1)) p ORDER BY id",
        &[&MAX_DRAIN, &tenant],
    )
}

/// Delete the pending rows `ids` of `tenant`: how many went.
fn delete_pending_of(tx: &mut Tx<'_>, tenant: &str, ids: &[i64]) -> Result<u64, AuditError> {
    let ids = ids.to_vec();
    tx.execute(
        "DELETE FROM audit_pending WHERE tenant = $2 AND id = ANY($1)",
        &[&ids, &tenant],
    )
}

impl DrainTx for PgChainTx<'_, '_> {
    fn pending_rows(&mut self) -> Result<Vec<Row>, AuditError> {
        pending_rows_of(self.tx, attenuo_core::tenant::DEFAULT_TENANT)
    }

    fn chained_already(&mut self, ids: &[String]) -> Result<Option<String>, AuditError> {
        self.tx
            .query_opt(
                "SELECT record_id FROM audit WHERE record_id = ANY($1) LIMIT 1",
                &[&ids],
            )?
            .map(|r| get(&r, 0))
            .transpose()
    }

    fn delete_pending(&mut self, ids: &[i64]) -> Result<u64, AuditError> {
        delete_pending_of(self.tx, attenuo_core::tenant::DEFAULT_TENANT, ids)
    }
}

impl DrainTx for PgTenantTx<'_, '_> {
    fn pending_rows(&mut self) -> Result<Vec<Row>, AuditError> {
        let t = self.tenant_name().to_owned();
        pending_rows_of(self.tx_mut(), &t)
    }

    fn chained_already(&mut self, ids: &[String]) -> Result<Option<String>, AuditError> {
        let t = self.tenant_name().to_owned();
        self.tx_mut()
            .query_opt(
                "SELECT record_id FROM tenant_audit WHERE tenant = $2 AND record_id = ANY($1) \
                 LIMIT 1",
                &[&ids, &t],
            )?
            .map(|r| get(&r, 0))
            .transpose()
    }

    fn delete_pending(&mut self, ids: &[i64]) -> Result<u64, AuditError> {
        let t = self.tenant_name().to_owned();
        delete_pending_of(self.tx_mut(), &t, ids)
    }
}

/// Drain the pending rows of `ctx`'s tenant that fit under the bound into its chain (see the
/// module docs). The head is locked already.
///
/// # Errors
///
/// A store fault, or [`AuditError::Corrupt`] for a pending row that does not decode or names
/// another record id: the append fails, and the row stays.
///
/// With `sealed`, the chain's records are sealed (`crate::record_seal`): each row was sealed
/// when it was written, or is one its chain takes in the clear, and any other row is refused.
/// The slack of a sealed row is believed only where its header says a lease revocation that
/// was allowed, which is all the header tells of the record.
///
/// Nothing is drained while an imported chain waits for the first record of its own section:
/// that record goes first, and the append after it drains the rows.
pub(super) fn drain_in<T: DrainTx>(
    ctx: &mut T,
    every: Option<u64>,
    sealed: bool,
) -> Result<Drained, AuditError> {
    if chain_engine::awaits_import_record(ctx)? {
        return Ok(Drained::default());
    }
    let (head, _) = ctx.head_link()?;
    let rows = ctx.pending_rows()?;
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
        let item = checked_item(id, &record_id, &json, sealed)?;
        // Entry `s` is taken while `s - last` is below the limit, as `append_in` counts.
        let fits = match limits {
            None => true,
            Some((ordinary, slack_limit)) => {
                let limit = if slack && may_slack(&item) {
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
            records.push(item);
        }
    }
    if records.is_empty() {
        return Ok(Drained::default());
    }
    // A pending record whose id is in the log already is not chained a second time: its row
    // was written beside one that is there (fail closed, as for a row that does not decode).
    let taken: Vec<String> = records.iter().map(|r| r.record.id.to_string()).collect();
    if let Some(id) = ctx.chained_already(&taken)? {
        return Err(AuditError::Corrupt {
            seq: 0,
            detail: format!("pending record {id} is in the audit log already"),
        });
    }
    let appended = chain_engine::append_in(ctx, records, None, chain_engine::Bound::Ordinary)
        .map_err(|(e, _)| e)?;
    Ok(Drained {
        ids,
        entries: appended.entries,
    })
}

/// What the pending row `id` holds, whose record is `record_id`.
///
/// # Errors
///
/// [`AuditError::Corrupt`], as [`drain_in`].
fn checked_item(id: i64, record_id: &str, json: &str, sealed: bool) -> Result<Item, AuditError> {
    let corrupt = |why: String| AuditError::Corrupt {
        seq: 0,
        detail: format!("pending record {id} {why}"),
    };
    let item = item_of(json).map_err(|e| corrupt(format!("does not decode: {e}")))?;
    if sealed && !item.is_sealed() && !stays_clear(&item.record) {
        return Err(corrupt("is not sealed, in a log of sealed records".into()));
    }
    if item.record.id.to_string() != record_id {
        return Err(corrupt("names another record id".into()));
    }
    Ok(item)
}

/// Drain every pending row of the default tenant into the default chain, in `ctx`'s write
/// transaction, with no bound of unsigned entries: for an offline command, which has no signer.
/// The records are clear ones.
///
/// # Errors
///
/// As [`drain_in`].
pub(super) fn drain_all(ctx: &mut PgChainTx<'_, '_>) -> Result<(), AuditError> {
    loop {
        let drained = drain_in(ctx, None, false)?;
        if drained.ids.is_empty() {
            return Ok(());
        }
        ctx.flush()?;
        delete_drained(ctx, &drained.ids)?;
    }
}

/// Whether [`drain_all`] could drain the pending rows, read in the platform scope: each decodes,
/// is the default tenant's, and is in no chain yet. Nothing is written.
///
/// # Errors
///
/// [`AuditError::Corrupt`] for the first row that could not be drained; a store fault.
pub(super) fn can_drain(tx: &mut Tx<'_>) -> Result<(), AuditError> {
    let mut after: i64 = 0;
    loop {
        let rows = tx.query(
            "SELECT p.id, p.record_id, p.record_json, p.tenant, \
             EXISTS (SELECT 1 FROM audit a WHERE a.record_id = p.record_id) \
             FROM audit_pending p WHERE p.id > $1 ORDER BY p.id LIMIT $2",
            &[&after, &MAX_DRAIN],
        )?;
        let Some(last) = rows.last() else {
            return Ok(());
        };
        after = get(last, 0)?;
        for row in &rows {
            let id: i64 = get(row, 0)?;
            let (record_id, json): (String, String) = (get(row, 1)?, get(row, 2)?);
            let (tenant, chained): (String, bool) = (get(row, 3)?, get(row, 4)?);
            let why = if tenant != attenuo_core::tenant::DEFAULT_TENANT {
                "is not the default tenant's"
            } else if checked_item(id, &record_id, &json, false)?.is_sealed() {
                "is sealed, and encryption was never turned on"
            } else if chained {
                "is in the audit log already"
            } else {
                continue;
            };
            return Err(AuditError::Corrupt {
                seq: 0,
                detail: format!("pending record {id} {why}"),
            });
        }
    }
}

/// What a pending row holds: a record's canonical JSON, or a sealed record's envelope.
fn item_of(json: &str) -> Result<Item, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if value.get("sealed").is_some() {
        let envelope = RecordEnvelope::parse(json).map_err(|e| e.to_string())?;
        return Item::of_envelope(envelope).map_err(|e| e.to_string());
    }
    let record: DecisionRecord = serde_json::from_str(json).map_err(|e| e.to_string())?;
    Ok(record.into())
}

/// Whether the pending record may use the slack its row asks for.
fn may_slack(item: &Item) -> bool {
    let r = &item.record;
    if item.is_sealed() {
        r.kind == RecordKind::LeaseRevoke && r.decision == Decision::Allow
    } else {
        slack_eligible(r)
    }
}

/// Delete the drained pending rows, in the append's transaction, after their entries.
///
/// # Errors
///
/// A store fault, or [`AuditError::Storage`] when not every row was there to delete.
pub(super) fn delete_drained<T: DrainTx>(ctx: &mut T, ids: &[i64]) -> Result<(), AuditError> {
    if ids.is_empty() {
        return Ok(());
    }
    let n = ctx.delete_pending(ids)?;
    if usize::try_from(n).ok() != Some(ids.len()) {
        return Err(AuditError::Storage(format!(
            "{} pending records were drained, {n} deleted",
            ids.len()
        )));
    }
    Ok(())
}

/// The bound of a refund or a grant (see the module docs), in its transaction, on the chain
/// of `tenant`: that chain's unsigned tail and that tenant's pending rows only.
///
/// # Errors
///
/// [`AuditError::Signer`] (kind `unavailable`) at the bound; a store fault.
pub(super) fn check_bound(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    every: Option<u64>,
    backend: &'static str,
    trust: &Trust,
) -> Result<(), AuditError> {
    let Some(every) = every.filter(|e| *e > 0) else {
        return Ok(());
    };
    let (head, pending, last) = if tenant.is_default() {
        tx.lock_keys([("audit_pending_bound", vec![])])?;
        tx.query_one("SELECT seq FROM audit_head WHERE id = 1 FOR SHARE", &[])?;
        // New statements, so new snapshots, taken with the head locked.
        let r = tx.query_one(
            "SELECT (SELECT seq FROM audit_head WHERE id = 1), \
             (SELECT count(*) FROM audit_pending WHERE tenant = $1)",
            &[&attenuo_core::tenant::DEFAULT_TENANT],
        )?;
        let head = seq_of(get(&r, 0)?)?;
        let pending = seq_of(get(&r, 1)?)?;
        (head, pending, super::trust::newest_signed_seq(tx, trust)?)
    } else {
        // The tenant's own lock and head: one tenant's refunds wait for its own appends, not
        // for another's.
        tx.lock_keys([("audit_pending_bound", vec![tenant.as_str()])])?;
        let chain = ChainRef::of(tenant);
        let (head, last) = {
            let mut ctx = PgTenantTx::new(tx, &chain, trust, true).ok_or_else(|| {
                AuditError::ChainNotServed("the default chain is not a tenant chain".into())
            })?;
            let (head, _) = ctx.head_link()?;
            (head, ctx.newest_checkpoint_seq()?)
        };
        let t = tenant.as_str();
        let r = tx.query_one(
            "SELECT count(*) FROM audit_pending WHERE tenant = $1",
            &[&t],
        )?;
        (head, seq_of(get(&r, 0)?)?, last)
    };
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

/// Insert the pending row of `record` for `tenant`, in the effect's transaction: its record
/// id. The record of a tenant other than the default names it already (`recorded`).
fn insert_pending(
    audit: &PostgresAudit,
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    record: &Item,
    slack: bool,
    now: OffsetDateTime,
) -> Result<String, AuditError> {
    // The record format gate, before the row is durable: a record of a format above the
    // store's `min_reader_version` never becomes a pending row that a drain would then refuse.
    if record.format_version() > attenuo_core::RECORD_FORMAT_FIRST {
        let min = super::log::min_reader_version_in(tx)?;
        crate::log::check_format(record.format_version(), min)?;
    }
    let (id, json) = (record.record.id.to_string(), record.stored_json());
    super::log::storable(&json)?;
    let at = fmt_time(now)?;
    let t = tenant.as_str();
    tx.execute(
        "INSERT INTO audit_pending (tenant, record_id, record_json, slack, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
        &[&t, &id, &json, &slack, &at],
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
        // The record of another tenant names it (its chain's guard and the pending row's
        // insert guard both check it), and its row drains into that tenant's chain only.
        let chain = if tenant.is_default() {
            None
        } else {
            Some(crate::chains::tenant_chain(tenant)?)
        };
        let stamp = |r: DecisionRecord| -> Result<DecisionRecord, AuditError> {
            match &chain {
                None => Ok(r),
                Some(c) => crate::chains::stamped(c, r),
            }
        };
        self.ensure_threads();
        // Sealed when it is written, not when it is drained: a pending row leaves only for the
        // entry that holds the same text. The keys are got ready before the transaction. A
        // revocation goes on without them: its record then holds its header only, or, when they
        // failed for another cause than an outage or a refusal, gives that error, and the caller
        // revokes with no record.
        let of_chain = chain.clone().unwrap_or_else(ChainRef::default_chain);
        let sealing = &self.inner.sealing;
        let keys = || match bounded {
            true => sealing.ready(&of_chain),
            false => Ok(sealing.ready_or_without(&of_chain)),
        };
        let mut seal = keys()?;
        let every = self.inner.checkpointing.as_ref().map(|c| c.every);
        let backend = self.inner.signer_backend();
        // The chain's own trust counts its checkpoints for the bound (plan PR 7).
        let chain_trust = self.inner.trust_of(tenant);
        let mut write = |seal: &Ready, last: bool| {
            self.inner.store.tenant_write(tenant, |tx| {
                tx.batch("SET LOCAL synchronous_commit = on")?;
                let (value, record, slack) = f(tx)?;
                // Decided on the record itself: a sealed one does not show its tool.
                let slack = slack && slack_eligible(&record);
                let record = stamp(record)?;
                let record = if last {
                    seal.last_item(record)?
                } else {
                    seal.item(record)?
                };
                let record_id = insert_pending(self, tx, tenant, &record, slack, now)?;
                if bounded {
                    check_bound(tx, tenant, every, backend, &chain_trust)?;
                    #[cfg(any(test, feature = "testing"))]
                    super::log::take_hook(&self.inner.hooks.after_bound_check);
                }
                Ok(Recorded { value, record_id })
            })
        };
        let out = match write(&seal, false) {
            // The keys were dropped since they were got ready, and nothing was written: once
            // more.
            Err(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            }) if seal.seals() => {
                seal = keys()?;
                write(&seal, true)?
            }
            out => out?,
        };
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
        super::leases::reason_on(&self.inner.store, tenant, reason).run(|reason| {
            self.recorded(
                tenant,
                |tx| {
                    let n = super::leases::revoke_in(tx, t, lease, reason, now)?;
                    Ok((n, record(n), n > 0))
                },
                false,
                now,
            )
        })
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
        let store = &self.inner.store;
        let mut reason = super::leases::reason_on(store, tenant, reason);
        // A pass for index keys made meanwhile writes, with a record of its own, only when it
        // finds a lease: the answer names the first record.
        let mut record_id = None;
        let value = revoke_until_stable(
            selector,
            || store.values(tenant),
            |wanted| {
                if record_id.is_some() {
                    let found = store.tenant_fenced_snapshot(tenant, |tx| {
                        super::leases::selected(tx, t, wanted)
                    })?;
                    if found.matched.is_empty() {
                        return Ok(found);
                    }
                }
                let done = reason.run(|reason| {
                    self.recorded(
                        tenant,
                        |tx| {
                            let r = super::leases::revoke_selected_in(tx, t, wanted, reason, now)?;
                            let rec = record(&r);
                            let revoked = !r.revoked.is_empty();
                            Ok((r, rec, revoked))
                        },
                        false,
                        now,
                    )
                })?;
                record_id.get_or_insert(done.record_id);
                Ok(done.value)
            },
        )
        .map_err(|e| match e {
            // Each pass committed its record with what it revoked.
            AuditError::RevokedInPart {
                recorded,
                unrecorded,
                error,
            } => AuditError::RevokedInPart {
                recorded: [recorded, unrecorded].concat(),
                unrecorded: Vec::new(),
                error,
            },
            e => e,
        })?;
        let record_id = record_id
            .ok_or_else(|| AuditError::Storage("a revocation wrote no pending record".into()))?;
        Ok(Recorded { value, record_id })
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
        let store = &self.inner.store;
        let seen = super::approvals::seen_to_decide(store, tenant, id, now)?;
        store.sealing_write(tenant, |w| {
            self.recorded(
                tenant,
                |tx| {
                    let a =
                        super::approvals::decide_in(tx, tenant, id, true, approver, now, &seen, w)?;
                    let rec = record(&a);
                    Ok((a, rec, false))
                },
                true,
                now,
            )
        })
    }

    fn pending_records(&self, tenant: &TenantId) -> Result<u64, AuditError> {
        let t = tenant.as_str();
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            seq_of(get(
                &tx.query_one(
                    "SELECT count(*) FROM audit_pending WHERE tenant = $1",
                    &[&t],
                )?,
                0,
            )?)
        })
    }

    fn wait_recorded(
        &self,
        tenant: &TenantId,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let chain = if tenant.is_default() {
            None
        } else {
            Some(crate::chains::tenant_chain(tenant)?)
        };
        self.ensure_threads();
        let deadline = Instant::now() + timeout;
        // A drain on this thread first: the usual case answers at once. Its error is the
        // timer's to retry.
        let _ = match &chain {
            None => self.inner.drain_now(),
            Some(c) => self.inner.drain_tenant_now(c, tenant),
        };
        loop {
            let seen = *self
                .inner
                .commits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let found = match tenant.is_default() {
                true => self.entry_by_record_id(record_id)?,
                false => self.tenant_entry_by_record_id(tenant, record_id)?,
            };
            if let Some(e) = found {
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
