//! The chains of the tenants other than the default on Postgres (ADR-0039 section 6; plan
//! PR 5, part 5a): the chain engine's transaction over schema 14's tenant tables and
//! [`AuditChainsIn`] for [`PostgresAudit`].
//!
//! **Two fixed table sets.** The default chain is `audit`, `checkpoints`, `audit_anchors` and
//! the one row of `audit_head` (`log.rs`, unchanged). A tenant's chain is its rows of
//! `tenant_audit`, `tenant_checkpoints` and `tenant_audit_anchors`, its own row of
//! `tenant_audit_heads`, and its row of `chain_meta`. Every statement here names those tables
//! literally and binds the tenant; no table name is built from input.
//!
//! **One transaction per append**, as for the default chain, but begun for the tenant
//! (`Scope::Tenant`: row-level security lets it reach that tenant's rows only), in this order:
//! the fence; the chain's `chain_meta` row and its head at genesis made when missing (each an
//! `INSERT ... ON CONFLICT DO NOTHING`, so two first appends do not both make it); the head
//! locked `FOR UPDATE` (so the appends of one tenant run one at a time, and those of two
//! tenants do not wait on each other); the records that fit under the bound chained in Rust
//! ([`chain_engine::append_in`]); one multi-row `INSERT` and the head moved; `COMMIT`. The
//! triggers of `tenant_chains.sql` check each row against its own tenant's head, genesis and
//! name. A failed `COMMIT` is settled as the default chain's ([`chain_engine::settle_commit`]).
//!
//! What this release does not do for a tenant's chain is refused with
//! [`AuditError::ChainNotServed`]: the pending records and change units (`pending.rs`,
//! `recorded.rs`), the wait at the bound for a signer (a tenant's chain has no automatic
//! checkpoints yet), the prune and its anchors, the export.

use attenuo_core::{DecisionRecord, TenantId};
use time::OffsetDateTime;

use super::log::{entry_of, seq_of, storable, PostgresAudit};
use super::pool::Deadline;
use super::trust::{self, Trust};
use super::{big, get, limit, PostgresLeaseStore, Tx};
use crate::chain::{ChainRef, CHAIN_GENESIS_VERSION};
use crate::chain_engine::{
    self, ChainTx, CheckpointTx, CommitFailure, Committed, HeadCheckpoint, Uncertain,
};
use crate::chains::{not_served, stamped, tenant_chain, AuditChainsIn};
use crate::checkpoint::{
    verify_with_checkpoints_in, version_problem, Checkpoint, CheckpointKeys, SignedVerifyReport,
    Start,
};
use crate::error::AuditError;
use crate::log::{verify_entries_in, AuditEntry, VerifyReport};
use crate::pending::ChainOptions;

/// The columns of a tenant's entry, in the order [`entry_of`] reads them.
macro_rules! tenant_entry_columns {
    () => {
        "seq, prev_hash, entry_hash, decision, reason, originating_subject, agents, \
         chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
         policy_ids, record_json, kind, chain_id"
    };
}

/// Rows one page of a tenant chain's verify reads.
const VERIFY_PAGE: i64 = 1000;

/// The chain engine's view of one transaction on the chain of one tenant, begun for that
/// tenant. As `PgChainTx` for the default chain: the head is read once (locked in a write
/// transaction) and kept; rows are buffered and written by [`PgTenantTx::flush`] before any
/// other read and before the commit.
pub(super) struct PgTenantTx<'a, 'c> {
    tx: &'a mut Tx<'c>,
    chain: &'a ChainRef,
    tenant: &'a TenantId,
    trust: &'a Trust,
    /// A write transaction: the head is made when missing and locked `FOR UPDATE`.
    lock: bool,
    head: Option<(u64, String)>,
    last: Option<u64>,
    rows: Vec<(AuditEntry, String)>,
}

impl<'a, 'c> PgTenantTx<'a, 'c> {
    /// `None` for the default chain, which is never read or written through this.
    pub(super) fn new(
        tx: &'a mut Tx<'c>,
        chain: &'a ChainRef,
        trust: &'a Trust,
        lock: bool,
    ) -> Option<Self> {
        let tenant = chain.tenant()?;
        Some(Self {
            tx,
            chain,
            tenant,
            trust,
            lock,
            head: None,
            last: None,
            rows: Vec::new(),
        })
    }

    fn epoch(&self) -> Result<i64, AuditError> {
        self.tx.epoch.ok_or_else(|| {
            AuditError::Storage(
                "tenant audit rows written in a transaction without the fence".into(),
            )
        })
    }

    /// The head of the chain: in a write transaction made at genesis when missing (with its
    /// `chain_meta` row) and locked `FOR UPDATE`; in a read, `(0, genesis)` when missing.
    fn read_head(&mut self) -> Result<(u64, String), AuditError> {
        let t = self.tenant.as_str();
        if self.lock {
            let epoch = self.epoch()?;
            let genesis = self.chain.genesis_hash();
            let version = i32::try_from(CHAIN_GENESIS_VERSION).unwrap_or(i32::MAX);
            self.tx.execute(
                "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq) \
                 VALUES ($1, $2, 1) ON CONFLICT (tenant) DO NOTHING",
                &[&t, &version],
            )?;
            self.tx.execute(
                "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ($1, 0, $2, $3) ON CONFLICT (tenant) DO NOTHING",
                &[&t, &genesis, &epoch],
            )?;
            let row = self.tx.query_one(
                "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1 FOR UPDATE",
                &[&t],
            )?;
            return Ok((seq_of(get(&row, 0)?)?, get(&row, 1)?));
        }
        match self.tx.query_opt(
            "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1",
            &[&t],
        )? {
            Some(row) => Ok((seq_of(get(&row, 0)?)?, get(&row, 1)?)),
            None => Ok((0, self.chain.genesis_hash())),
        }
    }

    /// Write the buffered rows, in seq order, and move this tenant's head over them: exactly
    /// one head row, the tenant's, or the transaction fails.
    pub(super) fn flush(&mut self) -> Result<(), AuditError> {
        if self.rows.is_empty() {
            return Ok(());
        }
        let epoch = self.epoch()?;
        let n = self.rows.len();
        let mut seq = Vec::with_capacity(n);
        let mut prev = Vec::with_capacity(n);
        let mut hash = Vec::with_capacity(n);
        let mut id = Vec::with_capacity(n);
        let mut at = Vec::with_capacity(n);
        let mut decision = Vec::with_capacity(n);
        let mut reason = Vec::with_capacity(n);
        let mut subject = Vec::with_capacity(n);
        let mut agents = Vec::with_capacity(n);
        let mut depth = Vec::with_capacity(n);
        let mut digest = Vec::with_capacity(n);
        let mut leases = Vec::with_capacity(n);
        let mut server = Vec::with_capacity(n);
        let mut tool = Vec::with_capacity(n);
        let mut args = Vec::with_capacity(n);
        let mut session: Vec<Option<String>> = Vec::with_capacity(n);
        let mut policies = Vec::with_capacity(n);
        let mut json = Vec::with_capacity(n);
        let mut kind = Vec::with_capacity(n);
        let mut chain: Vec<Option<String>> = Vec::with_capacity(n);
        for (e, j) in &self.rows {
            let r = &e.record;
            seq.push(big(e.seq, "seq")?);
            prev.push(e.prev_hash.clone());
            hash.push(e.entry_hash.clone());
            id.push(r.id.to_string());
            at.push(super::fmt_time(r.at)?);
            decision.push(r.decision.as_str().to_owned());
            reason.push(r.reason.clone());
            subject.push(r.originating_subject.clone());
            agents.push(serde_json::to_string(&r.agents)?);
            depth.push(i64::try_from(r.chain_depth).unwrap_or(i64::MAX));
            digest.push(r.chain_digest.clone());
            leases.push(serde_json::to_string(&r.leases)?);
            server.push(r.server.clone());
            tool.push(r.tool.clone());
            args.push(r.arguments_digest.clone());
            session.push(r.session_id.clone());
            policies.push(serde_json::to_string(&r.policy_ids)?);
            json.push(j.clone());
            kind.push(r.kind.as_str().to_owned());
            chain.push(r.chain_id.clone());
        }
        let t = self.tenant.as_str();
        self.tx.execute(
            "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, \
             decision, reason, originating_subject, agents, chain_depth, chain_digest, leases, \
             server, tool, arguments_digest, session_id, policy_ids, record_json, kind, \
             chain_id, epoch) \
             SELECT $22::text, u.*, $21 FROM unnest($1::bigint[], $2::text[], $3::text[], \
             $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], \
             $10::bigint[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], \
             $16::text[], $17::text[], $18::text[], $19::text[], $20::text[]) AS u ORDER BY 2",
            &[
                &seq, &prev, &hash, &id, &at, &decision, &reason, &subject, &agents, &depth,
                &digest, &leases, &server, &tool, &args, &session, &policies, &json, &kind, &chain,
                &epoch, &t,
            ],
        )?;
        let (top, top_hash) = self
            .head
            .clone()
            .ok_or_else(|| AuditError::Storage("tenant rows chained without the head".into()))?;
        let top = big(top, "seq")?;
        let moved = self.tx.execute(
            "UPDATE tenant_audit_heads SET seq = $1, entry_hash = $2, epoch = $3 \
             WHERE tenant = $4",
            &[&top, &top_hash, &epoch, &t],
        )?;
        if moved != 1 {
            return Err(AuditError::Storage(format!(
                "the audit head of tenant `{t}` was not moved ({moved} rows)"
            )));
        }
        self.rows.clear();
        Ok(())
    }
}

impl ChainTx for PgTenantTx<'_, '_> {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        if let Some(h) = &self.head {
            return Ok(h.clone());
        }
        let h = self.read_head()?;
        self.head = Some(h.clone());
        Ok(h)
    }

    /// The newest checkpoint of the chain at or below its head that verifies under a key
    /// this handle trusts (`Trust::tenant_checkpoint`), among the newest [`SCAN_MAX`] rows: a
    /// row nobody signed does not shorten the unsigned tail.
    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        if let Some(l) = self.last {
            return Ok(l);
        }
        let (head, _) = self.head_link()?;
        let newest = trust::tenant_newest_signed_seq(self.tx, self.trust, self.chain, head)?;
        self.last = Some(newest);
        Ok(newest)
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        storable(record_json)?;
        self.head_link()?;
        self.head = Some((entry.seq, entry.entry_hash.clone()));
        self.rows.push((entry.clone(), record_json.to_owned()));
        Ok(())
    }

    /// Only a checkpoint of this chain whose signature verifies.
    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        self.flush()?;
        trust::tenant_signed_checkpoint_at(self.tx, self.trust, self.chain, seq)
    }

    /// A checkpoint that is not a version 2 checkpoint of this chain's tenant is refused
    /// before anything is written. A row at its seq that does not verify is refused, as for
    /// the default chain.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        if let Some(problem) = version_problem(self.chain, cp.tenant.as_deref()) {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.flush()?;
        self.head_link()?;
        let n = trust::tenant_insert_checkpoint(self.tx, self.chain, cp)?;
        if n {
            let newest = self.last.unwrap_or(0).max(cp.seq);
            self.last = Some(newest);
            return Ok(true);
        }
        if self.checkpoint_at(cp.seq)?.is_none() {
            return Err(AuditError::Corrupt {
                seq: cp.seq,
                detail: chain_engine::fault::STORED_UNTRUSTED.into(),
            });
        }
        Ok(false)
    }
}

impl CheckpointTx for PgTenantTx<'_, '_> {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        self.flush()?;
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        let t = self.tenant.as_str();
        self.tx
            .query_opt(
                concat!(
                    "SELECT ",
                    tenant_entry_columns!(),
                    " FROM tenant_audit WHERE tenant = $1 AND seq = $2"
                ),
                &[&t, &seq],
            )?
            .map(|r| entry_of(&r))
            .transpose()
    }

    /// A tenant's chain has no anchor in this release (its insert is refused).
    fn newest_anchor(&mut self) -> Result<Option<crate::prune::StoredAnchor>, AuditError> {
        Ok(None)
    }
}

impl PostgresAudit {
    /// One append transaction on the chain of `chain`'s tenant (see the module docs).
    fn commit_tenant(
        &self,
        chain: &ChainRef,
        tenant: &TenantId,
        records: Vec<DecisionRecord>,
        slack: bool,
    ) -> Committed {
        let inner = &self.inner;
        let _gate = inner
            .gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = &inner.store;
        let mut conn = match store.pool.get() {
            Ok(c) => c,
            Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
        };
        let deadline = Deadline::after(store.io_timeout());
        let mut tx = match store.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL READ COMMITTED",
            super::Scope::Tenant(tenant),
        ) {
            Ok(tx) => tx,
            Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
        };
        let every = inner.every();
        let mut records = Some(records);
        let body = (|| -> Result<chain_engine::Appended, CommitFailure> {
            let not = |e: AuditError, r: &mut Option<Vec<DecisionRecord>>| {
                CommitFailure::NotCommitted(e, r.take().unwrap_or_default())
            };
            store
                .fence(&mut tx, true)
                .map_err(|e| not(e, &mut records))?;
            let Some(mut ctx) = PgTenantTx::new(&mut tx, chain, &inner.trust, true) else {
                return Err(not(
                    AuditError::ChainNotServed("the default chain is not a tenant chain".into()),
                    &mut records,
                ));
            };
            let appended =
                chain_engine::append_in(&mut ctx, records.take().unwrap_or_default(), every, slack)
                    .map_err(CommitFailure::from)?;
            let back = |appended: chain_engine::Appended| {
                let mut r: Vec<DecisionRecord> =
                    appended.entries.into_iter().map(|e| e.record).collect();
                r.extend(appended.rest);
                r
            };
            if let Err(e) = ctx.flush() {
                return Err(CommitFailure::NotCommitted(e, back(appended)));
            }
            if !store.leader_fence().admitted_here() {
                let e = AuditError::LeaderFenced {
                    epoch: store.leader_fence().held_epoch(),
                };
                return Err(CommitFailure::NotCommitted(e, back(appended)));
            }
            Ok(appended)
        })();
        let appended = match body {
            Ok(a) => a,
            Err(e) => {
                let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
                return Err(e);
            }
        };
        if appended.entries.is_empty() {
            let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
            return Ok((appended.entries, appended.rest));
        }
        let (left_open, error) = match inner.send_commit(&mut tx, None) {
            Ok(()) => return Ok((appended.entries, appended.rest)),
            Err(e) => e,
        };
        drop(tx);
        drop(conn);
        let last: Vec<AuditEntry> = appended.entries.last().cloned().into_iter().collect();
        let found = self.lookup_tenant(tenant, &last);
        let outcome = chain_engine::settle_commit(&last, left_open, found);
        tracing::error!(
            chain = %chain,
            head = appended.head,
            error = %error,
            outcome = ?outcome,
            "attenuo-audit: a tenant chain's commit failed with its outcome open"
        );
        Err(CommitFailure::Uncertain(Uncertain {
            outcome,
            error,
            written: appended.entries.len(),
            rest: appended.rest.len(),
        }))
    }

    /// `(seq, entry_hash)` of the row of `tenant`'s chain that holds the record id of the
    /// first of `entries` at its seq, or else the first such row, read in a new transaction
    /// of that tenant.
    fn lookup_tenant(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
    ) -> Result<Option<(u64, String)>, AuditError> {
        let Some(first) = entries.first() else {
            return Ok(None);
        };
        let id = first.record.id.to_string();
        let seq = big(first.seq, "seq")?;
        let t = tenant.as_str();
        self.inner.store.tenant_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = $1 AND record_id = $2 \
                 ORDER BY seq = $3 DESC, seq LIMIT 1",
                &[&t, &id, &seq],
            )?
            .map(|r| Ok((seq_of(get(&r, 0)?)?, get(&r, 1)?)))
            .transpose()
        })
    }

    /// `(head seq, newest row seq, checkpoints as stored)` of `tenant`'s chain, in one fenced
    /// snapshot of that tenant. An anchor of the chain (none is ever written in this release)
    /// is a fault.
    fn tenant_verify_snapshot(
        &self,
        tenant: &TenantId,
    ) -> Result<(u64, u64, Vec<Checkpoint>), AuditError> {
        let chain = tenant_chain(tenant)?;
        let t = tenant.as_str();
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let r = tx.query_one(
                "SELECT (SELECT seq FROM tenant_audit_heads WHERE tenant = $1), \
                 (SELECT COALESCE(max(seq), 0) FROM tenant_audit WHERE tenant = $1)",
                &[&t],
            )?;
            let head = get::<Option<i64>>(&r, 0)?.map_or(Ok(0), seq_of)?;
            let top = seq_of(get(&r, 1)?)?;
            let (rows, anchors) = trust::tenant_rows_for_verify(tx, &chain)?;
            if anchors > 0 {
                return Err(AuditError::Corrupt {
                    seq: 0,
                    detail: format!(
                        "the chain of tenant `{tenant}` holds an anchor, which this version \
                         never writes"
                    ),
                });
            }
            let cps = rows
                .into_iter()
                .map(trust::Unverified::for_verify)
                .collect();
            Ok((head, top, cps))
        })
    }

    /// Every entry of `tenant`'s chain with `seq <= head`, in order, a page at a time, each
    /// page in its own fenced snapshot of the tenant; then, as for the default chain, a break
    /// where the walk ends below the head or the table holds a row past it.
    fn tenant_entries_through<'a>(
        &'a self,
        tenant: &'a TenantId,
        head: u64,
        newest: u64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + 'a {
        let mut next: i64 = 1;
        let upper = bound_of(head);
        let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
            std::collections::VecDeque::new();
        let mut done = false;
        let mut checked = false;
        let mut last: u64 = 0;
        std::iter::from_fn(move || loop {
            if let Some(item) = page.pop_front() {
                return Some(item);
            }
            if done {
                if !checked {
                    checked = true;
                    if last < head {
                        return Some(Err(AuditError::Corrupt {
                            seq: last + 1,
                            detail: format!(
                                "the audit head of tenant `{tenant}` names seq {head}, but its \
                                 chain ends at seq {last}"
                            ),
                        }));
                    }
                    if newest > head {
                        return Some(Err(AuditError::Corrupt {
                            seq: head + 1,
                            detail: format!(
                                "the chain of tenant `{tenant}` holds seq {newest}, past its \
                                 head at seq {head}"
                            ),
                        }));
                    }
                }
                return None;
            }
            let t = tenant.as_str();
            let read = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
                tx.query(
                    concat!(
                        "SELECT ",
                        tenant_entry_columns!(),
                        " FROM tenant_audit WHERE tenant = $1 AND seq >= $2 AND seq <= $3 \
                         ORDER BY seq LIMIT $4"
                    ),
                    &[&t, &next, &upper, &VERIFY_PAGE],
                )
            });
            match read {
                Ok(rows) => {
                    let n = rows.len();
                    for row in &rows {
                        match get::<i64>(row, 0) {
                            Ok(seq) => {
                                next = seq.saturating_add(1);
                                last = u64::try_from(seq).unwrap_or(last);
                            }
                            Err(e) => {
                                page.push_back(Err(e));
                                done = true;
                                break;
                            }
                        }
                        page.push_back(entry_of(row));
                    }
                    if i64::try_from(n).unwrap_or(i64::MAX) < VERIFY_PAGE || next > upper {
                        done = true;
                    }
                }
                Err(e) => {
                    done = true;
                    checked = true;
                    page.push_back(Err(e));
                }
            }
        })
    }
}

/// A seq as a `bigint`, saturating.
fn bound_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl AuditChainsIn for PostgresAudit {
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        let record = stamped(&chain, record)?;
        let mut out = chain_engine::append_batch(
            vec![record],
            &[opts.slack],
            |records, slack| self.commit_tenant(&chain, tenant, records, slack),
            || {
                Err(not_served(
                    tenant,
                    "a wait at the bound of unsigned entries (ask for a checkpoint of the \
                     chain's head)",
                ))
            },
        );
        out.pop()
            .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()))
    }

    fn chain_head(&self, tenant: &TenantId) -> Result<Option<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let t = tenant.as_str();
        let row = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            tx.query_opt(
                concat!(
                    "SELECT ",
                    tenant_entry_columns!(),
                    " FROM tenant_audit WHERE tenant = $1 AND seq = \
                     (SELECT seq FROM tenant_audit_heads WHERE tenant = $1)"
                ),
                &[&t],
            )
        })?;
        row.map(|r| entry_of(&r)).transpose()
    }

    fn chain_range(
        &self,
        tenant: &TenantId,
        from_seq: u64,
        n: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let t = tenant.as_str();
        let from = bound_of(from_seq);
        let rows = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    tenant_entry_columns!(),
                    " FROM tenant_audit WHERE tenant = $1 AND seq >= $2 AND seq <= \
                     (SELECT seq FROM tenant_audit_heads WHERE tenant = $1) \
                     ORDER BY seq LIMIT $3"
                ),
                &[&t, &from, &limit(n)],
            )
        })?;
        rows.iter().map(entry_of).collect()
    }

    fn chain_verify(&self, tenant: &TenantId) -> Result<VerifyReport, AuditError> {
        let chain = tenant_chain(tenant)?;
        let (head, top, _) = self.tenant_verify_snapshot(tenant)?;
        verify_entries_in(&chain, self.tenant_entries_through(tenant, head, top))
    }

    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let chain = tenant_chain(tenant)?;
        let (head, top, checkpoints) = self.tenant_verify_snapshot(tenant)?;
        verify_with_checkpoints_in(
            &chain,
            self.tenant_entries_through(tenant, head, top),
            &checkpoints,
            keys,
            Start::Genesis,
        )
    }

    /// The head and what it owes read in a fenced snapshot of the tenant, signed with no
    /// transaction open, stored in a write transaction of the tenant behind the fence. Not
    /// handed to the checkpoint hook: the sink keeps one prefix per chain only from part 5c
    /// on.
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError> {
        let chain = tenant_chain(tenant)?;
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        let trust = &self.inner.trust;
        let owed = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let Some(mut ctx) = PgTenantTx::new(tx, &chain, trust, false) else {
                return Err(AuditError::ChainNotServed("not a tenant chain".into()));
            };
            chain_engine::head_target_in(&mut ctx, &chain, now)
        })?;
        let target = match owed {
            HeadCheckpoint::Stored(cp) => return Ok(cp),
            HeadCheckpoint::Owed(t) => t,
        };
        let signer = c.signer();
        let cp = chain_engine::sign_target_in(&signer, &chain, &target, None)?;
        let kid = signer.kid();
        self.inner.store.tenant_write(tenant, |tx| {
            let Some(mut ctx) = PgTenantTx::new(tx, &chain, trust, true) else {
                return Err(AuditError::ChainNotServed("not a tenant chain".into()));
            };
            chain_engine::store_signed(&mut ctx, &cp, &kid).map(|(stored, _)| stored)
        })
    }

    /// Only the checkpoints whose signature verifies under a key this handle trusts.
    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        let chain = tenant_chain(tenant)?;
        let (lo, hi) = (bound_of(from), bound_of(to));
        let trust = &self.inner.trust;
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            trust::tenant_signed_between(tx, trust, &chain, lo, hi)
        })
    }
}
