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
//! **Signing** (part 5b): the handle's signer serves every tenant's chain in turn after the
//! default chain (`signer.rs`), each chain in transactions of its own tenant. An append at its
//! chain's bound waits for a pass that served that chain; a checkpoint asked for is signed by
//! that signer too, as for the default chain. Each commit hands its head (and boundary) to the
//! signer, and checks the head it chained onto against the one it handed over last
//! ([`SignerState::check_head_chain`](super::signer::SignerState::check_head_chain)). The
//! list of chains is the one read under the platform scope here ([`list_chain_heads`]).
//!
//! The prune, its anchors and the export of a tenant's chain are in `tenant_retention.rs`
//! ([`AuditChainsIn::chain_retention`]). The filtered and indexed reads of a tenant's chain
//! (by filter, by record id, the first of a kind after a seq, a run's issuance records) are
//! here: each reads in one fenced snapshot of its tenant, binds the tenant in its own `WHERE`
//! (not only through row-level security), starts above the tenant's trusted anchor and stops
//! at its head, and checks every row it answers is a record of the tenant. The export cursors
//! of a tenant's chain are in `tenant_export_cursor.rs` (plan PR 12).

use std::collections::BTreeMap;
use std::time::Instant;

use attenuo_core::{DecisionRecord, TenantId};
use time::OffsetDateTime;

use super::chain_key_reads::KeyReads;
use super::deliveries::CHAINS_PER_READ;
use super::log::{entry_of, seq_of, storable, Inner, PostgresAudit};
use super::pool::Deadline;
use super::trust::{self, Trust};
use super::{big, get, limit, PostgresLeaseStore, Tx};
use crate::chain::{ChainMeta, ChainRef, CHAIN_GENESIS_VERSION};
use crate::chain_engine::{
    self, ChainTx, CheckpointTx, CommitFailure, Committed, ImportedBy, Item, Uncertain,
};
use crate::chain_keys::KeyHolders;
use crate::chains::{
    check_import, signed_floor, stamped, tenant_chain, AuditChainsIn, ChainImport, HeadNeeds,
};
use crate::checkpoint::{
    verify_with_checkpoints_in, version_problem, Checkpoint, CheckpointKeys, SignedVerifyReport,
    Start,
};
use crate::error::AuditError;
use crate::log::{verify_entries_in, AuditEntry, VerifyReport, SEALED_MEMBER};
use crate::pending::ChainOptions;
use crate::prune::StoredAnchor;
use crate::record_seal::PageEntry;
use crate::seal::TagField;

/// The columns of a tenant's entry, in the order [`entry_of`] reads them.
macro_rules! tenant_entry_columns {
    () => {
        "seq, prev_hash, entry_hash, decision, reason, originating_subject, agents, \
         chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
         policy_ids, record_json, kind, chain_id"
    };
}

/// What [`PostgresAudit::tenant_verify_snapshot`] reads: the head seq, the newest row's seq,
/// the checkpoints and anchors as stored, and the chain in its stored form.
pub(super) type VerifySnapshot = (u64, u64, Vec<Checkpoint>, Vec<StoredAnchor>, ChainRef);

/// Rows one page of a tenant chain's verify reads.
const VERIFY_PAGE: i64 = 1000;

/// The chain engine's view of one transaction on the chain of one tenant, begun for that
/// tenant. As `PgChainTx` for the default chain: the head is read once (locked in a write
/// transaction) and kept; rows are buffered and written by [`PgTenantTx::flush`] before any
/// other read and before the commit.
pub(super) struct PgTenantTx<'a, 'c> {
    pub(super) tx: &'a mut Tx<'c>,
    pub(super) chain: &'a ChainRef,
    pub(super) tenant: &'a TenantId,
    pub(super) trust: &'a Trust,
    /// How a prune's age check walks the chain's rows (`retention.rs`).
    pub(super) walk: super::retention::AgeWalk,
    /// Set by a prune: the sink whose verified delivery rows make the newest anchor count as
    /// shipped, and what those rows verify under (the store's trust, not the chain's).
    pub(super) deliveries: Option<(&'a str, &'a Trust)>,
    /// A write transaction: the head is made when missing and locked `FOR UPDATE`.
    lock: bool,
    head: Option<(u64, String)>,
    last: Option<u64>,
    rows: Vec<(AuditEntry, String)>,
    /// The chain in its stored form, read with the head ([`PgTenantTx::stored`]).
    stored: Option<ChainRef>,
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
            walk: super::retention::AgeWalk::default(),
            deliveries: None,
            lock,
            head: None,
            last: None,
            rows: Vec::new(),
            stored: None,
        })
    }

    /// The chain in its stored form (its `chain_meta` row, read with its head): what its
    /// rows, checkpoints and anchors are read and checked as. [`ChainRef::of`] before the
    /// chain's first write.
    pub(super) fn stored(&mut self) -> Result<ChainRef, AuditError> {
        self.head_link()?;
        Ok(self
            .stored
            .clone()
            .unwrap_or_else(|| ChainRef::of(self.tenant)))
    }

    /// The tenant's name, for the statements of its pending rows (`pending.rs`).
    pub(super) fn tenant_name(&self) -> &str {
        self.tenant.as_str()
    }

    /// The transaction, for the statements of the tenant's pending rows (`pending.rs`).
    pub(super) fn tx_mut(&mut self) -> &mut Tx<'c> {
        self.tx
    }

    fn epoch(&self) -> Result<i64, AuditError> {
        self.tx.epoch.ok_or_else(|| {
            AuditError::Storage(
                "tenant audit rows written in a transaction without the fence".into(),
            )
        })
    }

    /// The head of the chain: in a write transaction made at genesis when missing (with its
    /// `chain_meta` row) and locked `FOR UPDATE`; in a read, `(0, genesis)` when missing. The
    /// chain's `chain_meta` row is read with it ([`PgTenantTx::stored`]). Neither row is made
    /// when it is there already: the insert's guards would refuse the head of an imported
    /// chain at genesis before `ON CONFLICT` is reached.
    fn read_head(&mut self) -> Result<(u64, String), AuditError> {
        let t = self.tenant.as_str();
        if self.lock {
            let epoch = self.epoch()?;
            let genesis = ChainRef::of(self.tenant).genesis_hash();
            let version = i32::try_from(CHAIN_GENESIS_VERSION).unwrap_or(i32::MAX);
            self.tx.execute(
                "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq) \
                 SELECT $1, $2, 1 \
                 WHERE NOT EXISTS (SELECT 1 FROM chain_meta WHERE tenant = $1) \
                 ON CONFLICT (tenant) DO NOTHING",
                &[&t, &version],
            )?;
            self.tx.execute(
                "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 SELECT $1, 0, $2, $3 \
                 WHERE NOT EXISTS (SELECT 1 FROM tenant_audit_heads WHERE tenant = $1) \
                 ON CONFLICT (tenant) DO NOTHING",
                &[&t, &genesis, &epoch],
            )?;
            // A wait for the head that ends at `lock_timeout` or, first with the defaults,
            // at `statement_timeout` is the chain being busy (503), not a fault.
            let row = self
                .tx
                .query_one(
                    "SELECT h.seq, h.entry_hash, m.genesis_version, m.base_seq, m.v2_from_seq \
                     FROM tenant_audit_heads h JOIN chain_meta m ON m.tenant = h.tenant \
                     WHERE h.tenant = $1 FOR UPDATE OF h",
                    &[&t],
                )
                .map_err(|e| super::busy_on_wait(e, crate::chain_share::CHAIN_BUSY))?;
            self.stored = Some(self.chain_of_row(&row, 2)?);
            return Ok((seq_of(get(&row, 0)?)?, get(&row, 1)?));
        }
        match self.tx.query_opt(
            "SELECT h.seq, h.entry_hash, m.genesis_version, m.base_seq, m.v2_from_seq \
             FROM tenant_audit_heads h JOIN chain_meta m ON m.tenant = h.tenant \
             WHERE h.tenant = $1",
            &[&t],
        )? {
            Some(row) => {
                self.stored = Some(self.chain_of_row(&row, 2)?);
                Ok((seq_of(get(&row, 0)?)?, get(&row, 1)?))
            }
            None => Ok((0, ChainRef::of(self.tenant).genesis_hash())),
        }
    }

    /// The chain of this tenant in the form the `chain_meta` columns of `row` give it, from
    /// column `at` on (`genesis_version`, `base_seq`, `v2_from_seq`).
    fn chain_of_row(&self, row: &tokio_postgres::Row, at: usize) -> Result<ChainRef, AuditError> {
        chain_of_meta_row(self.tenant, row, at)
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
            policies.push(e.policy_ids_column()?);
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
    ///
    /// Never below one before `v2_from_seq` of an imported chain: its imported section is the
    /// source's to have signed.
    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        if let Some(l) = self.last {
            return Ok(l);
        }
        let (head, _) = self.head_link()?;
        let stored = self.stored()?;
        let newest = trust::tenant_newest_signed_seq(self.tx, self.trust, &stored, head)?
            .max(signed_floor(stored.meta()));
        self.last = Some(newest);
        Ok(newest)
    }

    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        let meta = self.stored()?.meta();
        Ok(if meta.is_imported() {
            meta.v2_from_seq()
        } else {
            0
        })
    }

    fn imported_by(&mut self) -> Result<Option<ImportedBy>, AuditError> {
        let marker = self
            .tx
            .query_opt(
                "SELECT value FROM audit_meta WHERE key = $1",
                &[&crate::tenant_import::marker_key(self.tenant)],
            )?
            .map(|r| get(&r, 0))
            .transpose()?;
        Ok(Some(ImportedBy {
            tenant: self.tenant.clone(),
            marker,
        }))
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
        let stored = self.stored()?;
        trust::tenant_signed_checkpoint_at(self.tx, self.trust, &stored, seq)
    }

    /// A checkpoint that is not a version 2 checkpoint of this chain's tenant is refused
    /// before anything is written, and so is one below `v2_from_seq` of an imported chain:
    /// the store signs no checkpoint of an imported section. A row at its seq that does not
    /// verify is refused, as for the default chain.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        let stored = self.stored()?;
        let problem = version_problem(&stored, cp.seq, cp.tenant.as_deref())
            .or_else(|| version_problem(self.chain, cp.seq, cp.tenant.as_deref()));
        if let Some(problem) = problem {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.flush()?;
        let n = trust::tenant_insert_checkpoint(self.tx, &stored, cp)?;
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

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        super::log::min_reader_version_in(self.tx)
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

    /// The newest anchor of the chain whose signature verifies as one of this chain
    /// (`trust::tenant_signed_anchor`).
    fn newest_anchor(&mut self) -> Result<Option<crate::prune::StoredAnchor>, AuditError> {
        self.flush()?;
        let stored = self.stored()?;
        let mut a = trust::tenant_signed_anchor(self.tx, self.trust, &stored)?;
        if let (Some((sink, node)), Some(found)) = (self.deliveries, a.as_mut()) {
            super::deliveries::mark_shipped_in(self.tx, node, self.chain, sink, found)?;
        }
        Ok(a)
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        self.flush()?;
        let row = self.tx.query_one(
            "SELECT min(seq) FROM tenant_audit WHERE tenant = $1 AND seq > $2 AND seq <= $3 \
             AND strpos(record_json, $4) > 0",
            &[
                &self.tenant.as_str(),
                &big(after, "seq")?,
                &big(through, "seq")?,
                &SEALED_MEMBER,
            ],
        )?;
        let min: Option<i64> = get(&row, 0)?;
        Ok(min.and_then(|s| u64::try_from(s).ok()))
    }
}

impl Inner {
    /// One append transaction on the chain of `chain`'s tenant (see the module docs).
    fn commit_tenant(
        &self,
        chain: &ChainRef,
        tenant: &TenantId,
        records: Vec<Item>,
        slack: bool,
    ) -> Committed {
        let inner = self;
        let chain_trust = inner.trust_of(tenant);
        let store = &inner.store;
        // The chain's turn first (as a change unit takes it), then the prune gate, then the
        // tenant's place among the store's connections (`TenantConns`), then a connection:
        // one append or unit of a chain at a time holds a place and a connection and waits on
        // the chain's head; the others wait for the turn holding none of them, at most the
        // store's lock timeout. A slack batch (a revocation, a narrowing reload) takes no turn
        // and no place, as it takes no share of the writer: it waits for a connection like
        // any platform call.
        let turn = if slack {
            None
        } else {
            match inner.turns.take(tenant.as_str(), store.lock_timeout()) {
                Ok(t) => Some(t),
                Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
            }
        };
        let _gate = inner
            .gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_turn, slot) = if slack {
            (None, None)
        } else {
            match store.tenant_slot(crate::postgres::Scope::Tenant(tenant)) {
                Ok(s) => (turn, s),
                Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
            }
        };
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
        let body =
            (|| -> Result<(super::pending::Drained, chain_engine::Appended), CommitFailure> {
                let not = |e: AuditError, r: &mut Option<Vec<Item>>| {
                    CommitFailure::NotCommitted(e, r.take().unwrap_or_default())
                };
                // The lock of the chain's head not granted in time (held by another node, or
                // by a slack batch) is the chain being busy: `Overloaded`, a 503. Any other
                // lock timeout (the fence's epoch row, during a takeover) stays a store fault.
                let busy = |e: AuditError, r: &mut Option<Vec<Item>>| {
                    not(super::busy_if_lock_timeout(e), r)
                };
                store
                    .fence(&mut tx, true)
                    .and_then(|_| tx.batch("SET LOCAL synchronous_commit = on"))
                    .map_err(|e| not(e, &mut records))?;
                let Some(mut ctx) = PgTenantTx::new(&mut tx, chain, &chain_trust, true) else {
                    return Err(not(
                        AuditError::ChainNotServed(
                            "the default chain is not a tenant chain".into(),
                        ),
                        &mut records,
                    ));
                };
                let head = ctx.head_link().map_err(|e| busy(e, &mut records))?;
                inner
                    .signer
                    .check_head_chain(tenant, (head.0, &head.1))
                    .map_err(|e| not(e, &mut records))?;
                // The tenant's pending records first, into its own chain only (schema 15).
                let sealed = inner.sealing.sealer(chain).is_some();
                let drained = super::pending::drain_in(&mut ctx, every, sealed)
                    .map_err(|e| not(e, &mut records))?;
                let appended = chain_engine::append_in(
                    &mut ctx,
                    records.take().unwrap_or_default(),
                    every,
                    chain_engine::Bound::of(slack),
                )
                .map_err(CommitFailure::from)?;
                if let Err(e) = ctx.flush() {
                    return Err(CommitFailure::NotCommitted(e, appended.into_items()));
                }
                if let Err(e) = super::pending::delete_drained(&mut ctx, &drained.ids) {
                    return Err(CommitFailure::NotCommitted(e, appended.into_items()));
                }
                if !store.leader_fence().admitted_here() {
                    let e = AuditError::LeaderFenced {
                        epoch: store.leader_fence().held_epoch(),
                    };
                    return Err(CommitFailure::NotCommitted(e, appended.into_items()));
                }
                Ok((drained, appended))
            })();
        let (drained, appended) = match body {
            Ok(a) => a,
            Err(e) => {
                let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
                return Err(e);
            }
        };
        if appended.entries.is_empty() && drained.entries.is_empty() {
            let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
            return Ok((appended.entries, appended.rest));
        }
        #[cfg(any(test, feature = "testing"))]
        let fault = inner.tenant_commit_fault(&mut tx, tenant);
        #[cfg(not(any(test, feature = "testing")))]
        let fault = None;
        let (left_open, error) = match inner.send_commit(&mut tx, fault) {
            Ok(()) => {
                drop(tx);
                drop(conn);
                self.after_commit_tenant(tenant, &drained.entries, &appended);
                return Ok((appended.entries, appended.rest));
            }
            Err(e) => e,
        };
        drop(tx);
        drop(conn);
        // As for the default chain: the last entry is looked up, and a batch of drained
        // pending rows only is found, not ours (another drain wrote the same entries).
        let last: Vec<AuditEntry> = appended
            .entries
            .last()
            .or(drained.entries.last())
            .cloned()
            .into_iter()
            .collect();
        // Under the place this append holds (its connection is dropped): never a second one.
        let found = self.lookup_tenant(tenant, &last, slot.as_ref());
        let mut outcome = chain_engine::settle_commit(&last, left_open, found);
        if appended.entries.is_empty() {
            if let chain_engine::Outcome::Committed { ours } = &mut outcome {
                *ours = false;
            }
        }
        if matches!(outcome, chain_engine::Outcome::Committed { ours: true }) {
            // Committed after all: handed over to the signer as any commit.
            self.after_commit_tenant(tenant, &drained.entries, &appended);
        }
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

    /// After a commit on `tenant`'s chain: its head and newest boundary handed to the signer,
    /// which is woken when a checkpoint is owed, and the waiters of a pending record woken.
    /// `drained` are the tenant's pending records the commit chained before `appended`.
    pub(super) fn after_commit_tenant(
        &self,
        tenant: &TenantId,
        drained: &[AuditEntry],
        appended: &chain_engine::Appended,
    ) {
        let Some(head) = appended.entries.last().or(drained.last()) else {
            return;
        };
        let every = self.every().filter(|e| *e > 0);
        let boundary = appended.boundary.clone().or_else(|| {
            let every = every?;
            drained
                .iter()
                .rev()
                .find(|e| e.seq % every == 0)
                .map(|e| (e.seq, e.entry_hash.clone()))
        });
        self.signer
            .hand_off_chain(tenant, (head.seq, head.entry_hash.clone()), boundary);
        let owes =
            appended.owes || every.is_some_and(|every| head.seq - head.seq % every > appended.last);
        if owes {
            self.signer.wake();
        }
        if !drained.is_empty() {
            let mut n = self
                .commits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *n += 1;
            drop(n);
            self.committed.notify_all();
        }
    }

    /// One append of no records of its own on `tenant`'s chain: it drains that tenant's
    /// pending records that fit (the drain timer, and a wait for a pending record).
    ///
    /// # Errors
    ///
    /// The append's error.
    pub(super) fn drain_tenant_now(
        &self,
        chain: &ChainRef,
        tenant: &TenantId,
    ) -> Result<(), AuditError> {
        match self.commit_tenant(chain, tenant, Vec::new(), false) {
            Ok(_) => Ok(()),
            Err(CommitFailure::NotCommitted(e, _)) => Err(e),
            Err(CommitFailure::Uncertain(u)) => Err(u.error),
        }
    }

    /// `(seq, entry_hash)` of the row of `tenant`'s chain that holds the record id of the
    /// first of `entries` at its seq, or else the first such row, read in a new transaction
    /// of that tenant.
    pub(super) fn lookup_tenant(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
        held: Option<&super::ConnSlot<'_>>,
    ) -> Result<Option<(u64, String)>, AuditError> {
        let Some(first) = entries.first() else {
            return Ok(None);
        };
        let id = first.record.id.to_string();
        let seq = big(first.seq, "seq")?;
        let t = tenant.as_str();
        self.store.tenant_snapshot_under(tenant, held, |tx| {
            tx.query_opt(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = $1 AND record_id = $2 \
                 ORDER BY seq = $3 DESC, seq LIMIT 1",
                &[&t, &id, &seq],
            )?
            .map(|r| Ok((seq_of(get(&r, 0)?)?, get(&r, 1)?)))
            .transpose()
        })
    }
}

impl PostgresAudit {
    /// The entry of `tenant`'s chain that holds the record `record_id`, if it is there.
    pub(super) fn tenant_entry_by_record_id(
        &self,
        tenant: &TenantId,
        record_id: &str,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let t = tenant.as_str();
        self.inner.store.tenant_snapshot(tenant, |tx| {
            tx.query_opt(
                concat!(
                    "SELECT ",
                    tenant_entry_columns!(),
                    " FROM tenant_audit WHERE tenant = $1 AND record_id = $2 ORDER BY seq LIMIT 1"
                ),
                &[&t, &record_id],
            )?
            .map(|r| entry_of(&r))
            .transpose()
        })
    }

    /// [`request_chains`](Self::request_chains): the first error of the passes of `tenants`.
    pub(super) fn request_chains_pass(
        &self,
        tenants: &[TenantId],
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let answers = self.request_chains(tenants, deadline, head_request)?;
        answers.into_iter().collect()
    }

    /// Ask the signer for a pass that serves each of the chains of `tenants` (with a
    /// checkpoint of each head at `head_request`) and wait for it until `deadline`: the answer of
    /// its own pass for each, in their order.
    fn request_chains(
        &self,
        tenants: &[TenantId],
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        if let Some(held) = self.inner.store.leader_fence().scope_refusal() {
            return Err(AuditError::LeaderFenced {
                epoch: held.and_then(|e| u64::try_from(e).ok()),
            });
        }
        self.ensure_threads();
        self.inner.signer.request_chains(
            tenants,
            deadline,
            head_request,
            self.inner.signer_backend(),
        )
    }

    /// What the head of each tenant's chain, and of the platform chain, needs of the signer, by
    /// name, read in one platform snapshot. A head is signed when its checkpoint verifies.
    fn heads_need(&self) -> Result<Vec<(TenantId, HeadNeeds)>, AuditError> {
        with_chain_heads(&self.inner.store, |tx, heads| {
            // The imported chains, with the last seq of their imported section: nothing there
            // is the store's to sign.
            let mut floors = std::collections::BTreeMap::new();
            for r in tx.query(
                "SELECT tenant, v2_from_seq - 1 FROM chain_meta WHERE genesis_version = 1",
                &[],
            )? {
                floors.insert(get::<String>(&r, 0)?, seq_of(get(&r, 1)?)?);
            }
            // A chain has one checkpoint at a seq, so its head is signed when that one verifies.
            let signed = trust::tenants_checkpoints_at(tx, &heads)?;
            let needs = |(t, head): (TenantId, u64)| {
                // A chain with no key is signed by nothing (plan PR 7): it fails closed on its
                // own, and holds up none of the others.
                let signer = self.inner.chain_keys.signer_for(&t);
                let key = !matches!(signer, crate::chain_keys::ChainSigner::None);
                let floor = floors.get(t.as_str()).copied().unwrap_or(0);
                let verifies = |cp| {
                    let trust = self.inner.trust_of(&t);
                    trust.tenant_checkpoint(&ChainRef::of(&t), cp)
                };
                let is_signed = || head <= floor || signed.get(&t).is_some_and(verifies);
                let needs = HeadNeeds::of(head, is_signed, key);
                (t, needs)
            };
            Ok(heads.into_iter().map(needs).collect())
        })
    }

    /// `(head seq, newest row seq, checkpoints and anchors as stored, the chain in its stored
    /// form)` of `tenant`'s chain, in one fenced snapshot of that tenant.
    pub(super) fn tenant_verify_snapshot(
        &self,
        tenant: &TenantId,
    ) -> Result<VerifySnapshot, AuditError> {
        tenant_chain(tenant)?;
        let t = tenant.as_str();
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            let r = tx.query_one(
                "SELECT (SELECT seq FROM tenant_audit_heads WHERE tenant = $1), \
                 (SELECT COALESCE(max(seq), 0) FROM tenant_audit WHERE tenant = $1)",
                &[&t],
            )?;
            let head = get::<Option<i64>>(&r, 0)?.map_or(Ok(0), seq_of)?;
            let top = seq_of(get(&r, 1)?)?;
            let (rows, anchors) = trust::tenant_rows_for_verify(tx, &chain)?;
            let cps = rows
                .into_iter()
                .map(trust::Unverified::for_verify)
                .collect();
            let anchors = anchors
                .into_iter()
                .map(trust::Unverified::for_verify)
                .collect();
            Ok((head, top, cps, anchors, chain))
        })
    }

    /// Every entry of `tenant`'s chain with `after < seq <= head` (from seq 1 when `after` is
    /// `None`), in order, a page at a time, each page in its own fenced snapshot of the tenant;
    /// then, as for the default chain, a break where the walk ends below the head or the table
    /// holds a row past it.
    pub(super) fn tenant_entries_through<'a>(
        &'a self,
        tenant: &'a TenantId,
        after: Option<u64>,
        head: u64,
        newest: u64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + 'a {
        let mut next: i64 = after.map_or(1, |a| bound_of(a).saturating_add(1));
        let upper = bound_of(head);
        let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
            std::collections::VecDeque::new();
        let mut done = false;
        let mut checked = false;
        let mut last: u64 = after.unwrap_or(0);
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

impl PostgresAudit {
    /// The signed verify of `tenant`'s chain through `head` (`top` its newest row): from its
    /// genesis when it has no anchor, else from its newest anchor
    /// (`chain_engine::verify_pruned_in`), every anchor and checkpoint a version 2 one of the
    /// tenant.
    pub(super) fn tenant_verify_from(
        &self,
        chain: &ChainRef,
        tenant: &TenantId,
        (head, top): (u64, u64),
        checkpoints: &[Checkpoint],
        anchors: &[StoredAnchor],
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        if anchors.is_empty() {
            return verify_with_checkpoints_in(
                chain,
                self.tenant_entries_through(tenant, None, head, top),
                checkpoints,
                keys,
                Start::Genesis,
            );
        }
        chain_engine::verify_pruned_in(
            chain,
            |after| self.tenant_entries_through(tenant, after, head, top),
            checkpoints,
            anchors,
            keys,
        )
    }
}

/// The chain of `tenant` in the form the `chain_meta` columns of `row` give it, from column
/// `at` on (`genesis_version`, `base_seq`, `v2_from_seq`).
///
/// # Errors
///
/// [`AuditError::Corrupt`] for a row that is not a form this build reads.
pub(super) fn chain_of_meta_row(
    tenant: &TenantId,
    row: &tokio_postgres::Row,
    at: usize,
) -> Result<ChainRef, AuditError> {
    let version: i32 = get(row, at)?;
    let meta = ChainMeta::from_row(
        i64::from(version),
        seq_of(get(row, at + 1)?)?,
        seq_of(get(row, at + 2)?)?,
    )
    .map_err(|detail| AuditError::Corrupt { seq: 0, detail })?;
    ChainRef::with_meta(tenant, meta).map_err(AuditError::ChainNotServed)
}

/// The `chain_meta` row of `tenant`'s chain, read on `tx` (a transaction of that tenant, or
/// the platform's): `None` before the chain's first write.
///
/// # Errors
///
/// A store fault; [`AuditError::Corrupt`] for a row that is not a form this build reads.
pub(super) fn meta_in(tx: &mut Tx<'_>, tenant: &TenantId) -> Result<Option<ChainMeta>, AuditError> {
    let t = tenant.as_str();
    tx.query_opt(
        "SELECT genesis_version, base_seq, v2_from_seq FROM chain_meta WHERE tenant = $1",
        &[&t],
    )?
    .map(|row| chain_of_meta_row(tenant, &row, 0).map(|c| c.meta()))
    .transpose()
}

/// The chain of `tenant` in its stored form, read on `tx`: as the store starts it
/// ([`ChainRef::of`]) before its first write.
///
/// # Errors
///
/// As [`meta_in`].
pub(super) fn stored_in(tx: &mut Tx<'_>, tenant: &TenantId) -> Result<ChainRef, AuditError> {
    match meta_in(tx, tenant)? {
        None => Ok(ChainRef::of(tenant)),
        Some(meta) => ChainRef::with_meta(tenant, meta).map_err(AuditError::ChainNotServed),
    }
}

/// [`stored_in`] of each of `tenants`, in one statement. A chain whose row is not a form this
/// build reads is left out.
///
/// # Errors
///
/// A store fault.
pub(super) fn stored_forms(
    tx: &mut Tx<'_>,
    tenants: &[&TenantId],
) -> Result<BTreeMap<TenantId, ChainRef>, AuditError> {
    let names: Vec<&str> = tenants.iter().map(|t| t.as_str()).collect();
    let rows = tx.query(
        "SELECT genesis_version, base_seq, v2_from_seq, tenant FROM chain_meta \
         WHERE tenant = ANY($1)",
        &[&names],
    )?;
    let mut by_name = BTreeMap::new();
    for row in &rows {
        by_name.insert(get::<String>(row, 3)?, row);
    }
    Ok(tenants
        .iter()
        .filter_map(|t| {
            let chain = match by_name.get(t.as_str()) {
                Some(row) => chain_of_meta_row(t, row, 0).ok()?,
                None => ChainRef::of(t),
            };
            Some(((*t).clone(), chain))
        })
        .collect())
}

/// The hash the row of each of `links` holds, by its chain and seq, whatever hash the link names,
/// in one statement for them all. A row that is not there, or does not decode, is not in the
/// answer.
///
/// # Errors
///
/// A store fault.
pub(super) fn hashes_at(
    tx: &mut Tx<'_>,
    links: &[(&TenantId, (u64, String))],
) -> Result<BTreeMap<(TenantId, u64), String>, AuditError> {
    let mut held = BTreeMap::new();
    if links.is_empty() {
        return Ok(held);
    }
    let (mut names, mut seqs) = (Vec::new(), Vec::new());
    for (t, (seq, _)) in links {
        names.push(t.as_str());
        seqs.push(big(*seq, "seq")?);
    }
    let by_name: BTreeMap<&str, &TenantId> = links.iter().map(|(t, _)| (t.as_str(), *t)).collect();
    for row in &tx.query(
        concat!(
            "SELECT e.* FROM unnest($1::text[], $2::bigint[]) AS r(t, s) CROSS JOIN LATERAL \
             (SELECT ",
            tenant_entry_columns!(),
            ", tenant FROM tenant_audit WHERE tenant = r.t AND seq = r.s LIMIT 1) e"
        ),
        &[&names, &seqs],
    )? {
        let name: String = get(row, 18)?;
        if let (Some(t), Ok(entry)) = (by_name.get(name.as_str()), entry_of(row)) {
            held.insert(((*t).clone(), entry.seq), entry.entry_hash);
        }
    }
    Ok(held)
}

/// Whether the tenant `t` holds any row of a chain: its form, its head, a row, a checkpoint
/// or an anchor. An import is refused for a tenant that does.
///
/// # Errors
///
/// A store fault.
fn chain_in_use(tx: &mut Tx<'_>, t: &str) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM chain_meta WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit_heads WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_checkpoints WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit_anchors WHERE tenant = $1)",
            &[&t],
        )?,
        0,
    )
}

/// An imported anchor of the tenant chain `chain`, stored as it was held at its source: its
/// state and its shipped time kept. The trigger lets only an anchor of the imported section,
/// written before any row, take this path.
///
/// # Errors
///
/// A store fault; the trigger's refusal.
fn import_anchor(tx: &mut Tx<'_>, chain: &ChainRef, s: &StoredAnchor) -> Result<(), AuditError> {
    let t = chain
        .tenant()
        .map(TenantId::as_str)
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant's chain".into()))?;
    let a = &s.anchor;
    let through = big(a.through_seq, "seq")?;
    let prune = big(a.prune_seq, "seq")?;
    let previous = a.previous_through_seq.map(|p| big(p, "seq")).transpose()?;
    tx.execute(
        "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
         prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
         shipped_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        &[
            &t,
            &through,
            &a.through_hash,
            &prune,
            &a.prune_entry_hash,
            &previous,
            &a.archive_sha256,
            &a.at,
            &a.kid,
            &a.signature,
            &s.state.as_str(),
            &s.shipped_at,
        ],
    )?;
    Ok(())
}

/// The number of checkpoints and of anchors the tenant `t` holds: an import reads them back
/// before it commits.
///
/// # Errors
///
/// A store fault.
fn import_counts(tx: &mut Tx<'_>, t: &str) -> Result<(i64, i64), AuditError> {
    let r = tx.query_one(
        "SELECT (SELECT count(*) FROM tenant_checkpoints WHERE tenant = $1), \
                (SELECT count(*) FROM tenant_audit_anchors WHERE tenant = $1)",
        &[&t],
    )?;
    Ok((get(&r, 0)?, get(&r, 1)?))
}

/// The deferred head checks of the tenant tables, run at once and deferred again. They run
/// once for each row, so an import that left them all to its commit would have a commit that
/// grows with the log.
pub(super) const HEAD_CHECKS_NOW: &str =
    "SET CONSTRAINTS tenant_audit_head_covers, tenant_audit_heads_name_the_top IMMEDIATE; \
     SET CONSTRAINTS tenant_audit_head_covers, tenant_audit_heads_name_the_top DEFERRED";

/// The most rows of an imported chain in one `INSERT`.
const IMPORT_BATCH_ROWS: usize = 1000;

/// The bytes of records past which such an `INSERT` takes no further row.
const IMPORT_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Give what comes next in `tx` the time `each`; `None` keeps the transaction's own limit.
fn renew(tx: &mut Tx<'_>, each: Option<std::time::Duration>) {
    if let Some(each) = each {
        tx.deadline = Deadline::after(each);
    }
}

/// Write `import` as the imported chain `chain` (named with the form [`check_import`] gave it)
/// in `tx`, a fenced write transaction of its tenant, and read it back: the `chain_meta` row,
/// the anchors oldest first (as the source stored them), the head at `base_seq` (the genesis,
/// or the newest anchor's boundary hash), the rows with the head moved over them, then the
/// checkpoints. The triggers of version 19 hold each to the imported form and to the owner's
/// role. The rows go in a batch at a time ([`IMPORT_BATCH_ROWS`], [`IMPORT_BATCH_BYTES`]), with
/// the head's checks, so that neither an insert nor the commit grows with the log; with `each`,
/// every batch and every checkpoint may take that long, whatever the transaction has left.
/// Nothing is committed here.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] when the tenant holds any row of a chain already, or when
/// what was read back is not what was written; a store fault, including a trigger's refusal.
pub(super) fn import_in(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    import: &ChainImport,
    each: Option<std::time::Duration>,
) -> Result<(), AuditError> {
    let tenant = chain
        .tenant()
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
    let meta = chain.meta();
    if !meta.is_imported() {
        return Err(crate::chains::import_refused(
            tenant,
            "the chain is not of the imported form",
        ));
    }
    let t = tenant.as_str();
    let epoch = tx.epoch.ok_or_else(|| {
        AuditError::Storage("an imported chain written in a transaction without the fence".into())
    })?;
    let used = chain_in_use(tx, t)?;
    if used {
        return Err(crate::chains::import_refused(
            tenant,
            "the tenant holds a chain already",
        ));
    }
    let version = i32::try_from(meta.genesis_version()).unwrap_or(i32::MAX);
    let base = big(meta.base_seq(), "seq")?;
    let v2_from = big(meta.v2_from_seq(), "seq")?;
    tx.execute(
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
         VALUES ($1, $2, $3, $4)",
        &[&t, &version, &v2_from, &base],
    )?;
    for s in &import.anchors {
        import_anchor(tx, chain, s)?;
    }
    let start = match import.anchors.last() {
        Some(s) => s.anchor.through_hash.clone(),
        None => crate::log::GENESIS_HASH.to_string(),
    };
    tx.execute(
        "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) VALUES ($1, $2, $3, $4)",
        &[&t, &base, &start, &epoch],
    )?;
    let trust = Trust::default();
    let mut ctx = PgTenantTx::new(tx, chain, &trust, true)
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
    let mut bytes = 0;
    for entry in &import.entries {
        let json = entry.stored_json();
        bytes += json.len();
        ctx.insert_entry(entry, &json)?;
        if ctx.rows.len() >= IMPORT_BATCH_ROWS || bytes >= IMPORT_BATCH_BYTES {
            renew(ctx.tx, each);
            ctx.flush()?;
            ctx.tx.batch(HEAD_CHECKS_NOW)?;
            bytes = 0;
        }
    }
    renew(ctx.tx, each);
    ctx.flush()?;
    ctx.tx.batch(HEAD_CHECKS_NOW)?;
    let found_head = ctx.head_link()?;
    let found_chain = ctx.stored()?;
    for cp in &import.checkpoints {
        renew(tx, each);
        if !trust::tenant_insert_checkpoint(tx, chain, cp)? {
            return Err(crate::chains::import_refused(
                tenant,
                "two checkpoint rows of the import share a seq",
            ));
        }
    }
    // Read back in the same transaction: the form, the head and the counts.
    renew(tx, each);
    let r = tx.query_one(
        "SELECT (SELECT count(*) FROM tenant_audit WHERE tenant = $1), \
                (SELECT seq FROM tenant_audit_heads WHERE tenant = $1), \
                (SELECT entry_hash FROM tenant_audit_heads WHERE tenant = $1)",
        &[&t],
    )?;
    let (checkpoints, anchors) = import_counts(tx, t)?;
    let counts = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let head = import.entries.last().map(|e| (e.seq, e.entry_hash.clone()));
    let stored_head = (seq_of(get::<i64>(&r, 1)?)?, get::<String>(&r, 2)?);
    if meta_in(tx, tenant)? != Some(meta)
        || found_chain.meta() != meta
        || head.as_ref() != Some(&found_head)
        || head != Some(stored_head)
        || get::<i64>(&r, 0)? != counts(import.entries.len())
        || checkpoints != counts(import.checkpoints.len())
        || anchors != counts(import.anchors.len())
    {
        return Err(crate::chains::import_refused(
            tenant,
            "what was read back is not what was written",
        ));
    }
    Ok(())
}

/// The entry of the tenant chain `chain` at `seq`, read on `tx`.
///
/// # Errors
///
/// A store fault, or a row that does not decode.
pub(super) fn tenant_entry_at(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    seq: u64,
) -> Result<Option<AuditEntry>, AuditError> {
    let Some(t) = chain.tenant().map(TenantId::as_str) else {
        return Ok(None);
    };
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    tx.query_opt(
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

/// The entry hash of each row [`tenant_entry_at`] reads, for many chains in one statement: the
/// row of each tenant of `asked` at the seq beside it, by the tenant it names. A chain with no
/// such row is not in the answer; a row that does not decode is that chain's own error.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_entries_at(
    tx: &mut Tx<'_>,
    asked: &[(&TenantId, i64)],
) -> Result<BTreeMap<String, Result<String, AuditError>>, AuditError> {
    let (tenants, seqs): (Vec<&str>, Vec<i64>) =
        asked.iter().map(|(t, seq)| (t.as_str(), *seq)).unzip();
    tx.query(
        concat!(
            "SELECT e.* FROM unnest($1::text[], $2::bigint[]) AS r(t, s) CROSS JOIN LATERAL \
             (SELECT ",
            tenant_entry_columns!(),
            ", tenant FROM tenant_audit WHERE tenant = r.t AND seq = r.s LIMIT 1) e"
        ),
        &[&tenants, &seqs],
    )?
    .iter()
    .map(|r| Ok((get(r, 18)?, entry_of(r).map(|e| e.entry_hash))))
    .collect()
}

/// Every tenant's chain and the platform chain, each with its head seq, by name, read under the
/// platform scope (the policies let it read every tenant's rows and write none): the signer's
/// list of chains (`signer.rs`), the timer's (`chains_checkpoint_if_new`) and the store's
/// signing kids. It reads `chain_meta` and `tenant_audit_heads` only; a name no chain is kept
/// under ([`stored_chain_tenant`](crate::chains::stored_chain_tenant)) is left out.
///
/// # Errors
///
/// A store fault; the fence's refusal.
pub(super) fn list_chain_heads(
    store: &PostgresLeaseStore,
) -> Result<Vec<(TenantId, u64)>, AuditError> {
    with_chain_heads(store, |_, heads| Ok(heads))
}

impl PostgresAudit {
    /// Every tenant chain but the default's, by name, read with no fence (a standby and a
    /// node taking over read it): the chains the full rollback check compares with the sink
    /// (ADR-0037 section 7, per chain from plan PR 5, part 5c). The platform chain is not
    /// among them: that check asks for it by itself, and judges it by rules of its own.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn tenant_chains(&self) -> Result<Vec<TenantId>, AuditError> {
        let heads = self.inner.store.platform_snapshot(chain_heads_in)?;
        Ok(heads
            .into_iter()
            .map(|(t, _)| t)
            .filter(|t| !t.is_platform())
            .collect())
    }
}

/// [`list_chain_heads`], and `f` run in the same platform snapshot with what it read.
fn with_chain_heads<R>(
    store: &PostgresLeaseStore,
    f: impl FnOnce(&mut Tx<'_>, Vec<(TenantId, u64)>) -> Result<R, AuditError>,
) -> Result<R, AuditError> {
    store.platform_fenced_snapshot(|tx| {
        let heads = chain_heads_in(tx)?;
        f(tx, heads)
    })
}

/// Every tenant chain but the default's, and the platform chain, each with its head, read in
/// `tx`, a platform transaction.
pub(super) fn chain_heads_in(tx: &mut Tx<'_>) -> Result<Vec<(TenantId, u64)>, AuditError> {
    let rows = tx.query(
        "SELECT m.tenant, COALESCE(h.seq, 0) FROM chain_meta m \
         LEFT JOIN tenant_audit_heads h ON h.tenant = m.tenant ORDER BY m.tenant",
        &[],
    )?;
    let mut heads = Vec::with_capacity(rows.len());
    for row in &rows {
        let name: String = get(row, 0)?;
        // The platform chain too: left out, nothing would sign its head as it moves.
        if let Ok(t) = crate::chains::stored_chain_tenant(&name) {
            heads.push((t, seq_of(get(row, 1)?)?));
        }
    }
    Ok(heads)
}

/// Why [`PostgresAudit::with_stored_ceilings`] is asked for a trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ceilings {
    /// It is put in force: a key it leaves out is logged.
    PutInForce,
    /// It answers a question and nothing changes: nothing is logged.
    Asked,
}

/// Keys a chain takes from the other chains, each with how it holds it, for the log
/// (`take_from_others`).
type Taken = Vec<(String, &'static str)>;

/// A seq as a `bigint`, saturating.
fn bound_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl PostgresAudit {
    /// The `kid`s that signed a row of the imported section of the chain of `tenant`
    /// (`trust::tenant_imported_kids`), read as a step of the chain's keys
    /// ([`crate::key_step`]), unless `read` has them.
    pub(super) fn imported_kids(
        &self,
        tenant: &TenantId,
        read: &KeyReads,
    ) -> Result<std::collections::BTreeSet<String>, AuditError> {
        if let Some(kids) = read.imported(tenant) {
            return Ok(kids.clone());
        }
        crate::chain_share::key_step(|| {
            self.load_fault()?;
            self.inner.store.tenant_snapshot(tenant, |tx| {
                let chain = stored_in(tx, tenant)?;
                trust::tenant_imported_kids(tx, &chain)
            })
        })
    }
}

/// One change of the chains' keys, made while the caller holds them still
/// ([`ChainKeys::changing`](crate::chain_keys::ChainKeys::changing)).
pub(super) struct KeyChange {
    /// Which chains hold each key.
    holders: KeyHolders,
    /// What was read of the store for many chains at once; empty in a change of one chain,
    /// which reads what it needs itself.
    read: KeyReads,
}

impl KeyChange {
    /// A change that begins now, with nothing read.
    pub(super) fn of(audit: &PostgresAudit) -> Self {
        Self {
            holders: audit.inner.chain_keys.holders(Trust::state),
            read: KeyReads::default(),
        }
    }

    /// Put what the chain of `tenant` holds now among the holders, after its keys changed.
    /// Nothing to do for a chain with no entry among the chains' keys: no step of a change
    /// removes one, so such a chain held no key before the change either.
    fn renew(&mut self, audit: &PostgresAudit, tenant: &TenantId) {
        let keys = &audit.inner.chain_keys;
        if let Some(trust) = keys.given_trust(tenant) {
            self.holders
                .renew(tenant, &trust.state(), keys.own_kid(tenant));
        }
    }
}

impl PostgresAudit {
    /// [`AuditChainsIn::chain_set_signer`] as a part of `change`.
    fn set_signer_in(
        &self,
        change: &mut KeyChange,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError> {
        tenant_chain(tenant)?;
        if let Some(s) = &signer {
            // A key another chain holds only under a ceiling may be taken as a signer: the
            // signer's private key is here, which a public key listed elsewhere never proves.
            // That chain gives it up when this chain's trust is put in force
            // (`chain_apply_trust`), not here, and this chain trusts it only then
            // (`set_signer_pg`): a trust refused then leaves the other chain the key, and the
            // server then sets this chain's signer to none.
            self.check_kids_against(&change.holders, tenant, &[s.kid()], false)?;
            // A store fault leaves the chain with no signer and no key (fail closed): neither
            // the new signer, which is not checked, nor the old one, which the new keys may
            // have dropped, signs or is trusted until the chain's keys are given again.
            let imported = match self
                .signer_fault()
                .and_then(|()| self.imported_kids(tenant, &change.read))
            {
                Ok(i) => i,
                Err(e) => {
                    self.inner
                        .chain_keys
                        .set_signer(tenant, None, Trust::default);
                    return Err(self.fail_closed(change, tenant, e));
                }
            };
            let trust = self
                .inner
                .chain_keys
                .given_trust(tenant)
                .map(|t| t.state())
                .unwrap_or_default();
            crate::chains::refuse_source_key_promoted(tenant, &imported, &trust, Some(&s.kid()))?;
        }
        // A key another chain holds under a ceiling is not trusted here yet (`set_signer_pg`).
        let capped = signer.as_ref().is_some_and(|s| {
            self.inner.chain_keys.own_required()
                && change
                    .holders
                    .others(tenant, &s.kid())
                    .any(|(_, h)| h.capped)
        });
        let keys = &self.inner.chain_keys;
        let before = keys.set_signer_pg(tenant, signer, capped);
        change.renew(self, tenant);
        Ok(before)
    }

    /// [`AuditChainsIn::chain_apply_trust`] as a part of `change`.
    fn apply_trust_in(
        &self,
        change: &mut KeyChange,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError> {
        if tenant.is_default() {
            return Ok(());
        }
        // Only the chain's own ceilings count for it: one of another chain's is left out with
        // its key.
        let mut plan = plan.for_chain(tenant);
        // The keys the plan lists with no ceiling (in its trust, or as a source store's key).
        // One it holds under a ceiling is read again from the stored rows below.
        let listed: Vec<String> = plan
            .kids()
            .filter(|k| plan.ceiling(k).is_none())
            .map(str::to_owned)
            .collect();
        // The store's keys, another chain's signer, and a key another chain lists with no
        // ceiling refuse the plan, as before schema 20; a key another chain holds under a
        // ceiling is settled below, never refusing the plan.
        self.check_kids_against(&change.holders, tenant, &listed, false)?;
        let signer = self.chain_signer_kid(tenant);
        let contested = self.capped_elsewhere(
            &change.holders,
            tenant,
            listed.iter().chain(signer.as_ref()),
        );
        // A store fault from here on puts in force a trust of the chain's signer alone and
        // answers the fault: the keys this plan left out are no longer trusted (fail closed),
        // and the rows other keys signed read as unsigned until the keys are given again.
        // A chain whose keys are taken away holds none a source store could have signed with:
        // nothing is read, so closing a chain waits for no busy store.
        let imported = if signer.is_none() && plan.kids().next().is_none() {
            std::collections::BTreeSet::new()
        } else {
            match self
                .trust_fault()
                .and_then(|()| self.imported_kids(tenant, &change.read))
            {
                Ok(i) => i,
                Err(e) => return Err(self.fail_closed(change, tenant, e)),
            }
        };
        let mut taken = match self.settle_contested(tenant, &mut plan, signer.as_deref(), contested)
        {
            Ok(t) => t,
            Err(e) => return Err(self.fail_closed(change, tenant, e)),
        };
        let stored =
            self.with_stored_ceilings(change, tenant, plan, &imported, Ceilings::PutInForce);
        let (plan, from_stored) = match stored {
            Ok(p) => p,
            Err(e) => return Err(self.fail_closed(change, tenant, e)),
        };
        crate::chains::refuse_source_key_promoted(tenant, &imported, &plan, signer.as_deref())?;
        taken.extend(from_stored);
        // The other chains give up the keys taken before this trust is put in force. Readers do
        // not hold `changing`, so in the moment between the two a reader may see no chain
        // trust a key taken (fail closed). Never two: the signer's key was not added at the
        // signer step while another chain held it under a ceiling (`set_signer_pg`), and a
        // fault on the way here takes it before the signer-alone trust (`fail_closed`); a
        // refusal leaves it with the other chain.
        self.take_from_others(change, tenant, &taken);
        self.inner.chain_keys.put_trust_pg(tenant, plan);
        change.renew(self, tenant);
        Ok(())
    }
}

impl AuditChainsIn for PostgresAudit {
    fn chain_set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError> {
        let _changing = self.inner.chain_keys.changing();
        self.set_signer_in(&mut KeyChange::of(self), tenant, signer)
    }

    fn chain_signer_kid(&self, tenant: &TenantId) -> Option<String> {
        if tenant.is_default() {
            return None;
        }
        match self.inner.chain_keys.signer_for(tenant) {
            crate::chain_keys::ChainSigner::Own(s) => Some(s.kid()),
            crate::chain_keys::ChainSigner::None => None,
            crate::chain_keys::ChainSigner::Store => crate::AuditLog::checkpoint_signer_kid(self),
        }
    }

    fn chain_apply_trust(
        &self,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError> {
        let _changing = self.inner.chain_keys.changing();
        self.apply_trust_in(&mut KeyChange::of(self), tenant, plan)
    }

    fn chains_give_keys(&self, chains: Vec<crate::GiveKeys>) -> Vec<Result<(), AuditError>> {
        let _changing = self.inner.chain_keys.changing();
        let mut change = KeyChange::of(self);
        let asked: Vec<_> = chains
            .iter()
            .filter_map(|c| {
                let (_, trust) = c.keys.as_ref()?;
                Some((c.tenant.clone(), trust.own_uncapped_keys()))
            })
            .collect();
        change.read = self.key_reads(&asked);
        let change = std::cell::RefCell::new(change);
        crate::chains::give_each(
            chains,
            |t| self.chain_signer_kid(t),
            |t, signer| {
                self.set_signer_in(&mut change.borrow_mut(), t, signer)
                    .map(drop)
            },
            |t, trust| self.apply_trust_in(&mut change.borrow_mut(), t, trust),
        )
    }

    fn chain_trust(&self, tenant: &TenantId) -> crate::CheckpointTrust {
        if tenant.is_default() {
            return crate::CheckpointTrust::default();
        }
        self.inner.trust_of(tenant).state()
    }

    fn chain_kids(&self) -> std::collections::BTreeSet<String> {
        self.inner
            .chain_keys
            .kids_by_chain(|t| self.chain_trust(t).kids().map(str::to_owned).collect())
            .into_values()
            .flatten()
            .collect()
    }

    /// Every key of every other chain counts, one it holds under a ceiling included, for a
    /// tenant's chain and for the store's own chain alike: the default tenant is refused a key
    /// a tenant's chain holds under a ceiling, as the server's checks of the platform's keys
    /// refuse it (`lock_for_platform_keys`, `platform_keys_win`). The store's own keys are
    /// checked for a tenant's chain only. This check is the strict one, for the steps that
    /// only plan: the steps that put keys in force (`chain_set_signer`, `chain_apply_trust`)
    /// let a chain take a key another chain holds under a ceiling when it signs with it, or
    /// lists it and signed a retained row of its own chain with it (`settle_contested`).
    fn chain_check_kids(&self, tenant: &TenantId, kids: &[String]) -> Result<(), AuditError> {
        self.check_kids_against(&KeyChange::of(self).holders, tenant, kids, true)
    }

    fn chains_own_keys_required(&self) -> bool {
        self.inner.chain_keys.own_required()
    }

    fn chains_require_own_keys(&self) {
        self.inner.chain_keys.require_own();
    }

    fn chains_owed(
        &self,
        tenants: &[TenantId],
        _store_keys: &CheckpointKeys,
    ) -> Result<Vec<Result<crate::ChainOwed, AuditError>>, AuditError> {
        self.owed_each(tenants)
    }

    fn chain_retention<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditRetention + 'a>, AuditError> {
        let chain = tenant_chain(tenant)?;
        Ok(Box::new(super::tenant_retention::PgTenantRetention {
            audit: self,
            chain,
            tenant: tenant.clone(),
        }))
    }

    fn chain_export_cursors<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditExportCursors + 'a>, AuditError> {
        let chain = tenant_chain(tenant)?;
        Ok(Box::new(
            super::tenant_export_cursor::PgTenantExportCursors {
                audit: self,
                chain,
                tenant: tenant.clone(),
            },
        ))
    }

    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        let record = stamped(&chain, record)?;
        self.ensure_threads();
        // The tenant's share of the writer (`crate::chain_share`); a revocation takes none.
        // Its connection is then bounded by the tenant's place among the store's connections
        // (`commit_tenant`), so the appends of one chain that wait on its head hold at most
        // that bound of the pool.
        // Sealed before the chain's turn, a place among the connections or a connection is
        // taken, as an append to the default chain. A key service that is slow holds the
        // tenant's own places then, and none of the tenants' total.
        let sealing = &self.inner.sealing;
        let asks = sealing.needs_keys(&chain, &record);
        let (_held, record) = self
            .inner
            .shares
            .hold_with_keys(&chain, opts.slack, asks, || sealing.item(&chain, record))?;
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        let mut out = chain_engine::append_batch(
            vec![record],
            &[opts.slack],
            |records, slack| self.inner.commit_tenant(&chain, tenant, records, slack),
            || self.request_chains_pass(std::slice::from_ref(tenant), deadline, None),
        );
        out.pop()
            .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()))
    }

    fn chain_shares(&self) -> &crate::chain_share::ChainShares {
        &self.inner.shares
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
        let chain = tenant_chain(tenant)?;
        let t = tenant.as_str();
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        let rows = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            // Above the chain's trusted anchor, as the default chain's reads are: the rows a
            // prune still deletes are gone to a reader already.
            let floor = trust::tenant_trusted_anchor(tx, trust, &chain)?
                .map_or(0, |a| a.anchor.through_seq);
            let from = bound_of(from_seq.max(floor.saturating_add(1)));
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
        let (head, top, _, anchors, chain) = self.tenant_verify_snapshot(tenant)?;
        match anchors.last() {
            None => verify_entries_in(&chain, self.tenant_entries_through(tenant, None, head, top)),
            // Without keys the anchor's signature cannot be checked: the chain is walked from
            // where it says the chain starts, as for the default chain.
            Some(a) => crate::log::walk_entries(
                &chain,
                self.tenant_entries_through(tenant, Some(a.anchor.through_seq), head, top),
                Some((
                    a.anchor.through_seq.saturating_add(1),
                    a.anchor.through_hash.clone(),
                )),
                |_| {},
            )
            .map(|mut r| {
                r.unauthenticated_start = Some(a.anchor.through_seq);
                r
            }),
        }
    }

    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let (head, top, checkpoints, anchors, chain) = self.tenant_verify_snapshot(tenant)?;
        self.tenant_verify_from(&chain, tenant, (head, top), &checkpoints, &anchors, keys)
    }

    /// The head read in a fenced snapshot of the tenant; when it has no checkpoint, one asked
    /// of the handle's signer, as for the default chain, and the first checkpoint at or past
    /// the head read back. A checkpoint the pass stores is handed to the checkpoint hook,
    /// which names the tenant (the sink keeps one prefix per chain, plan PR 5, part 5c).
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError> {
        let chain = tenant_chain(tenant)?;
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        let t = tenant.as_str();
        let ((head, hash), existing) = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let head = match tx.query_opt(
                "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1",
                &[&t],
            )? {
                Some(r) => (seq_of(get(&r, 0)?)?, get::<String>(&r, 1)?),
                None => (0, chain.genesis_hash()),
            };
            let stored = stored_in(tx, tenant)?;
            crate::chains::refuse_imported_head(&stored, head.0)?;
            let existing = trust::tenant_checkpoint_at(tx, trust, &stored, head.0)?;
            Ok((head, existing))
        })?;
        match existing {
            trust::Stored::Signed(cp) if cp.head_hash == hash => return Ok(cp),
            // Never sign over a conflict: the log and an earlier checkpoint disagree.
            trust::Stored::Signed(_) => {
                return Err(AuditError::Corrupt {
                    seq: head,
                    detail: chain_engine::fault::CONFLICT.into(),
                })
            }
            // A row nobody signed holds the seq, and cannot be replaced: as the signer.
            trust::Stored::Unsigned => {
                return Err(AuditError::Corrupt {
                    seq: head,
                    detail: chain_engine::fault::STORED_CONFLICT.into(),
                })
            }
            trust::Stored::Empty => {}
        }
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        self.request_chains_pass(std::slice::from_ref(tenant), deadline, Some(now))?;
        self.chain_checkpoint_covering(tenant, head)?
            .ok_or_else(|| {
                super::signer::timeout(
                    self.inner.signer_backend(),
                    "no checkpoint of the head was signed within the signing budget",
                )
            })
    }

    /// Only the checkpoints whose signature verifies under a key this handle trusts.
    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let (lo, hi) = (bound_of(from), bound_of(to));
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            trust::tenant_signed_between(tx, trust, &chain, lo, hi)
        })
    }

    /// The newest checkpoint that verifies: a row nobody signed does not make the head look
    /// checkpointed.
    fn chain_checkpoint_if_new(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let (head, last) = self.tenant_head_and_newest(tenant)?;
        if head == 0 || head <= last {
            return Ok(None);
        }
        self.chain_checkpoint_signed(tenant, now).map(Some)
    }

    fn chain_settle_checkpoints(&self, tenant: &TenantId) -> Result<(), AuditError> {
        tenant_chain(tenant)?;
        if self.inner.checkpointing.is_none() {
            return Ok(());
        }
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        self.request_chains_pass(std::slice::from_ref(tenant), deadline, None)
    }

    /// Only the checkpoints that verify, newest first.
    fn chain_checkpoints_before(
        &self,
        tenant: &TenantId,
        before: u64,
        n: usize,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            trust::tenant_signed_before(tx, trust, &chain, before, n)
        })
    }

    /// The first one at or after `seq` that verifies.
    fn chain_checkpoint_covering(
        &self,
        tenant: &TenantId,
        seq: u64,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            trust::tenant_signed_covering(tx, trust, &chain, seq)
        })
    }

    /// The trusted keys of the checkpoints that verify (`trust::tenant_named_kids`).
    fn chain_signing_kids(
        &self,
        tenant: &TenantId,
    ) -> Result<std::collections::BTreeSet<String>, AuditError> {
        tenant_chain(tenant)?;
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            trust::tenant_named_kids(tx, trust, &chain)
        })
    }

    /// The chains whose head is past their newest checkpoint that verifies, asked of the signer
    /// together.
    fn chains_checkpoint_if_new(&self, now: OffsetDateTime) -> Result<usize, AuditError> {
        let heads = self.heads_need()?.into_iter();
        let moved = heads.filter(|(_, needs)| *needs == HeadNeeds::Checkpoint);
        let moved: Vec<TenantId> = moved.map(|(t, _)| t).collect();
        if moved.is_empty() {
            return Ok(0);
        }
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        self.request_chains_pass(&moved, deadline, Some(now))?;
        Ok(moved.len())
    }

    fn chains_checkpoint_heads(
        &self,
        tenants: &[TenantId],
        now: OffsetDateTime,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        tenants.iter().try_for_each(|t| tenant_chain(t).map(drop))?;
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        crate::chains::checkpoint_heads(tenants, self.heads_need()?, |owed| {
            if self.inner.checkpointing.is_none() {
                return Ok(owed
                    .iter()
                    .map(|_| Err(AuditError::NoCheckpointSigner))
                    .collect());
            }
            self.request_chains(owed, deadline, Some(now))
        })
    }

    fn chain_meta(&self, tenant: &TenantId) -> Result<Option<ChainMeta>, AuditError> {
        tenant_chain(tenant)?;
        self.inner
            .store
            .tenant_snapshot(tenant, |tx| meta_in(tx, tenant))
    }

    /// In one fenced write transaction of the tenant (`import_in`), with this handle's
    /// appends held off as a prune holds them. The guards of version 19 let only a member of
    /// the schema owner's role write an imported chain: a handle that logs in as the runtime
    /// role is refused by the database.
    fn chain_import(
        &self,
        tenant: &TenantId,
        import: &ChainImport,
        keys: &CheckpointKeys,
    ) -> Result<ChainMeta, AuditError> {
        let (meta, chain) = check_import(tenant, import, keys)?;
        // No change of the chain's keys between the check below and the write.
        let _changing = self.inner.chain_keys.changing();
        crate::chains::refuse_own_kid(
            tenant,
            import,
            &self.chain_trust(tenant),
            self.chain_signer_kid(tenant).as_deref(),
        )?;
        let inner = &self.inner;
        let _gate = inner
            .gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .store
            .tenant_write(tenant, |tx| import_in(tx, &chain, import, None))?;
        Ok(meta)
    }

    /// Which of the chains have such a record at all is read for [`CHAINS_PER_READ`] of them in
    /// one statement, and only those are read on their own; both reads go through
    /// `tenant_audit_admin_idx`.
    fn chains_newest_admin(
        &self,
        tenants: &[TenantId],
        tool: &str,
        n: usize,
    ) -> Result<Vec<Vec<AuditEntry>>, AuditError> {
        let forms = |tenant| {
            let chain = tenant_chain(tenant)?;
            self.inner.sealing.stored_as(&chain, TagField::Tool, tool)
        };
        let forms: Vec<_> = tenants.iter().map(forms).collect::<Result<_, _>>()?;
        let mut found = std::collections::BTreeSet::new();
        let each: Vec<_> = tenants.iter().zip(&forms).collect();
        for page in each.chunks(CHAINS_PER_READ) {
            let (mut names, mut tools) = (Vec::new(), Vec::new());
            for (tenant, forms) in page {
                for form in *forms {
                    names.push(tenant.as_str());
                    tools.push(form.as_str());
                }
            }
            let rows = self
                .inner
                .store
                .platform_fenced_snapshot(|tx| tx.query(WITH_ADMIN, &[&names, &tools]))?;
            for row in &rows {
                found.insert(get::<String>(row, 0)?);
            }
        }
        let batch = limit(n);
        let newest = |(tenant, forms): &(&TenantId, &Vec<String>)| {
            if !found.contains(tenant.as_str()) {
                return Ok(Vec::new());
            }
            crate::chains::newest_admin(forms, n, |form| {
                let t = tenant.as_str();
                self.tenant_rows(tenant, NEWEST_ADMIN, &[&t, &form, &batch])
            })
        };
        each.iter().map(newest).collect()
    }

    /// As the default chain's (`log.rs`), on `tenant_audit` under the tenant's scope, with
    /// the tenant bound as `$1` and the floor of the tenant's trusted anchor in place of the
    /// default chain's. The seq range is the primary key `(tenant, seq)`; the columns narrow
    /// it with `=` and escaped `LIKE`s only, and every row is matched again in Rust.
    fn chain_entries_matching(
        &self,
        tenant: &TenantId,
        lo: u64,
        hi: u64,
        filter: &crate::query::EntryFilter,
        order: crate::query::Order,
        n: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        use crate::query::{like_contains, Order, Search};
        let chain = tenant_chain(tenant)?;
        let mut out = Vec::new();
        if n == 0 {
            return Ok(out);
        }
        let kinds: Option<Vec<&str>> =
            (!filter.kinds.is_empty()).then(|| filter.kinds.iter().map(|k| k.as_str()).collect());
        let decision = filter.decision.as_ref().map(attenuo_core::Decision::as_str);
        let search = Search::new(filter, &self.inner.sealing, &chain)?;
        let agent = search.agent_patterns()?;
        // The column holds a JSON array of strings: look for the element as a quoted string.
        let lease = match &filter.lease {
            Some(l) => Some(like_contains(&serde_json::to_string(&l.0)?)),
            None => None,
        };
        let since = filter.since.map(super::fmt_time).transpose()?;
        let until = filter.until.map(super::fmt_time).transpose()?;
        let batch = limit(n);
        let t = tenant.as_str();
        let mut lo = bound_of(lo);
        let mut hi = bound_of(hi);
        let sql = match order {
            Order::Ascending => MATCHING_ASC,
            Order::Descending => MATCHING_DESC,
        };
        while lo <= hi {
            let rows = self.tenant_rows(
                tenant,
                sql,
                &[
                    &t,
                    &lo,
                    &hi,
                    &kinds,
                    &decision,
                    &filter.reason,
                    &search.subject,
                    &agent,
                    &lease,
                    &search.server,
                    &search.tool,
                    &filter.chain_id,
                    &since,
                    &until,
                    &batch,
                    &filter.arguments_digest,
                ],
            )?;
            let read_all = rows.len() < n;
            for entry in rows {
                let seq = bound_of(entry.seq);
                match order {
                    Order::Ascending => lo = seq.saturating_add(1),
                    Order::Descending => hi = seq.saturating_sub(1),
                }
                if search.matches(&entry.record) {
                    out.push(entry);
                    if out.len() == n {
                        return Ok(out);
                    }
                }
            }
            if read_all {
                break;
            }
        }
        Ok(out)
    }

    fn chain_open_entry(
        &self,
        tenant: &TenantId,
        entry: &AuditEntry,
    ) -> Result<DecisionRecord, AuditError> {
        self.inner.sealing.open(&tenant_chain(tenant)?, entry)
    }

    fn chain_holds_sealed(
        &self,
        tenant: &TenantId,
        from: u64,
        through: u64,
    ) -> Result<bool, AuditError> {
        let chain = tenant_chain(tenant)?;
        let trust = self.inner.trust_of(tenant);
        chain_engine::holds_sealed(through, |through| {
            self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
                let mut tx = PgTenantTx::new(tx, &chain, &trust, false)
                    .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
                chain_engine::look_for_sealed(&mut tx, from, through)
            })
        })
    }

    fn chain_open_page(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        let chain = tenant_chain(tenant)?;
        self.inner.sealing.open_page(&chain, entries, until)
    }

    fn chain_seals_records(&self, tenant: &TenantId) -> Result<bool, AuditError> {
        Ok(self.inner.sealing.seals(&tenant_chain(tenant)?))
    }

    /// Through `tenant_audit_record_id_idx (tenant, record_id)`.
    fn chain_entry_by_record_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let found = self.tenant_rows(tenant, BY_RECORD_ID, &[&tenant.as_str(), &id])?;
        Ok(found.into_iter().find(|e| e.record.id.to_string() == id))
    }

    /// Through the primary key `(tenant, seq)` from `after` on: there is no index on a tenant
    /// row's kind (the default chain has one), so the walk grows with the rows of the chain
    /// past `after` until a match.
    fn chain_first_entry_after(
        &self,
        tenant: &TenantId,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let chain = tenant_chain(tenant)?;
        let Ok(after) = i64::try_from(after) else {
            return Ok(None);
        };
        let tools = self.inner.sealing.stored_as(&chain, TagField::Tool, tool)?;
        Ok(self
            .tenant_rows(
                tenant,
                FIRST_AFTER,
                &[
                    &tenant.as_str(),
                    &kind.as_str(),
                    &tools,
                    &decision.as_str(),
                    &after,
                ],
            )?
            .pop())
    }

    /// Through `tenant_audit_chain_id_idx (tenant, chain_id, seq)`.
    fn chain_issuance_records(
        &self,
        tenant: &TenantId,
        chain_id: &str,
        leases: &[&attenuo_core::LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let rows = self.tenant_rows(tenant, ISSUANCE, &[&tenant.as_str(), &chain_id])?;
        Ok(crate::chains::issuance_of(rows, leases))
    }
}

/// The condition that keeps a row of a tenant's chain (`$1`) in what a read sees: above the
/// floor `$floor` (the tenant's trusted anchor) and at or below the tenant's head, as
/// `retained!` is for the default chain.
macro_rules! tenant_retained {
    ($floor:literal) => {
        concat!(
            "seq > ",
            $floor,
            "::bigint AND seq <= (SELECT h.seq FROM tenant_audit_heads h WHERE h.tenant = $1)"
        )
    };
}

/// [`AuditChainsIn::chain_entries_matching`]'s first cut, in `$direction`.
macro_rules! matching {
    ($direction:literal) => {
        concat!(
            "SELECT ",
            tenant_entry_columns!(),
            " FROM tenant_audit WHERE tenant = $1 AND seq >= $2 AND seq <= $3 \
             AND ($4::text[] IS NULL OR kind = ANY($4)) \
             AND ($5::text IS NULL OR decision = $5) \
             AND ($6::text IS NULL OR reason = $6) \
             AND ($7::text[] IS NULL OR originating_subject = ANY($7)) \
             AND ($8::text[] IS NULL OR agents LIKE ANY($8)) \
             AND ($9::text IS NULL OR leases LIKE $9 ESCAPE '\\') \
             AND ($10::text[] IS NULL OR server = ANY($10)) \
             AND ($11::text[] IS NULL OR tool = ANY($11)) \
             AND ($12::text IS NULL OR chain_id = $12) \
             AND ($16::text IS NULL OR arguments_digest = $16) \
             AND ($13::text IS NULL OR at::timestamptz >= \
                  $13::timestamptz - interval '1 second') \
             AND ($14::text IS NULL OR at::timestamptz <= \
                  $14::timestamptz + interval '1 second') AND ",
            tenant_retained!("$17"),
            " ORDER BY seq ",
            $direction,
            " LIMIT $15"
        )
    };
}

const MATCHING_ASC: &str = matching!("ASC");
const MATCHING_DESC: &str = matching!("DESC");
/// The allowed administrative records whose stored tool is `$2`, as `tenant_audit_admin_idx` has
/// them: its conditions stand here word for word, so the statement can use it.
const NEWEST_ADMIN: &str = concat!(
    "SELECT ",
    tenant_entry_columns!(),
    " FROM tenant_audit WHERE tenant = $1 AND tool = $2 AND kind = 'admin' \
     AND decision = 'allow' AND ",
    tenant_retained!("$4"),
    " ORDER BY seq DESC LIMIT $3"
);
/// The tenants of `$1` whose chain has a row [`NEWEST_ADMIN`] may read, the stored tool of each
/// beside it in `$2`.
const WITH_ADMIN: &str = "SELECT DISTINCT a.t FROM unnest($1::text[], $2::text[]) AS a(t, tool) \
     WHERE EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = a.t AND tool = a.tool \
     AND kind = 'admin' AND decision = 'allow')";
const BY_RECORD_ID: &str = concat!(
    "SELECT ",
    tenant_entry_columns!(),
    " FROM tenant_audit WHERE tenant = $1 AND record_id = $2 AND ",
    tenant_retained!("$3"),
    " ORDER BY seq"
);
const FIRST_AFTER: &str = concat!(
    "SELECT ",
    tenant_entry_columns!(),
    " FROM tenant_audit WHERE tenant = $1 AND kind = $2 AND tool = ANY($3) AND decision = $4 \
     AND seq > $5 AND ",
    tenant_retained!("$6"),
    " ORDER BY seq LIMIT 1"
);
const ISSUANCE: &str = concat!(
    "SELECT ",
    tenant_entry_columns!(),
    " FROM tenant_audit WHERE tenant = $1 AND chain_id = $2 \
     AND kind IN ('root_token', 'exchange') AND ",
    tenant_retained!("$3"),
    " ORDER BY seq"
);

impl PostgresAudit {
    /// The rows `sql` reads of `tenant`'s chain, its last parameter the floor of the tenant's
    /// trusted anchor, read with it in one fenced snapshot under the tenant's scope (a prune
    /// that commits between the two is not seen half done), each checked to be a record of
    /// the tenant ([`own_entries`](crate::chains::own_entries)).
    fn tenant_rows(
        &self,
        tenant: &TenantId,
        sql: &'static str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let trust = &self.inner.trust;
        let (rows, chain) = self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            let floor = bound_of(
                trust::tenant_trusted_anchor(tx, trust, &chain)?
                    .map_or(0, |a| a.anchor.through_seq),
            );
            let mut all: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params.to_vec();
            all.push(&floor);
            Ok((tx.query(sql, &all)?, chain))
        })?;
        let entries = rows.iter().map(entry_of).collect::<Result<Vec<_>, _>>()?;
        crate::chains::own_entries(&chain, entries)
    }
}

impl PostgresAudit {
    /// `(head seq, newest checkpoint seq that verifies)` of `tenant`'s chain, in one fenced
    /// snapshot of that tenant; never below one before `v2_from_seq` of an imported chain,
    /// whose imported section is not the store's to sign.
    fn tenant_head_and_newest(&self, tenant: &TenantId) -> Result<(u64, u64), AuditError> {
        let trust = self.inner.trust_of(tenant);
        let trust = &*trust;
        let t = tenant.as_str();
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let head = match tx.query_opt(
                "SELECT seq FROM tenant_audit_heads WHERE tenant = $1",
                &[&t],
            )? {
                Some(r) => seq_of(get(&r, 0)?)?,
                None => 0,
            };
            let chain = stored_in(tx, tenant)?;
            let newest = trust::tenant_newest_signed_seq(tx, trust, &chain, head)?;
            Ok((head, newest.max(signed_floor(chain.meta()))))
        })
    }

    /// The trusted keys of the checkpoints of every tenant's chain that verify, read in one
    /// platform snapshot: the tenants' part of the store's
    /// [`signing_kids`](crate::AuditLog::signing_kids).
    pub(super) fn tenant_signing_kids(
        &self,
    ) -> Result<std::collections::BTreeSet<String>, AuditError> {
        // Not fenced: a standby checks the signing keys at start-up too. Only the chains the
        // handle's own signer signs (plan PR 7): a chain under its own keys answers for its own.
        self.inner.store.platform_snapshot(|tx| {
            let heads = chain_heads_in(tx)?;
            let mut out = std::collections::BTreeSet::new();
            for (t, _) in heads {
                // The platform chain has a key of its own from its first record on.
                if t.is_platform() || self.inner.chain_keys.is_own(&t) {
                    continue;
                }
                out.extend(trust::tenant_named_kids(
                    tx,
                    &self.inner.trust,
                    &ChainRef::of(&t),
                )?);
            }
            Ok(out)
        })
    }
}

impl PostgresAudit {
    /// `plan` (the trust of the chain of `tenant`) with its keys under a ceiling read again
    /// from the key ceilings stored for that chain (schema 20, `nodes::verified_chain_ceilings`),
    /// so a node that puts a trust in force and a node that starts agree, whatever `plan` held.
    ///
    /// A key the chain's keys no longer list is trusted up to the lowest ceiling of the rows of
    /// that chain signed by a key `plan` trusts for every row (not a source store's key, not a
    /// key under a ceiling), over bytes that name the chain, and only when that key itself
    /// signed a retained version 2 checkpoint or anchor of the chain at or below the ceiling
    /// (`trust::tenant_signed_at_or_below`). So a ceiling counts only for the chain it was
    /// stored for, only when a key of that chain signed it, and only for a key the chain used.
    /// A key the chain used may since have moved. One that is the store's, another chain's
    /// signer, listed by another chain that signed a retained row of its own with it, or under
    /// a ceiling of another chain whose name sorts first is left out (`held_elsewhere`): a
    /// signer holds the private key, and its holder could sign this chain's rows at or below
    /// the ceiling. One that another chain only lists, in its trust or as a source store's key,
    /// with no row of its own signed by it, or holds under a ceiling with a name that sorts
    /// after this chain's, is taken: the keys given back for the caller to take from those
    /// chains (`take_from_others`), since a public key merely listed proves nothing. In the
    /// other order the same holds (`settle_contested`). A ceiling is never given to a key
    /// `plan` holds as a source store's key, or to a key that signed a row of the imported
    /// section (`imported`: such a key vouches for that section only). Each row left out is
    /// logged, and so is a key the chain trusted under a ceiling (in force, or in `plan`) that
    /// no stored row keeps and `plan` does not list; neither when `purpose` is [`Ceilings::Asked`].
    pub(super) fn with_stored_ceilings(
        &self,
        change: &KeyChange,
        tenant: &TenantId,
        mut plan: crate::CheckpointTrust,
        imported: &std::collections::BTreeSet<String>,
        purpose: Ceilings,
    ) -> Result<(crate::CheckpointTrust, Taken), AuditError> {
        let told = purpose == Ceilings::PutInForce;
        // The keys a stored row must be signed by: neither a source store's key nor a key
        // under a ceiling (a retired key, which signs no ceiling of another).
        let signers = plan.own_uncapped_keys();
        // Every key under a ceiling comes from the stored rows, read below. The keys under a
        // ceiling of the chain before (the trust in force, and the plan's own, since a plan
        // built from a keys file holds none) are told apart from those after, for the log.
        let mut before: std::collections::BTreeSet<String> =
            std::mem::take(&mut plan.ceilings).into_keys().collect();
        for kid in &before {
            plan.stored.remove(kid);
            plan.keys.remove(kid);
        }
        if let Some(now) = self.inner.chain_keys.given_trust(tenant).map(|t| t.state()) {
            if now.ceilings_of() == Some(tenant) {
                before.extend(now.ceilings().map(|(k, _, _)| k.to_owned()));
            }
        }
        let found = if signers.is_empty() {
            Vec::new()
        } else if let Some(read) = change.read.ceilings(tenant, &signers) {
            read
        } else {
            crate::chain_share::key_step(|| {
                self.inner.store.tenant_snapshot(tenant, |tx| {
                    let chain = stored_in(tx, tenant)?;
                    let stored = super::nodes::verified_chain_ceilings(tx, tenant, &signers)?;
                    let mut found = Vec::with_capacity(stored.len());
                    for (kid, (key, ceiling)) in stored {
                        // Not asked for a key that gets no ceiling anyway.
                        let used = plan.source.contains_key(&kid)
                            || imported.contains(&kid)
                            || trust::tenant_signed_at_or_below(tx, &chain, &kid, &key, ceiling)?;
                        found.push((kid, key, ceiling, used));
                    }
                    Ok(found)
                })
            })?
        };
        let mut taken = Vec::new();
        for (kid, key, ceiling, used) in found {
            let why = if plan.source.contains_key(&kid) {
                Some("is a source store's key")
            } else if imported.contains(&kid) {
                Some("signed a row of the chain's imported section")
            } else if !used {
                Some("signed no retained row of the chain at or below the ceiling")
            } else {
                self.held_elsewhere(&change.holders, tenant, &kid)?
            };
            if let Some(why) = why {
                if told {
                    tracing::warn!(
                        tenant = %tenant,
                        kid = %kid,
                        "a stored key ceiling of the chain names a key that {why}: the key is \
                         not trusted under that ceiling"
                    );
                }
                continue;
            }
            plan.ceilings.insert(kid.clone(), ceiling);
            plan.stored.insert(kid.clone());
            plan.keys.insert(kid.clone(), key);
            taken.push((kid, "holds it under a ceiling"));
        }
        for kid in before
            .iter()
            .filter(|k| told && !plan.ceilings.contains_key(*k) && !plan.keys.contains_key(*k))
        {
            tracing::warn!(
                tenant = %tenant,
                kid = %kid,
                "a key the chain trusted under a ceiling is no longer trusted: no stored ceiling \
                 of the chain names it that verifies under the chain's keys now (its signer was \
                 dropped?); the rows it signed read as unsigned"
            );
        }
        Ok((plan, taken))
    }
}

impl PostgresAudit {
    /// [`AuditChainsIn::chain_check_kids`], with another chain's keys under a ceiling counted
    /// as a clash only when `capped` is set (a signer may take such a key).
    fn check_kids_against(
        &self,
        holders: &KeyHolders,
        tenant: &TenantId,
        kids: &[String],
        capped: bool,
    ) -> Result<(), AuditError> {
        if !self.inner.chain_keys.own_required() {
            return Ok(());
        }
        // The store's own keys matter only to a tenant's chain; for the store's own chain they
        // are not read (a prepared swap of its signer holds the signer's lock while its trust
        // is planned).
        let mut store = std::collections::BTreeSet::new();
        if !tenant.is_default() {
            store.extend(
                crate::AuditLog::checkpoint_trust(self)
                    .kids()
                    .map(str::to_owned),
            );
            store.extend(crate::AuditLog::checkpoint_signer_kid(self));
        }
        holders.check_kids(tenant, kids, &store, capped)
    }

    /// Why a key `kid` that the chain of `tenant` used may not be given a ceiling of that
    /// chain because of another chain or the store, if it may not. In order: it is the store's;
    /// it is another chain's signer; another chain lists it with no ceiling and signed a
    /// retained version 2 row of its own chain with it (`chain_used`, read only here, when
    /// another chain lists the key); another chain holds it under a ceiling and that chain's
    /// name sorts before `tenant`'s (two chains that each used the key: the same one keeps it
    /// whichever is given its keys first). A key another chain merely lists (in its trust with
    /// no row of its own signed by it, or as a source store's key), or holds under a ceiling
    /// with a name that sorts after `tenant`'s, is no reason: that chain gives it up
    /// (`take_from_others`).
    ///
    /// # Errors
    ///
    /// A store fault while another chain's rows are read.
    fn held_elsewhere(
        &self,
        holders: &KeyHolders,
        tenant: &TenantId,
        kid: &str,
    ) -> Result<Option<&'static str>, AuditError> {
        if !self.inner.chain_keys.own_required() {
            return Ok(None);
        }
        if crate::AuditLog::checkpoint_trust(self)
            .kids()
            .any(|k| k == kid)
            || crate::AuditLog::checkpoint_signer_kid(self).as_deref() == Some(kid)
        {
            return Ok(Some("is the store's"));
        }
        for (other, held) in holders.others(tenant, kid) {
            if held.signs {
                return Ok(Some("is another chain's signer"));
            }
            if held.capped {
                if other < tenant {
                    return Ok(Some(
                        "is under a ceiling of another chain whose name sorts first",
                    ));
                }
                continue;
            }
            if let Some(key) = self.chain_trust(other).keys.get(kid) {
                if self.chain_used(other, kid, key)? {
                    return Ok(Some(
                        "is listed by another chain that signed a retained row of its own with it",
                    ));
                }
            }
        }
        Ok(None)
    }

    /// Whether `kid`, with the public key `key`, signed a retained version 2 checkpoint or
    /// anchor of the chain of `tenant`, at any seq up to its head
    /// (`trust::tenant_signed_at_or_below`). A row verifies under `key` alone, so only the
    /// holder of the private key makes one; the runtime role can insert a row that names the
    /// key, never one that verifies.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn chain_used(&self, tenant: &TenantId, kid: &str, key: &[u8]) -> Result<bool, AuditError> {
        crate::chain_share::key_step(|| {
            self.inner.store.tenant_snapshot(tenant, |tx| {
                let chain = stored_in(tx, tenant)?;
                trust::tenant_signed_at_or_below(tx, &chain, kid, key, u64::MAX)
            })
        })
    }

    /// The keys of `kids` that a chain other than `tenant`'s holds under a ceiling.
    fn capped_elsewhere<'k>(
        &self,
        holders: &KeyHolders,
        tenant: &TenantId,
        kids: impl Iterator<Item = &'k String>,
    ) -> Vec<String> {
        if !self.inner.chain_keys.own_required() {
            return Vec::new();
        }
        let mut out: Vec<String> = kids
            .filter(|k| holders.others(tenant, k).any(|(_, h)| h.capped))
            .cloned()
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Settle each key of `contested` (keys the chain of `tenant` signs with or lists with no
    /// ceiling, which another chain holds under a ceiling): the chain takes the key when it
    /// signs with it, or when `plan` lists it for every row (not as a source store's key) and
    /// it signed a retained version 2 row of this chain (`chain_used`, read only for such a
    /// key). Otherwise the key is left out of `plan`, logged, and the rest of the plan stands:
    /// a public key merely listed proves nothing, and the chain holding it under a ceiling
    /// keeps it. So a chain that lists such a key ends the same whichever chain is given its
    /// keys first: without the key, with its other keys. The keys taken are given back, each
    /// with how this chain holds it, for `take_from_others`.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn settle_contested(
        &self,
        tenant: &TenantId,
        plan: &mut crate::CheckpointTrust,
        signer: Option<&str>,
        contested: Vec<String>,
    ) -> Result<Taken, AuditError> {
        let mut taken = Vec::with_capacity(contested.len());
        for kid in contested {
            if signer == Some(kid.as_str()) {
                taken.push((kid, "signs with it"));
                continue;
            }
            let used = match plan.keys.get(&kid) {
                Some(key) if !plan.source.contains_key(&kid) => {
                    self.chain_used(tenant, &kid, key)?
                }
                _ => false,
            };
            if !used {
                plan.keys.remove(&kid);
                plan.source.remove(&kid);
                tracing::warn!(
                    tenant = %tenant,
                    kid = %kid,
                    "the chain's keys list a key another chain holds under a ceiling, and it \
                     signed no retained row of this chain: the key is left out of the chain's \
                     trust"
                );
                continue;
            }
            taken.push((kid, "lists it and signed a retained row of its own with it"));
        }
        Ok(taken)
    }

    /// Each chain other than `tenant`'s stops trusting each key of `taken` in any way it holds
    /// it (for every row, under a ceiling, or as a source store's key), logged: the chain of
    /// `tenant` takes the key (how, with each key) by the rule of `settle_contested` and
    /// `held_elsewhere`. Never another chain's signer, nor a key another chain lists and used:
    /// those refuse the key or leave it out before it is taken. Called with the chains' keys
    /// held still (`changing`), once every check passed and before this chain's trust is put
    /// in force.
    fn take_from_others(
        &self,
        change: &mut KeyChange,
        tenant: &TenantId,
        taken: &[(String, &'static str)],
    ) {
        if !self.inner.chain_keys.own_required() {
            return;
        }
        for (kid, how) in taken {
            let others: Vec<TenantId> = change
                .holders
                .others(tenant, kid)
                .map(|(t, _)| t.clone())
                .collect();
            for other in others {
                let Some(trust) = self.inner.chain_keys.given_trust(&other) else {
                    continue;
                };
                if trust.drop_key(kid) {
                    tracing::warn!(
                        tenant = %other,
                        kid = %kid,
                        taken_by = %tenant,
                        "another chain took a key the chain trusted (that chain {how}): the \
                         chain no longer trusts it, and the rows it signed read as unsigned"
                    );
                    change.renew(self, &other);
                }
            }
        }
    }
}

impl PostgresAudit {
    /// Tests: a store fault in `chain_apply_trust` while one is armed
    /// ([`PostgresAudit::fail_next_chain_trusts`]); `Ok` otherwise, and always in a build
    /// without the test hooks.
    fn trust_fault(&self) -> Result<(), AuditError> {
        #[cfg(any(test, feature = "testing"))]
        if super::log::armed(&self.inner.hooks.trust_faults) {
            return Err(put_in_by_a_test());
        }
        Ok(())
    }

    /// Tests: as [`trust_fault`](Self::trust_fault), in `chain_set_signer`
    /// ([`PostgresAudit::fail_next_chain_signers`]).
    fn signer_fault(&self) -> Result<(), AuditError> {
        #[cfg(any(test, feature = "testing"))]
        if super::log::armed(&self.inner.hooks.signer_faults) {
            return Err(put_in_by_a_test());
        }
        Ok(())
    }

    /// Tests: a store too busy for one read of a step that gives a chain its keys
    /// ([`PostgresAudit::overload_next_key_steps`]).
    pub(super) fn load_fault(&self) -> Result<(), AuditError> {
        #[cfg(any(test, feature = "testing"))]
        if super::log::armed(&self.inner.hooks.key_step_overloads) {
            return Err(AuditError::Overloaded(crate::chain_share::CONNECTIONS_FULL));
        }
        Ok(())
    }

    /// Put in force for the chain of `tenant` a trust of its signer alone (of nothing, when it
    /// has no signer: `chain_set_signer` leaves it none on a fault), after the store failed
    /// while its keys were given (fail closed), and give back `e`, logged. A chain given no
    /// keys before gets a trust of its own here, empty: it no longer trusts the store's. Nothing
    /// retries: the chain stays so until its keys are given again (a keys reload, a takeover,
    /// a start). The signer's key is first taken from any other chain that holds it under a
    /// ceiling (a signer's claim is the strongest), so no two chains trust it.
    fn fail_closed(&self, change: &mut KeyChange, tenant: &TenantId, e: AuditError) -> AuditError {
        tracing::error!(
            tenant = %tenant,
            error = %e,
            "the chain's keys could not be given: it trusts its signer's key alone (none if \
             its signer was being set) until they are given again"
        );
        if let Some(kid) = self.inner.chain_keys.own_kid(tenant) {
            self.take_from_others(change, tenant, &[(kid, "signs with it")]);
        }
        self.inner
            .chain_keys
            .put_trust_pg(tenant, crate::CheckpointTrust::default());
        change.renew(self, tenant);
        e
    }
}

#[cfg(any(test, feature = "testing"))]
fn put_in_by_a_test() -> AuditError {
    AuditError::Storage("a store fault put in by a test while the chain's keys were given".into())
}

impl crate::chain_keys::ChainKeys<super::trust::Trust> {
    /// [`ChainKeys::set_signer`] for the Postgres store: the chain's trust gains the new
    /// signer's key, as the store's trust gains its signer's, unless another chain holds that
    /// key under a ceiling while own keys are required (`capped_elsewhere`). Such a key is
    /// trusted once the chain's trust is put in force and takes it from the other chain
    /// (`chain_apply_trust`, or `fail_closed` on a store fault there), so no two chains trust it
    /// at once; until then a checkpoint it signs for this chain reads as unsigned (fail closed).
    pub(crate) fn set_signer_pg(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
        capped_elsewhere: bool,
    ) -> Option<String> {
        let own = signer
            .as_ref()
            .filter(|_| !capped_elsewhere)
            .map(|s| (s.kid(), s.public_key()));
        // The key is trusted before it signs, so a checkpoint it signs never reads as unsigned,
        // except a key another chain holds under a ceiling (`own` is then none): that one is
        // trusted only once the trust step has taken it.
        if let (Some((kid, key)), Some(trust)) = (&own, self.given_trust(tenant)) {
            trust.add(kid.clone(), key.clone());
        }
        self.set_signer(tenant, signer, || {
            let trust = super::trust::Trust::default();
            if let Some((kid, key)) = own {
                trust.add(kid, key);
            }
            trust
        })
    }

    /// Put `plan` in force for the chain of `tenant`, its own signer's key added: its keys
    /// with no ceiling, and those under a ceiling of that chain (schema 20), each no higher
    /// than the chain had it; a key under a ceiling of another chain is left out.
    pub(crate) fn put_trust_pg(&self, tenant: &TenantId, plan: crate::CheckpointTrust) {
        let own = self.own_signer_key(tenant);
        self.trust_entry(tenant).apply(plan.for_chain(tenant), own);
    }
}

#[cfg(test)]
mod chain_key_tests {
    use super::*;

    fn raw_key() -> (String, Vec<u8>) {
        let s = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        (s.kid(), s.public_key())
    }

    /// On Postgres too, a plan put in force for a tenant's chain loses every key under a
    /// ceiling (plan PR 7).
    #[test]
    fn a_chain_trust_put_in_force_has_no_key_under_a_ceiling() {
        let keys = crate::chain_keys::ChainKeys::<super::super::trust::Trust>::default();
        let t = TenantId::parse("acme").unwrap();
        let ((capped, a), (free, b)) = (raw_key(), raw_key());
        let both = crate::CheckpointTrust::default()
            .with_key(capped.clone(), a)
            .with_key(free.clone(), b);
        // Trusted first with no ceiling, so a ceiling now would keep it (the store's rule).
        keys.put_trust_pg(&t, both.clone());
        let mut plan = both;
        plan.ceilings.insert(capped, 7);
        keys.put_trust_pg(&t, plan);
        let trust = keys
            .trust_of(
                &t,
                &std::sync::Arc::new(super::super::trust::Trust::default()),
            )
            .state();
        assert_eq!(trust.kids().collect::<Vec<_>>(), vec![free.as_str()]);
        assert_eq!(trust.ceilings().count(), 0);
    }
}

#[cfg(test)]
mod statement_tests {
    use super::{NEWEST_ADMIN, WITH_ADMIN};

    /// A statement whose conditions are parameters would pass by the index of the admin records
    /// in a general plan, which knows no value of them.
    #[test]
    fn the_newest_admin_reads_name_the_conditions_of_their_index() {
        let conditions = "kind = 'admin' AND decision = 'allow'";
        let index = super::super::migrations::V24
            .split(';')
            .find(|s| s.contains("tenant_audit_admin_idx"))
            .unwrap();
        assert!(index.ends_with(&format!("WHERE {conditions}")), "{index}");
        for sql in [NEWEST_ADMIN, WITH_ADMIN] {
            assert!(sql.contains(conditions), "{sql}");
        }
    }
}
