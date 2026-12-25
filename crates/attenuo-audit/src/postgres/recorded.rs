//! Recorded changes on Postgres ([`RecordedChanges`], ADR-0037 section 5): the writes of a
//! change and its records in one transaction.
//!
//! **The transaction.** A unit begins at its first write, or at its records when it has no
//! write: `BEGIN` (`READ COMMITTED`) and the fence, as every write of the store
//! ([`PostgresLeaseStore::write_with`]), on one pooled connection the unit keeps to its end.
//! Each write runs the lease store's own code (`Writer`), in a savepoint, so a write that
//! fails or answers a refusal it rolls back (a charge over its limit) changes nothing and the
//! unit goes on, as with writes of their own; a deadlock or a serialization failure runs that
//! write again, at most [`MAX_RETRIES`](super::MAX_RETRIES) times. The first write needs no
//! savepoint: undoing it is rolling the whole transaction back, and the next write begins
//! again.
//!
//! **The records** are chained as an append chains them ([`Inner::commit`](super::log)),
//! in the unit's transaction: the head locked `FOR UPDATE` after the writes (every unit locks
//! the rows it writes first and the head last; a write after the records, a run label, locks
//! its run before them, [`ChangeUnit::hold_run`]), the pending records drained first, the
//! records past the head, the prune gate held from the head to the commit. A unit's records
//! go in whole or not at all: at the bound of unsigned entries the records are rolled back to
//! a savepoint taken before the head was locked, the signer is asked for a pass and waited
//! for (within [`SIGNING_BUDGET`](crate::SIGNING_BUDGET) and half the store's `io_timeout`,
//! the unit's locks held, the head not), and the records are tried again; when the signer gives nothing the unit fails and
//! nothing of it is applied.
//!
//! **The commit** is the append's: the admission of the node's work checked first, `COMMIT`,
//! and on a failed commit whose outcome is open the last record looked up on another
//! connection ([`chain_engine::settle_commit`]): found, the change and its records are in
//! the store together (`OutcomeUnknown { found: true }`); proved absent, neither is; else the
//! outcome is unknown. Then the head goes to the signer. A unit with no records (a takeover
//! holds an admin record back for its promotion record) commits its writes alone.
//!
//! **Tenants.** A unit is begun for one tenant, and every write of it runs the lease store's
//! code for that tenant (ADR-0039 section 7): it reads and changes that tenant's rows only.
//! Its records go to that tenant's chain (ADR-0039 section 6; plan PR 5, part 5b): the
//! default tenant's to the store's log, as before; another tenant's to its own chain, in the
//! same transaction, which row-level security lets reach that tenant's rows only. Such a unit
//! drains no pending records (they are the default chain's), and at its chain's bound it waits
//! for a signer pass that served that chain.

use std::cell::RefCell;
use std::sync::RwLockReadGuard;
use std::time::Instant;

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, DecisionRecord, LeaseId, TenantId, WindowCharge};
use time::OffsetDateTime;

use super::log::{PgChainTx, PostgresAudit};
use super::pool::{Deadline, Pooled};
use super::tenant_chain::PgTenantTx;
use super::{retryable, Connector, End, PostgresLeaseStore, Tx, Writer, MAX_RETRIES};
use crate::approval::{Approval, ApprovalTake, Approver, Holder};
use crate::budget::{ChargeOutcome, HopLimit};
use crate::chain::ChainRef;
use crate::chain_engine::{self, ChainTx, Item};
use crate::error::{AuditError, SealingFault};
use crate::hmac_keys::HmacKeys;
use crate::lease::{IssuedLease, LeaseSelector, RunLabel, SelectorRevocation};
use crate::log::AuditEntry;
use crate::pending::{ChainOptions, ChangeFailed, ChangeUnit, PendingRecordsIn, RecordedChangesIn};
use crate::record_seal;
use crate::sealed_rows::{OwedReread, Ready, TenantValues, Wanted};

impl RecordedChangesIn for PostgresAudit {
    fn begin_change(&self, tenant: &TenantId) -> Box<dyn ChangeUnit + '_> {
        self.ensure_threads();
        Box::new(PgUnit {
            audit: self,
            tenant: Some(tenant.clone()),
            st: RefCell::new(UnitState::default()),
        })
    }

    fn atomic(&self) -> bool {
        true
    }

    fn as_pending(&self) -> Option<&dyn PendingRecordsIn> {
        Some(self)
    }
}

/// What a unit holds (see the module docs).
#[derive(Default)]
struct UnitState<'a> {
    /// The connection of the open transaction; `None` before the first write and after a
    /// first write that was rolled back.
    conn: Option<Pooled<'a, Connector>>,
    /// The tenant's place among the store's connections, held with `conn`.
    slot: Option<super::ConnSlot<'a>>,
    /// The chain's turn (`ChainTurns`), taken before the place and held with `conn`: the
    /// units and appends of one chain hold one connection at a time.
    turn: Option<crate::chain_share::TurnHold<'a>>,
    deadline: Option<Deadline>,
    /// The epoch the fence checked.
    epoch: Option<i64>,
    /// What the unit's records are sealed with, got ready before the transaction began.
    seal: record_seal::Ready,
    /// Writes and reads that ran in the transaction: past the first, a write takes a savepoint.
    steps: u32,
    /// The transaction cannot go on (a statement failed with no savepoint to go back to, a
    /// lost connection, an error while chaining): the unit can only be given up.
    broken: Option<String>,
    /// The records chained, for the signer after the commit.
    chained: Option<Chained>,
    /// The prune gate, held from the head's lock to the commit.
    gate: Option<RwLockReadGuard<'a, ()>>,
    /// The keys its writes seal with, got ready before the transaction was open.
    ready: Option<Ready>,
    /// The revocations by user it made, for the read of the tenant's keys after the commit.
    owed: Vec<OwedReread>,
    /// Committed or given up.
    done: bool,
}

/// A change unit of the audit log that also writes the cluster's rows of the digests in force
/// and of the key ceilings, and rows of the key history
/// ([`ClusterStore::begin_change`](super::ClusterStore::begin_change)): those rows and the
/// unit's records commit in one transaction, or none of them does. The rows are written first,
/// then the records are chained, then the unit commits, as any unit.
pub struct ClusterChange<'a> {
    unit: PgUnit<'a>,
    node_id: &'a str,
}

impl std::fmt::Debug for ClusterChange<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterChange")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl<'a> ClusterChange<'a> {
    pub(super) fn new(audit: &'a PostgresAudit, node_id: &'a str) -> Self {
        audit.ensure_threads();
        Self {
            unit: PgUnit {
                audit,
                // The cluster's rows only: the unit reaches no tenant's rows.
                tenant: None,
                st: RefCell::new(UnitState::default()),
            },
            node_id,
        }
    }

    /// A unit of the chain of `tenant`, not the default one
    /// ([`ClusterStore::begin_change_in`](super::ClusterStore::begin_change_in)): its records
    /// go to that chain, in a transaction of that tenant, and its key ceilings are rows of that
    /// chain.
    pub(super) fn new_in(audit: &'a PostgresAudit, node_id: &'a str, tenant: &TenantId) -> Self {
        audit.ensure_threads();
        Self {
            unit: PgUnit {
                audit,
                tenant: Some(tenant.clone()),
                st: RefCell::new(UnitState::default()),
            },
            node_id,
        }
    }

    /// The tenant whose chain the unit's records go to: `None` for the default chain.
    pub fn tenant(&self) -> Option<&TenantId> {
        self.unit.tenant.as_ref().filter(|t| !t.is_default())
    }

    /// Write the digests in force at `epoch` (the next seq of that epoch), signed by `signer`
    /// in the unit's transaction, as [`ClusterStore::record_in_force`](super::ClusterStore::record_in_force)
    /// does in one of its own.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaderFenced`] when the unit's transaction is not at `epoch`; digests that
    /// are too large ([`InForceDigests::check_size`](super::InForceDigests::check_size)); a
    /// signer that gave no signature; a seq taken five times; a store fault.
    pub fn record_in_force(
        &self,
        epoch: u64,
        digests: &super::InForceDigests,
        signer: &attenuo_token::DetachedSigner,
    ) -> Result<super::InForceRecord, AuditError> {
        let e = super::big(epoch, "epoch")?;
        self.unit.step(|tx| {
            for _ in 0..5 {
                let seq = super::nodes::next_in_force_seq(tx, e)?;
                let mut record =
                    super::nodes::signed_in_force(epoch, seq, self.node_id, digests, signer)?;
                if let Some(at) = super::nodes::insert_in_force(tx, e, &record)? {
                    record.recorded_at = Some(at);
                    return Ok(End::Commit(record));
                }
            }
            Err(AuditError::Storage(
                "the digests in force were not recorded: another row took their seq five times"
                    .into(),
            ))
        })
    }

    /// Store the ceiling of the dropped key `kid` in the unit's transaction, as
    /// [`ClusterStore::record_key_ceiling`](super::ClusterStore::record_key_ceiling) does in
    /// one of its own. In a unit of another chain than the default
    /// ([`ClusterStore::begin_change_in`](super::ClusterStore::begin_change_in)) the row is that
    /// chain's, as
    /// [`ClusterStore::record_chain_key_ceiling`](super::ClusterStore::record_chain_key_ceiling)
    /// stores it: `signer` must be a key of that chain.
    ///
    /// # Errors
    ///
    /// A signer that gave no signature; a row that has its place, that the signer did not make
    /// and that has none beside it that verifies; the guard's refusal of a chain with no head; the fence's
    /// refusals; a store fault.
    pub fn record_key_ceiling(
        &self,
        kid: &str,
        public_key: &[u8],
        ceiling: u64,
        signer: &attenuo_token::DetachedSigner,
    ) -> Result<super::CeilingWrite, AuditError> {
        let row = super::nodes::signed_ceiling(self.tenant(), kid, public_key, ceiling, signer)?;
        let signer_key = signer.public_key();
        self.unit
            .step(|tx| super::nodes::insert_ceiling(tx, &row, &signer_key).map(End::Commit))
    }

    /// Add `rows` to the key history of the unit's tenant in the unit's transaction, as
    /// [`KeyHistoryIn::add_key_history`](crate::KeyHistoryIn::add_key_history) does in one of
    /// its own: a unit of the default chain writes for the default tenant. The rows get the
    /// unit's epoch. They commit with the unit, or not at all. The unit goes on after rows that
    /// were refused, without them.
    ///
    /// # Errors
    ///
    /// As [`KeyHistoryIn::add_key_history`](crate::KeyHistoryIn::add_key_history).
    pub fn record_key_history(&self, rows: &[crate::KeyHistoryRow]) -> Result<(), AuditError> {
        let default = TenantId::default_tenant();
        let tenant = self.unit.tenant.as_ref().unwrap_or(&default);
        crate::key_history::check_new(tenant, rows)?;
        if rows.is_empty() {
            return Ok(());
        }
        // A unit of the cluster's rows reaches no tenant's rows, and the table has row-level
        // security: this write runs in the default tenant's scope, and the unit's scope is put
        // back right after it. An error rolls the write back, and the scope with it.
        let unscoped = self.unit.tenant.is_none();
        self.unit.step(|tx| {
            if unscoped {
                tx.batch(&super::Scope::Tenant(tenant).settings_sql()?)?;
            }
            super::key_history::insert_rows(tx, tenant, rows)?;
            if unscoped {
                tx.batch(&super::Scope::None.settings_sql()?)?;
            }
            Ok(End::Commit(()))
        })
    }

    /// Retire the name of `tenant` in the unit's transaction, as
    /// [`AuditTenancy::tenant_name_retire`](crate::AuditTenancy::tenant_name_retire) does in one
    /// of its own: its row from `served` to `retired` with `record_id` (the id of the record
    /// the unit chains) and `now`, and the tenant's export cursors inactive. Only in a unit of
    /// the platform chain ([`ClusterStore::begin_change_in`](super::ClusterStore::begin_change_in)
    /// with the platform's name), so the row and the platform's record commit together.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] in a unit of another chain; [`AuditError::Tenancy`] for a name
    /// with no `served` row; the fence's refusals; a store fault.
    pub fn retire_name(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let platform = TenantId::platform();
        if self.unit.tenant.as_ref() != Some(&platform) {
            return Err(AuditError::Storage(
                "a name is retired only in a change unit of the platform chain".into(),
            ));
        }
        self.unit.step(|tx| {
            super::names::retire_in(tx, tenant, record_id, now, super::Scope::Tenant(&platform))
                .map(End::Commit)
        })
    }

    /// Chain `records` after the rows, as [`ChangeUnit::chain`].
    ///
    /// # Errors
    ///
    /// As [`ChangeUnit::chain`].
    pub fn chain(
        &self,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.unit.chain(records, opts)
    }

    /// Commit the rows and the records together, as [`ChangeUnit::commit`].
    ///
    /// # Errors
    ///
    /// As [`ChangeUnit::commit`].
    pub fn commit(self) -> Result<(), ChangeFailed> {
        Box::new(self.unit).commit()
    }

    /// Give the unit up: nothing of it is written.
    pub fn abandon(self, error: AuditError) -> ChangeFailed {
        Box::new(self.unit).abandon(error)
    }
}

/// The records a unit chained, and the tenant whose chain they went to (`None`: the default
/// chain).
struct Chained {
    drained: Vec<AuditEntry>,
    appended: chain_engine::Appended,
    tenant: Option<TenantId>,
}

/// A unit of [`PostgresAudit`] (see the module docs).
struct PgUnit<'a> {
    audit: &'a PostgresAudit,
    /// The tenant every write of the unit is for, its transaction begun for it (row-level
    /// security); `None` for a unit of the cluster's rows, which reaches no tenant's rows.
    tenant: Option<TenantId>,
    st: RefCell<UnitState<'a>>,
}

/// The savepoint of a write past the first.
const STEP: &str = "attenuo_step";
/// The savepoint taken before the records' head lock.
const CHAIN: &str = "attenuo_chain";

impl<'a> PgUnit<'a> {
    fn store(&self) -> &'a PostgresLeaseStore {
        &self.audit.inner.store
    }

    /// The unit's tenant, for the lease store's code it runs; a unit with none never runs
    /// it (and its transaction reaches no tenant's rows: `ensure_begun`).
    fn t(&self) -> Result<&TenantId, AuditError> {
        self.tenant
            .as_ref()
            .ok_or_else(|| AuditError::Storage("this change unit is for no tenant".into()))
    }

    /// Refuse a write or a read of another tenant than the unit's: its transaction reaches
    /// the unit's tenant's rows only.
    fn same_tenant(&self, tenant: &TenantId) -> Result<(), AuditError> {
        if self.t()? == tenant {
            Ok(())
        } else {
            Err(AuditError::Storage(format!(
                "a change unit of tenant {} cannot write for tenant {tenant}",
                self.t()?
            )))
        }
    }

    /// Begin the transaction when it is not open: `BEGIN` and the fence.
    fn ensure_begun(&self, st: &mut UnitState<'a>) -> Result<(), AuditError> {
        if let Some(why) = &st.broken {
            return Err(unusable(why));
        }
        if st.conn.is_some() {
            return Ok(());
        }
        let store = self.store();
        let scope = match &self.tenant {
            Some(t) => super::Scope::Tenant(t),
            None => super::Scope::None,
        };
        // The keys the records are sealed with, before anything is held: getting them ready may
        // call the key service and append the keys' own records. A unit of no tenant chains to
        // the default chain. A unit that sealed values asked for the same keys before
        // ([`Writer::ready`]): the key ring then has them in memory, and after a failed call it
        // leaves the key service alone for a while. Whatever they fail with, it does not stop
        // the unit: a lease revocation is never refused for the keys of its record. Its record,
        // unless it is stored with its header only, and those of any other change fail at
        // [`Self::chain_records`] with that error, which undoes the unit.
        let chain = match &self.tenant {
            Some(t) => ChainRef::of(t),
            None => ChainRef::default_chain(),
        };
        let seal = self.audit.inner.sealing.ready_or_without(&chain);
        // The run-limit keys too, for a charge or spans the unit writes later. Once they were
        // opened this does nothing. A unit that needs none does not fail for them, and one that
        // does fails there ([`Writer::hmac_keys`]).
        let _ = store.hmac.get(&store.sealing);
        // The chain's turn first, as an append takes it (`commit_tenant`), then the place,
        // then the connection; the prune gate comes later, at the head's lock.
        let turn = match &self.tenant {
            Some(t) if !t.is_default() => Some(
                self.audit
                    .inner
                    .turns
                    .take(t.as_str(), store.lock_timeout())?,
            ),
            _ => None,
        };
        let slot = store.tenant_slot(scope)?;
        let mut conn = store.pool.get()?;
        let deadline = Deadline::after(store.io_timeout());
        let mut tx = store.begin(&mut conn, deadline, "ISOLATION LEVEL READ COMMITTED", scope)?;
        if let Err(e) = store.fence(&mut tx, true) {
            let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
            return Err(e);
        }
        let epoch = tx.epoch;
        // The transaction stays open on the connection the unit keeps.
        tx.open = false;
        drop(tx);
        st.conn = Some(conn);
        st.slot = slot;
        st.turn = turn;
        st.deadline = Some(deadline);
        st.epoch = epoch;
        st.seal = seal;
        st.steps = 0;
        Ok(())
    }

    /// Run `f` on the open transaction. A statement that ended the transaction (a lost
    /// connection) leaves the unit broken.
    fn on_tx<R>(
        &self,
        st: &mut UnitState<'a>,
        f: impl FnOnce(&mut Tx<'_>) -> R,
    ) -> Result<R, AuditError> {
        let schema = self.store().schema.as_str();
        let (Some(conn), Some(deadline)) = (st.conn.as_mut(), st.deadline) else {
            return Err(unusable("the transaction is not open"));
        };
        let mut tx = Tx {
            conn,
            deadline,
            schema,
            open: true,
            epoch: st.epoch,
        };
        let out = f(&mut tx);
        let still_open = tx.open;
        // Detach the view: the transaction is the unit's, not this call's.
        tx.open = false;
        drop(tx);
        if !still_open {
            st.broken = Some("its transaction ended".into());
        }
        Ok(out)
    }

    /// Statements without parameters on the open transaction; a failure breaks the unit.
    fn batch(&self, st: &mut UnitState<'a>, sql: &str) -> Result<(), AuditError> {
        match self.on_tx(st, |tx| tx.batch(sql))? {
            Ok(()) => Ok(()),
            Err(e) => {
                st.broken = Some(format!("`{sql}` failed: {e}"));
                Err(e)
            }
        }
    }

    /// Roll the whole transaction back and give its connection back (or drop a broken one).
    fn roll_back(&self, st: &mut UnitState<'a>) {
        st.gate = None;
        if let Some(mut conn) = st.conn.take() {
            if st.broken.is_some() {
                conn.poison();
            } else {
                let deadline = st
                    .deadline
                    .unwrap_or_else(|| Deadline::after(self.store().io_timeout()));
                let mut tx = Tx {
                    conn: &mut conn,
                    deadline,
                    schema: self.store().schema.as_str(),
                    open: true,
                    epoch: st.epoch,
                };
                // A failed rollback poisons the connection; nothing was committed either way.
                let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
            }
        }
        st.steps = 0;
        st.slot = None;
        st.turn = None;
    }

    /// Undo a write that failed or answered a refusal: back to its savepoint, or, for the
    /// first write, the whole transaction (the next write begins again).
    fn undo_step(&self, st: &mut UnitState<'a>, first: bool) -> Result<(), AuditError> {
        if first {
            self.roll_back(st);
            st.broken = None;
            Ok(())
        } else {
            self.batch(st, &format!("ROLLBACK TO SAVEPOINT {STEP}"))
        }
    }

    /// One write (see the module docs).
    fn step<R>(
        &self,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut guard = self.st.borrow_mut();
            let st = &mut *guard;
            self.ensure_begun(st)?;
            let first = st.steps == 0 && st.chained.is_none();
            if !first {
                self.batch(st, &format!("SAVEPOINT {STEP}"))?;
            }
            let out = self.on_tx(st, &mut f)?;
            if st.broken.is_some() {
                let e = match out {
                    Err(e) => e,
                    Ok(_) => unusable("its transaction ended"),
                };
                return Err(e);
            }
            match out {
                Ok(End::Commit(r)) => {
                    st.steps += 1;
                    return Ok(r);
                }
                Ok(End::Rollback(r)) => {
                    self.undo_step(st, first)?;
                    return Ok(r);
                }
                Err(e) => {
                    self.undo_step(st, first)?;
                    if retryable(&e) && attempt <= MAX_RETRIES {
                        drop(guard);
                        std::thread::sleep(super::jitter(attempt));
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Chain `records` in the open transaction (see the module docs).
    fn chain_records(
        &self,
        st: &mut UnitState<'a>,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let inner: &'a super::log::Inner = &self.audit.inner;
        let every = inner.every();
        let deadline = Instant::now() + signer_wait(self.store().io_timeout());
        let other = self.tenant.clone().filter(|t| !t.is_default());
        let unscoped = self.tenant.is_none();
        let seal = st.seal.clone();
        let sealed = seal.seals();
        // From memory: the transaction is open. A key dropped since the unit began ends the
        // unit, whose change must not commit without its records; it may be run again. A unit
        // that began without keys chains a denial or a lease revocation with its header only.
        let made = records
            .into_iter()
            .map(|r| match &other {
                Some(t) => seal.item(crate::chains::stamped(&ChainRef::of(t), r)?),
                None => seal.item(r),
            })
            .collect::<Result<Vec<Item>, _>>();
        let mut records = made.inspect_err(|e| {
            st.broken = Some(format!("its records could not be sealed: {e}"));
        })?;
        loop {
            st.gate = Some(
                inner
                    .gate
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            self.batch(
                st,
                &format!("SET LOCAL synchronous_commit = on; SAVEPOINT {CHAIN}"),
            )?;
            let batch = std::mem::take(&mut records);
            let out = self.on_tx(st, |tx| {
                if let Some(t) = &other {
                    // The tenant's own chain, in the unit's transaction of that tenant.
                    let chain = ChainRef::of(t);
                    let chain_trust = inner.trust_of(t);
                    let Some(mut ctx) = PgTenantTx::new(tx, &chain, &chain_trust, true) else {
                        return Err(AuditError::ChainNotServed("not a tenant chain".into()));
                    };
                    let head = ctx.head_link()?;
                    inner.signer.check_head_chain(t, (head.0, &head.1))?;
                    // The tenant's pending records first, into its own chain only.
                    let drained = super::pending::drain_in(&mut ctx, every, sealed)?;
                    let appended = chain_engine::append_in(
                        &mut ctx,
                        batch,
                        every,
                        chain_engine::Bound::of(opts.slack),
                    )
                    .map_err(|(e, _)| e)?;
                    if !appended.rest.is_empty() {
                        return Ok(Err(appended));
                    }
                    ctx.flush()?;
                    super::pending::delete_drained(&mut ctx, &drained.ids)?;
                    return Ok(Ok((drained, appended)));
                }
                // A unit of no tenant (the cluster's rows, `ClusterChange`) drains the default
                // tenant's pending records first as any default unit does: `audit_pending` has
                // row-level security (schema 15), so this step runs in the default tenant's
                // scope, and the unit's scope is put back right after it.
                if unscoped {
                    tx.batch(&super::Scope::Tenant(&TenantId::default_tenant()).settings_sql()?)?;
                }
                let out = (|| {
                    let mut ctx = PgChainTx::new(tx, true, &inner.trust);
                    let head = ctx.head_link()?;
                    inner.signer.check_head(&head)?;
                    let drained = super::pending::drain_in(&mut ctx, every, sealed)?;
                    let appended = chain_engine::append_in(
                        &mut ctx,
                        batch,
                        every,
                        chain_engine::Bound::of(opts.slack),
                    )
                    .map_err(|(e, _)| e)?;
                    if !appended.rest.is_empty() {
                        return Ok(Err(appended));
                    }
                    ctx.flush()?;
                    super::pending::delete_drained(&mut ctx, &drained.ids)?;
                    Ok(Ok((drained, appended)))
                })();
                if unscoped && out.is_ok() {
                    tx.batch(&super::Scope::None.settings_sql()?)?;
                }
                out
            })?;
            match out {
                Ok(Ok((drained, appended))) => {
                    let entries = appended.entries.clone();
                    st.chained = Some(Chained {
                        drained: drained.entries,
                        appended,
                        tenant: other.clone(),
                    });
                    return Ok(entries);
                }
                Ok(Err(at_bound)) => {
                    // At the bound: nothing of the records stays; wait for the signer, then
                    // again.
                    records = at_bound.into_items();
                    self.batch(st, &format!("ROLLBACK TO SAVEPOINT {CHAIN}"))?;
                    st.gate = None;
                    match &other {
                        Some(t) => self.audit.request_chains_pass(
                            std::slice::from_ref(t),
                            deadline,
                            None,
                        )?,
                        None => self.audit.request_pass(deadline, None)?,
                    }
                }
                Err(e) => {
                    st.broken = Some(format!("its records could not be chained: {e}"));
                    return Err(e);
                }
            }
        }
    }
}

/// How long a unit at the bound of unsigned entries waits for the signer, its transaction
/// open: [`SIGNING_BUDGET`](crate::SIGNING_BUDGET), and never more than half the store's
/// `io_timeout` (finding B5). The unit holds the epoch row's share lock and its own row locks
/// while it waits, so a takeover and the writes behind them wait too; the bound keeps that
/// wait apart from, and shorter than, the deadline of the transaction itself, which still
/// leaves time for the records and the commit.
pub(crate) fn signer_wait(io_timeout: std::time::Duration) -> std::time::Duration {
    crate::SIGNING_BUDGET.min(io_timeout / 2)
}

/// The error of a unit that cannot go on.
fn unusable(why: &str) -> AuditError {
    AuditError::Storage(format!(
        "the change and its records cannot go on: {why}; nothing of it is applied"
    ))
}

/// The error of a unit that needs a key of its tenant once its transaction is open: getting
/// one can append to the chain whose turn the unit holds.
fn no_key_while_open() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "a key is needed while the change is open, when none can be got".into(),
    }
}

impl Writer for PgUnit<'_> {
    fn run_with<R>(
        &self,
        tenant: &TenantId,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.same_tenant(tenant)?;
        self.step(f)
    }

    fn read_first<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.same_tenant(tenant)?;
        // Before the unit's first write, in a fenced snapshot of its own, as the store's read
        // first: the unit's transaction (and the epoch's share lock with it) begins only at
        // a write, so a decision that takes no approval holds none while its policy runs.
        if self.st.borrow().conn.is_none() {
            return self.store().tenant_fenced_snapshot(tenant, f);
        }
        // In the open transaction a read changes nothing: it needs no savepoint of its own
        // beyond the write's, and is not run again (a read is not a deadlock victim).
        let mut f = Some(f);
        self.step(|tx| match f.take() {
            Some(f) => f(tx).map(End::Commit),
            None => Err(AuditError::Storage("a read ran twice".into())),
        })
    }

    fn quotas(&self) -> &crate::TenantQuotas {
        &self.store().quotas
    }

    fn commits(&self) -> bool {
        false
    }

    fn reread_at_commit(&self, wanted: &Wanted<'_>) {
        if let Some(owed) = OwedReread::of(wanted) {
            self.st.borrow_mut().owed.push(owed);
        }
    }

    fn seals(&self, tenant: &TenantId) -> bool {
        self.store().sealing.seals(tenant)
    }

    fn values(&self, tenant: &TenantId) -> Result<TenantValues, AuditError> {
        self.same_tenant(tenant)?;
        let store = self.store();
        if store.sealing.seals(tenant) && self.st.borrow().conn.is_some() {
            return Err(no_key_while_open());
        }
        store.values(tenant)
    }

    /// The keys are got ready before the unit's transaction begins, so before it takes the
    /// chain's turn: a key record is an append to that chain. Once it is open only the keys
    /// it has are used.
    fn ready(&self, tenant: &TenantId, again: bool) -> Result<Ready, AuditError> {
        self.same_tenant(tenant)?;
        let mut st = self.st.borrow_mut();
        if let Some(ready) = st.ready.as_ref().filter(|_| !again) {
            return Ok(ready.clone());
        }
        let sealer = self.store().sealing.tenant(tenant);
        if sealer.is_some() && st.conn.is_some() {
            return Err(no_key_while_open());
        }
        let ready = Ready::prepare(tenant, sealer)?;
        st.ready = Some(ready.clone());
        Ok(ready)
    }

    fn hmac_keys(&self) -> Result<&HmacKeys, AuditError> {
        let store = self.store();
        if self.st.borrow().conn.is_some() {
            return store.hmac.held();
        }
        store.hmac.get(&store.sealing)
    }
}

impl PgUnit<'_> {
    /// A write checked against the tenant's quota of `kind` is the first write of its unit:
    /// its quota lock is then the first lock after the epoch fence's share lock, before every
    /// row and subject lock of the unit (`leases::lock_quota`), so two such writes never wait
    /// on each other in a cycle. Every unit that makes one relies on this order; checked in
    /// debug builds only, for a tenant with a cap of `kind` (none takes the lock otherwise).
    fn quota_write_first(&self, kind: crate::QuotaKind) -> Result<(), AuditError> {
        let t = self.t()?;
        debug_assert!(
            self.quotas().cap(t, kind).is_none() || self.st.borrow().conn.is_none(),
            "a write counted against the {} quota must be the first write of its unit",
            kind.key()
        );
        Ok(())
    }
}

impl ChangeUnit for PgUnit<'_> {
    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        self.quota_write_first(crate::QuotaKind::LiveLeases)?;
        super::leases::register_issued_on(self, self.t()?, issued)
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        super::budgets::hop_limits_on(self, self.t()?, lease, limits)
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.quota_write_first(crate::QuotaKind::LiveLeases)?;
        super::leases::renew_on(self, self.t()?, lease, new_expires_at, now)
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        super::leases::revoke_on(self, self.t()?, lease, reason, now)
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        super::leases::revoke_selected_on(self, self.t()?, selector, reason, now)
    }

    fn hold_run(&self, chain_id: &LeaseId) -> Result<(), AuditError> {
        let t = self.t()?.as_str();
        self.step(|tx| {
            match tx.query_opt(
                "SELECT 1 FROM leases WHERE id = $1 AND tenant = $2 FOR UPDATE",
                &[&chain_id.0, &t],
            )? {
                Some(_) => Ok(End::Commit(())),
                None => Err(AuditError::UnknownLease(chain_id.0.clone())),
            }
        })
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        super::leases::add_label_on(self, self.t()?, chain_id, label)
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.store()
            .add_spans_on(self, self.t()?, chain_id, seq, spans)
    }

    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        self.store()
            .add_message_spans_on(self, self.t()?, chain_id, seq, spans)
    }

    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        self.quota_write_first(crate::QuotaKind::PendingApprovals)?;
        super::approvals::create_on(self, self.t()?, approval)
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        super::approvals::decide_on(self, self.t()?, id, grant, approver, now)
    }

    fn take_approval(
        &self,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        super::approvals::take_on(
            self,
            self.t()?,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    fn take_approval_by_id(
        &self,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        super::approvals::take_by_id_on(
            self,
            self.t()?,
            id,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
        super::approvals::restore_on(self, self.t()?, id, decision_id)
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        _defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        // Never deferred: the records commit with the charge, synced.
        self.store()
            .charge_on(self, self.t()?, decision_id, charges, windows, at)
            .map(|o| (o, false))
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        super::budgets::refund_on(self, self.t()?, decision_id, at)
    }

    fn chain(
        &self,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        #[cfg(any(test, feature = "testing"))]
        {
            let hooks = &self.audit.inner.hooks;
            let skipped = super::log::skip_one(&hooks.unit_chains_to_skip);
            if !skipped {
                super::log::take_hook(&hooks.before_unit_chain);
            }
        }
        let mut guard = self.st.borrow_mut();
        let st = &mut *guard;
        if st.chained.is_some() {
            return Err(AuditError::Storage(
                "a change unit chains its records once".into(),
            ));
        }
        if records.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_begun(st)?;
        // A lock of the chain's head not granted in time is the chain being busy (503).
        self.chain_records(st, records, opts)
            .map_err(super::busy_if_lock_timeout)
    }

    fn commit(self: Box<Self>) -> Result<(), ChangeFailed> {
        #[cfg(any(test, feature = "testing"))]
        {
            let hooks = &self.audit.inner.hooks;
            let skipped = super::log::skip_one(&hooks.unit_commits_to_skip);
            if !skipped {
                super::log::take_hook(&hooks.before_unit_commit);
            }
        }
        let mut guard = self.st.borrow_mut();
        let st = &mut *guard;
        st.done = true;
        if let Some(why) = st.broken.clone() {
            self.roll_back(st);
            return Err(ChangeFailed {
                error: unusable(&why),
                applied: false,
                not_replicated: false,
            });
        }
        if st.conn.is_none() {
            // Nothing was written.
            return Ok(());
        }
        let store = self.store();
        // Work whose admission was withdrawn meanwhile (another term, another takeover
        // attempt) commits nothing (as `PostgresLeaseStore::write_with`).
        if !store.leader_fence().admitted_here() {
            self.roll_back(st);
            return Err(ChangeFailed {
                error: AuditError::LeaderFenced {
                    epoch: store.leader_fence().held_epoch(),
                },
                applied: false,
                not_replicated: false,
            });
        }
        let inner = &self.audit.inner;
        #[cfg(any(test, feature = "testing"))]
        let fault = inner
            .hooks
            .commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        #[cfg(not(any(test, feature = "testing")))]
        let fault: Option<((), bool)> = None;
        // The transaction ends either way: `COMMIT` sent, or the connection dropped.
        let sent = self.on_tx(st, |tx| inner.send_commit(tx, fault));
        st.gate = None;
        let conn = st.conn.take();
        // The transaction has ended: the next unit or append of the chain may go.
        st.turn = None;
        // Kept to the end: the lookup of an open outcome reads under it, never a second one.
        let slot = st.slot.take();
        let chained = st.chained.take();
        let error = match sent {
            Ok(Ok(())) => {
                drop(conn);
                drop(slot);
                if let Some(c) = &chained {
                    self.after_commit(c);
                }
                // The change stands whatever this finds.
                return self
                    .settle_owed(std::mem::take(&mut st.owed))
                    .map_err(|error| ChangeFailed {
                        error,
                        applied: true,
                        not_replicated: false,
                    });
            }
            Ok(Err(e)) => e,
            Err(e) => (false, e),
        };
        drop(conn);
        let (server_rolled_back, error) = error;
        let Some(c) = chained else {
            // Writes alone: nothing to look up.
            return Err(if server_rolled_back {
                ChangeFailed {
                    error,
                    applied: false,
                    not_replicated: false,
                }
            } else {
                ChangeFailed {
                    error: AuditError::OutcomeUnknown { found: false },
                    applied: true,
                    not_replicated: super::is_not_replicated(&error),
                }
            });
        };
        // The last record is looked up: its hash commits to every entry before it, and the
        // writes committed with it or not at all.
        let last: Vec<AuditEntry> = c
            .appended
            .entries
            .last()
            .or(c.drained.last())
            .cloned()
            .into_iter()
            .collect();
        #[cfg(any(test, feature = "testing"))]
        super::log::take_hook(&inner.hooks.before_lookup);
        let lookup = |last: &[AuditEntry]| match &c.tenant {
            Some(t) => self.audit.inner.lookup_tenant(t, last, slot.as_ref()),
            None => inner.lookup(last),
        };
        #[cfg(any(test, feature = "testing"))]
        let found = match fault {
            Some((_, false)) => Err(AuditError::Storage("the lookup failed (test hook)".into())),
            _ => lookup(&last),
        };
        #[cfg(not(any(test, feature = "testing")))]
        let found = lookup(&last);
        let outcome = chain_engine::settle_commit(&last, server_rolled_back, found);
        if matches!(outcome, chain_engine::Outcome::Committed { ours: true }) {
            self.after_commit(&c);
        }
        let applied = !matches!(outcome, chain_engine::Outcome::Absent);
        Err(ChangeFailed {
            error: chain_engine::uncertain_error(outcome, &error),
            applied,
            not_replicated: super::is_not_replicated(&error),
        })
    }

    fn abandon(self: Box<Self>, error: AuditError) -> ChangeFailed {
        let mut guard = self.st.borrow_mut();
        let st = &mut *guard;
        st.done = true;
        self.roll_back(st);
        ChangeFailed {
            error,
            applied: false,
            not_replicated: false,
        }
    }
}

impl PgUnit<'_> {
    /// Read the tenant's index keys again after the commit, for the revocations by user the
    /// unit made ([`OwedReread::settle`]).
    fn settle_owed(&self, owed: Vec<OwedReread>) -> Result<(), AuditError> {
        if owed.is_empty() {
            return Ok(());
        }
        let tenant = self.t()?;
        let store = self.store();
        let values = store.values(tenant)?;
        for owed in owed {
            owed.settle(&values, |wanted| {
                store.tenant_fenced_snapshot(tenant, |tx| {
                    super::leases::selected(tx, tenant.as_str(), wanted)
                })
            })?;
        }
        Ok(())
    }

    /// After the commit: the records' head handed to the signer of their chain.
    fn after_commit(&self, c: &Chained) {
        match &c.tenant {
            Some(t) => self
                .audit
                .inner
                .after_commit_tenant(t, &c.drained, &c.appended),
            None => self.audit.inner.after_commit(&c.drained, &c.appended),
        }
    }
}

impl Drop for PgUnit<'_> {
    fn drop(&mut self) {
        let st = self.st.get_mut();
        if !st.done {
            // Neither committed nor given up (an early return, a panic): nothing is applied.
            let mut st = std::mem::take(st);
            self.roll_back(&mut st);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    /// Finding B5: the unit's wait for the signer is bounded on its own, and shorter than the
    /// store's `io_timeout`, whatever that is set to.
    #[test]
    fn a_unit_waits_for_the_signer_less_than_its_io_timeout() {
        assert_eq!(
            super::signer_wait(Duration::from_secs(10)),
            crate::SIGNING_BUDGET
        );
        assert_eq!(
            super::signer_wait(Duration::from_secs(3)),
            Duration::from_millis(1500)
        );
        for ms in [1, 100, 1000, 2500, 5000, 60_000] {
            let io = Duration::from_millis(ms);
            let wait = super::signer_wait(io);
            assert!(
                wait < io && wait <= crate::SIGNING_BUDGET,
                "{ms} ms: {wait:?}"
            );
        }
    }
}
