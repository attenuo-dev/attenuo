//! Pending records and recorded changes (ADR-0037 section 5): a store change written together
//! with its decision record, in one transaction.
//!
//! **Recorded changes** ([`RecordedChanges`], [`ChangeUnit`]). A request that changes the
//! lease store and records the change (an issuance, a renewal, an approval decision, a charge,
//! a revocation, a refund, ...) opens a unit, makes its writes through it, and hands the unit
//! its records, which take their place in the hash chain in the change's own transaction.
//! On Postgres ([`RecordedChanges::atomic`]) the writes and the records commit together, under
//! the same leader fence and admission check, so a node deposed or killed between the two
//! leaves neither. On SQLite the lease store and the audit log write through separate
//! connections (the log through its own writer thread), so [`TwoStep`] applies each write at
//! once and appends the records after it, as before: a crash between the two leaves the
//! change without its record (a single node; the caller still undoes the change when the
//! append fails). The memory stores use [`TwoStep::locked`]: one lock held from the unit's
//! first write to its records.
//!
//! **Pending records** ([`PendingRecords`]). A revocation, a refund or an approval grant can
//! also be written with its record outside the chain, in `audit_pending`: the record is
//! durable as soon as the effect is, and the next append moves the pending records into the
//! chain, in id order, before its own records; a timer drains them when nothing is appended. A
//! pending row can be deleted only once its record is in the chain (a trigger refuses any other
//! delete). The server uses it for a revocation whose record cannot be chained (the log is at
//! its bound): a revocation always applies.
//!
//! A revocation is defensive and always applies. A refund and a grant widen what an agent may
//! do, so they are refused, and change nothing, when the log is at its bound of unsigned
//! entries ([`ordinary_tail_limit`](crate::ordinary_tail_limit), counting the pending records
//! too): a grant then never exists without a durable record, and a refund is never applied
//! when its record cannot be written (ADR-0035 follow-up 5).
//!
//! Only the Postgres store implements [`PendingRecords`] and an atomic [`RecordedChanges`]
//! (`PostgresAudit`, feature `postgres`).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, DecisionRecord, LeaseId, TenantId, WindowCharge};
use time::OffsetDateTime;

use crate::approval::{Approval, ApprovalTake, Approver, Holder};
use crate::audit_store::AuditLog;
use crate::budget::{ChargeOutcome, HopLimit};
use crate::chains::AuditChainsIn;
use crate::error::AuditError;
use crate::lease::{IssuedLease, LeaseSelector, RunLabel, SelectorRevocation};
use crate::log::{AuditEntry, AuditSink};
use crate::scoped::TenantScoped;
use crate::store::{LeaseStore, TenantLeaseStore};

/// What a [`PendingRecords`] method did, and the id of the record it wrote with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded<T> {
    /// The method's own answer (what the lease-store method answers).
    pub value: T,
    /// The `id` of the decision record written in the same transaction, pending until an
    /// append moves it into the chain ([`PendingRecords::wait_recorded`]).
    pub record_id: String,
}

/// The lease-store writes that carry their decision record in their own transaction (see the
/// module docs). Each `record` closure builds the record from what the write did; it may be
/// called more than once (a transaction run again after a deadlock), and only the record of
/// the transaction that commits is kept.
///
/// # Errors
///
/// Every method can fail as the lease-store method it wraps can, and on a store fault; nothing
/// is written then, neither the effect nor the record.
pub trait PendingRecords: Send + Sync {
    /// [`LeaseRegistry::revoke`](crate::LeaseRegistry::revoke), with its record. Never refused
    /// at the bound: the record may use the checkpoint slack when the revocation revoked a
    /// lease and the record is [`slack_eligible`](crate::slack_eligible).
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke`](crate::LeaseRegistry::revoke).
    fn revoke_recorded(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`LeaseRegistry::revoke_selected`](crate::LeaseRegistry::revoke_selected), with its
    /// record. Never refused at the bound, as [`revoke_recorded`](Self::revoke_recorded).
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke_selected`](crate::LeaseRegistry::revoke_selected).
    fn revoke_selected_recorded(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError>;

    /// [`RunLimits::refund`](crate::RunLimits::refund), with its record. Refused at the bound.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::refund`](crate::RunLimits::refund), and [`AuditError::Signer`] (kind
    /// `unavailable`) when the log is at its bound of unsigned entries: nothing is refunded.
    fn refund_recorded(
        &self,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`ApprovalStore::decide_approval`](crate::ApprovalStore::decide_approval) with `grant`
    /// set, with its record. Refused at the bound.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::decide_approval`](crate::ApprovalStore::decide_approval), and
    /// [`AuditError::Signer`] (kind `unavailable`) when the log is at its bound of unsigned
    /// entries: the approval stays pending.
    fn grant_approval_recorded(
        &self,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError>;

    /// How many records are pending now.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn pending_records(&self) -> Result<u64, AuditError>;

    /// Wait until the record `record_id` is in the chain, at most `timeout`, asking for a
    /// drain; its entry, or `None` when it is still pending then (the admin revocation answers
    /// `"audit_pending": true`).
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Corrupt`] for a row that does not decode.
    fn wait_recorded(
        &self,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError>;
}

/// [`PendingRecords`] as a store implements it: each write takes the tenant first and acts
/// within it, as the lease-store method it wraps does ([`crate::store`]). The pending records
/// themselves are the tenant's: each goes to its tenant's own chain (plan PR 5, part 5c).
///
pub trait PendingRecordsIn: Send + Sync {
    /// [`PendingRecords::revoke_recorded`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::revoke_recorded`].
    fn revoke_recorded(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`PendingRecords::revoke_selected_recorded`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::revoke_selected_recorded`].
    fn revoke_selected_recorded(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError>;

    /// [`PendingRecords::refund_recorded`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::refund_recorded`].
    fn refund_recorded(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`PendingRecords::grant_approval_recorded`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::grant_approval_recorded`].
    fn grant_approval_recorded(
        &self,
        tenant: &TenantId,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError>;

    /// [`PendingRecords::pending_records`] of `tenant`: its pending records, which go to its
    /// own chain.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::pending_records`].
    fn pending_records(&self, tenant: &TenantId) -> Result<u64, AuditError>;

    /// [`PendingRecords::wait_recorded`] of `tenant`: the record is looked for in its chain.
    ///
    /// # Errors
    ///
    /// As [`PendingRecords::wait_recorded`].
    fn wait_recorded(
        &self,
        tenant: &TenantId,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError>;
}

/// How the records of a [`ChangeUnit`] are chained.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainOptions {
    /// The records may use the checkpoint slack, as
    /// [`AuditLog::append_with_slack`] (a defensive action that changed something).
    pub slack: bool,
    /// The records are committed with a synced commit, as
    /// [`AuditSink::append_synced`] (a charge whose sync was left to its record). Every commit
    /// on Postgres is synced.
    pub synced: bool,
}

/// Why a [`ChangeUnit`] did not commit with its records.
#[derive(Debug)]
pub struct ChangeFailed {
    /// The error: of the write or the append that failed, or of the commit.
    pub error: AuditError,
    /// Some of the change may be in the store without its records. On a store that is not
    /// atomic ([`TwoStep`]) that is so once a write of the unit succeeded; the caller then
    /// does what it did when the change and its record were two writes (undo the change, or
    /// keep it as unsettled when the record may be in the log). On an atomic store it is so
    /// only when the commit's outcome is unknown ([`AuditError::may_be_in_log`]): the change
    /// and its records are then in the store together, or neither is, and the caller treats
    /// it as before too; or when a revocation by user committed with its records and other
    /// leases of the user may be active ([`AuditError::Sealing`]): the caller revokes again.
    /// Otherwise nothing of the unit is in the store.
    pub applied: bool,
    /// The commit came with a warning of the database that it may not have reached a
    /// synchronous standby (Postgres): the change and its records are in the primary, and a
    /// failover may lose them together. `error` is [`AuditError::OutcomeUnknown`] then, as for
    /// a commit whose answer was lost, but nothing read on the primary settles this one.
    pub not_replicated: bool,
}

impl std::fmt::Display for ChangeFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

/// Stores that write a change of the lease store and the records of that change together (see
/// the module docs), as a request reaches them for one tenant: through a
/// [`TenantScoped`] handle on a [`RecordedChangesIn`], or a
/// [`TenantTwoStep`].
pub trait RecordedChanges: Send + Sync {
    /// A new unit, bound to the tenant of the handle. Nothing is written until its first
    /// write; it holds nothing until then.
    fn begin_change(&self) -> Box<dyn ChangeUnit + '_>;

    /// The writes of a unit and its records commit together (Postgres), or the writes apply
    /// one by one and the records are appended after them ([`TwoStep`]).
    fn atomic(&self) -> bool;

    /// The store's pending records, when it keeps them (Postgres): what a revocation whose
    /// records cannot be chained falls back to.
    fn as_pending(&self) -> Option<&dyn PendingRecords> {
        None
    }
}

/// [`RecordedChanges`] as a store implements it: a unit is begun for one tenant, and every
/// write it makes is within that tenant ([`crate::store`]).
pub trait RecordedChangesIn: Send + Sync {
    /// A new unit bound to `tenant`: each of its writes acts within `tenant`, as the
    /// tenant-taking lease-store method of the same name does. Nothing is written until its
    /// first write; it holds nothing until then.
    fn begin_change(&self, tenant: &TenantId) -> Box<dyn ChangeUnit + '_>;

    /// [`RecordedChanges::atomic`].
    fn atomic(&self) -> bool;

    /// [`RecordedChanges::as_pending`], for every tenant.
    fn as_pending(&self) -> Option<&dyn PendingRecordsIn> {
        None
    }
}

/// One change of the lease store and its records (see the module docs), bound to the tenant it
/// was begun for: every write is within that tenant. The writes are those
/// of the lease-store traits, with the same answers and errors; a write that fails changes
/// nothing, and the unit goes on. [`chain`](Self::chain) puts the records in the chain; writes
/// after it are allowed (a run label names its record's seq). [`commit`](Self::commit) ends
/// the unit.
///
/// Dropping a unit without committing it rolls back what an atomic store holds. A
/// [`TwoStep`] unit has applied each write already: the caller undoes them as before.
pub trait ChangeUnit {
    /// [`LeaseRegistry::register_issued`](crate::LeaseRegistry::register_issued).
    ///
    /// # Errors
    ///
    /// As that method.
    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError>;

    /// [`RunLimits::record_hop_limits`](crate::RunLimits::record_hop_limits).
    ///
    /// # Errors
    ///
    /// As that method.
    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError>;

    /// [`LeaseRegistry::renew`](crate::LeaseRegistry::renew).
    ///
    /// # Errors
    ///
    /// As that method.
    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::revoke`](crate::LeaseRegistry::revoke).
    ///
    /// # Errors
    ///
    /// As that method.
    fn revoke(&self, lease: &LeaseId, reason: &str, now: OffsetDateTime)
        -> Result<u64, AuditError>;

    /// [`LeaseRegistry::revoke_selected`](crate::LeaseRegistry::revoke_selected).
    ///
    /// # Errors
    ///
    /// As that method.
    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError>;

    /// Lock the run `chain_id` (its root lease row) for the rest of the unit, before its
    /// records are chained, so that writes to the run after [`chain`](Self::chain) take no new
    /// lock on it while the unit holds the log's head (every other unit locks lease rows
    /// first and the head last). A no-op where the writes apply one by one.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no such lease; a store fault.
    fn hold_run(&self, chain_id: &LeaseId) -> Result<(), AuditError>;

    /// [`RunState::add_label`](crate::RunState::add_label).
    ///
    /// # Errors
    ///
    /// As that method.
    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError>;

    /// [`RunState::add_spans`](crate::RunState::add_spans).
    ///
    /// # Errors
    ///
    /// As that method.
    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError>;

    /// [`RunState::add_message_spans`](crate::RunState::add_message_spans).
    ///
    /// # Errors
    ///
    /// As that method.
    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError>;

    /// [`ApprovalStore::create_approval`](crate::ApprovalStore::create_approval).
    ///
    /// # Errors
    ///
    /// As that method.
    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError>;

    /// [`ApprovalStore::decide_approval`](crate::ApprovalStore::decide_approval).
    ///
    /// # Errors
    ///
    /// As that method.
    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError>;

    /// [`ApprovalStore::take_approval`](crate::ApprovalStore::take_approval).
    ///
    /// # Errors
    ///
    /// As that method.
    fn take_approval(
        &self,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// [`ApprovalStore::take_approval_by_id`](crate::ApprovalStore::take_approval_by_id).
    ///
    /// # Errors
    ///
    /// As that method.
    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// [`ApprovalStore::restore_approval`](crate::ApprovalStore::restore_approval).
    ///
    /// # Errors
    ///
    /// As that method.
    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError>;

    /// [`RunLimits::charge_windowed`](crate::RunLimits::charge_windowed).
    ///
    /// # Errors
    ///
    /// As that method.
    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError>;

    /// [`RunLimits::refund`](crate::RunLimits::refund).
    ///
    /// # Errors
    ///
    /// As that method.
    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError>;

    /// Put `records` in the chain, in order, with every rule of an append (the bound of
    /// unsigned entries, the slack when `opts` allows it, the pending records drained first,
    /// the checkpoint signed after the commit). On an atomic store they are in the unit's
    /// transaction and commit with it; [`TwoStep`] appends them now. At most once per unit;
    /// after an error the unit is to be given up ([`abandon`](Self::abandon)).
    ///
    /// # Errors
    ///
    /// As an append ([`AuditSink::append`]); on an atomic store also the error of a write
    /// that left the unit unusable (a lost connection).
    fn chain(
        &self,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// End the unit: commit what it holds. A unit whose records were not chained commits
    /// its writes alone (a takeover holds an admin record back for its promotion record).
    ///
    /// # Errors
    ///
    /// [`ChangeFailed`]: the commit failed, or the unit is unusable; see its `applied`.
    fn commit(self: Box<Self>) -> Result<(), ChangeFailed>;

    /// Give the unit up after `error`: roll back what an atomic store holds, and say whether
    /// some of the change may still be in the store.
    fn abandon(self: Box<Self>, error: AuditError) -> ChangeFailed;

    /// [`chain`](Self::chain) and then [`commit`](Self::commit).
    ///
    /// # Errors
    ///
    /// [`ChangeFailed`] for either.
    fn commit_with(
        self: Box<Self>,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, ChangeFailed> {
        match self.chain(records, opts) {
            Ok(entries) => self.commit().map(|()| entries),
            Err(e) => Err(self.abandon(e)),
        }
    }
}

/// [`RecordedChangesIn`] over a lease store and an audit log that write through separate
/// connections (SQLite) or separate locks (the memory stores): each write applies at once,
/// and the records are appended after it. Not atomic: a crash between the two leaves the
/// change without its record. A unit begun for a tenant writes through a
/// [`TenantScoped`] handle of that tenant on the lease store.
pub struct TwoStep {
    leases: Arc<dyn LeaseStore>,
    log: TwoStepLog,
}

/// [`RecordedChanges`] for one tenant over a lease store already bound to it (a
/// [`TenantScoped`] handle, as a pipeline built in a test or a bench holds): [`TwoStep`]'s
/// units, writing through `leases`.
pub struct TenantTwoStep {
    leases: Arc<dyn TenantLeaseStore>,
    log: TwoStepLog,
}

/// The log side of [`TwoStep`] and [`TenantTwoStep`].
struct TwoStepLog {
    log: Arc<dyn AuditSink>,
    /// The chains of the tenants other than the default ([`TwoStep::with_chains`]): a unit of
    /// such a tenant appends its records there. Without them, such a unit's records are
    /// refused, never appended to the default chain.
    chains: Option<Arc<dyn AuditChainsIn>>,
    /// The log, for [`ChainOptions::slack`]; `None` for a log with no bound (the memory log).
    slack_log: Option<Arc<dyn AuditLog>>,
    /// [`TwoStep::locked`]: held from the unit's start to its end.
    one_at_a_time: Option<Mutex<()>>,
}

impl TwoStepLog {
    /// A unit writing through `leases`; `chain` is its tenant when that is not the default
    /// one, whose records go to its own chain.
    fn unit(
        &self,
        leases: Arc<dyn TenantLeaseStore>,
        chain: Option<TenantId>,
    ) -> Box<dyn ChangeUnit + '_> {
        let held = self
            .one_at_a_time
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        Box::new(TwoStepUnit {
            leases,
            chain,
            log: self,
            applied: std::cell::Cell::new(false),
            _held: held,
        })
    }
}

impl std::fmt::Debug for TwoStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoStep")
            .field("locked", &self.log.one_at_a_time.is_some())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TenantTwoStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantTwoStep")
            .field("locked", &self.log.one_at_a_time.is_some())
            .finish_non_exhaustive()
    }
}

impl TwoStep {
    /// Units over `leases` and `log` (the SQLite stores of one file).
    pub fn new(leases: Arc<dyn LeaseStore>, log: Arc<dyn AuditLog>) -> Self {
        let sink: Arc<dyn AuditSink> = log.clone();
        Self {
            leases,
            log: TwoStepLog {
                log: sink,
                slack_log: Some(log),
                chains: None,
                one_at_a_time: None,
            },
        }
    }

    /// Units over `leases` and a log reached only as a sink: no lock, and
    /// [`ChainOptions::slack`] is a plain append.
    pub fn over_sink(leases: Arc<dyn LeaseStore>, log: Arc<dyn AuditSink>) -> Self {
        Self {
            leases,
            log: TwoStepLog {
                log,
                slack_log: None,
                chains: None,
                one_at_a_time: None,
            },
        }
    }

    /// Units over `leases` and `log` (the memory stores), one at a time: each holds one lock
    /// from its start to its end, so no other unit's writes or records come between its own.
    /// The log has no bound: [`ChainOptions::slack`] is a plain append.
    pub fn locked(leases: Arc<dyn LeaseStore>, log: Arc<dyn AuditSink>) -> Self {
        Self {
            leases,
            log: TwoStepLog {
                log,
                slack_log: None,
                chains: None,
                one_at_a_time: Some(Mutex::new(())),
            },
        }
    }

    /// Units over `leases`, a store already bound to one tenant, and a log reached only as a
    /// sink (a pipeline built over its own stores, as the tests and benches build one): no
    /// lock, and [`ChainOptions::slack`] is a plain append.
    pub fn over_tenant(
        leases: Arc<dyn TenantLeaseStore>,
        log: Arc<dyn AuditSink>,
    ) -> TenantTwoStep {
        TenantTwoStep {
            leases,
            log: TwoStepLog {
                log,
                slack_log: None,
                chains: None,
                one_at_a_time: None,
            },
        }
    }
}

impl TwoStep {
    /// The same units, whose records, for a tenant other than the default, go to that
    /// tenant's chain in `chains` (the store of `log`; ADR-0039 section 6). Without this they
    /// are refused with [`AuditError::ChainNotServed`].
    #[must_use]
    pub fn with_chains(mut self, chains: Arc<dyn AuditChainsIn>) -> Self {
        self.log.chains = Some(chains);
        self
    }
}

impl RecordedChangesIn for TwoStep {
    fn begin_change(&self, tenant: &TenantId) -> Box<dyn ChangeUnit + '_> {
        self.log.unit(
            Arc::new(TenantScoped::new(tenant.clone(), self.leases.clone())),
            (!tenant.is_default()).then(|| tenant.clone()),
        )
    }

    fn atomic(&self) -> bool {
        false
    }
}

impl RecordedChanges for TenantTwoStep {
    /// Its sink is the tenant's own already (a pipeline built over its own stores).
    fn begin_change(&self) -> Box<dyn ChangeUnit + '_> {
        self.log.unit(self.leases.clone(), None)
    }

    fn atomic(&self) -> bool {
        false
    }
}

/// A unit of [`TwoStep`] or [`TenantTwoStep`]: its writes go through `leases`, a handle of the
/// unit's tenant.
struct TwoStepUnit<'a> {
    leases: Arc<dyn TenantLeaseStore>,
    /// The unit's tenant when it is not the default one: its records go to its own chain.
    chain: Option<TenantId>,
    log: &'a TwoStepLog,
    /// A write of the unit succeeded.
    applied: std::cell::Cell<bool>,
    _held: Option<MutexGuard<'a, ()>>,
}

impl TwoStepUnit<'_> {
    fn wrote<T>(&self, r: Result<T, AuditError>) -> Result<T, AuditError> {
        if r.is_ok() {
            self.applied.set(true);
        }
        r
    }
}

impl ChangeUnit for TwoStepUnit<'_> {
    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        self.wrote(self.leases.register_issued(issued))
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        self.wrote(self.leases.record_hop_limits(lease, limits))
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.wrote(self.leases.renew(lease, new_expires_at, now))
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        self.wrote(self.leases.revoke(lease, reason, now))
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        self.wrote(self.leases.revoke_selected(selector, reason, now))
    }

    fn hold_run(&self, _chain_id: &LeaseId) -> Result<(), AuditError> {
        Ok(())
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        self.wrote(self.leases.add_label(chain_id, label))
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.wrote(self.leases.add_spans(chain_id, seq, spans))
    }

    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        self.wrote(self.leases.add_message_spans(chain_id, seq, spans))
    }

    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        self.wrote(self.leases.create_approval(approval))
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        self.wrote(self.leases.decide_approval(id, grant, approver, now))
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
        self.wrote(
            self.leases
                .take_approval(chain_id, lease, call_hash, holder, decision_id, now),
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
        self.wrote(self.leases.take_approval_by_id(
            id,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        ))
    }

    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
        self.wrote(self.leases.restore_approval(id, decision_id))
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.wrote(
            self.leases
                .charge_windowed(decision_id, charges, windows, at, defer),
        )
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        self.wrote(self.leases.refund(decision_id, at))
    }

    fn chain(
        &self,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries = Vec::with_capacity(records.len());
        if let Some(tenant) = &self.chain {
            let chains = self
                .log
                .chains
                .as_ref()
                .ok_or_else(|| crate::chains::not_served(tenant, "a change unit's record"))?;
            for record in records {
                entries.push(chains.chain_append(tenant, record, opts)?);
            }
            return Ok(entries);
        }
        for record in records {
            let entry = match (&self.log.slack_log, opts) {
                (Some(log), ChainOptions { slack: true, .. }) => log.append_with_slack(record),
                (_, ChainOptions { synced: true, .. }) => self.log.log.append_synced(record),
                _ => self.log.log.append(record),
            }?;
            entries.push(entry);
        }
        Ok(entries)
    }

    fn commit(self: Box<Self>) -> Result<(), ChangeFailed> {
        Ok(())
    }

    fn abandon(self: Box<Self>, error: AuditError) -> ChangeFailed {
        ChangeFailed {
            error,
            applied: self.applied.get(),
            not_replicated: false,
        }
    }
}

/// Tests only (`testing` feature): every store's change units and pending records also answer
/// the scoped traits, for the default tenant, as [`crate::store`]'s lease-store traits do. A
/// build without the feature has none of this. [`RecordedChanges::as_pending`] answers `None`
/// here: a test that needs the pending records of a store takes a
/// [`TenantScoped`] handle on it, or calls [`RecordedChangesIn::as_pending`].
#[cfg(any(test, feature = "testing"))]
mod default_tenant {
    use super::*;

    impl<S: RecordedChangesIn + ?Sized> RecordedChanges for S {
        fn begin_change(&self) -> Box<dyn ChangeUnit + '_> {
            <S as RecordedChangesIn>::begin_change(self, &TenantId::default_tenant())
        }

        fn atomic(&self) -> bool {
            <S as RecordedChangesIn>::atomic(self)
        }
    }

    impl<S: PendingRecordsIn + ?Sized> PendingRecords for S {
        fn revoke_recorded(
            &self,
            lease: &LeaseId,
            reason: &str,
            now: OffsetDateTime,
            record: &dyn Fn(u64) -> DecisionRecord,
        ) -> Result<Recorded<u64>, AuditError> {
            <S as PendingRecordsIn>::revoke_recorded(
                self,
                &TenantId::default_tenant(),
                lease,
                reason,
                now,
                record,
            )
        }

        fn revoke_selected_recorded(
            &self,
            selector: &LeaseSelector,
            reason: &str,
            now: OffsetDateTime,
            record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
        ) -> Result<Recorded<SelectorRevocation>, AuditError> {
            <S as PendingRecordsIn>::revoke_selected_recorded(
                self,
                &TenantId::default_tenant(),
                selector,
                reason,
                now,
                record,
            )
        }

        fn refund_recorded(
            &self,
            decision_id: &str,
            at: OffsetDateTime,
            record: &dyn Fn(u64) -> DecisionRecord,
        ) -> Result<Recorded<u64>, AuditError> {
            <S as PendingRecordsIn>::refund_recorded(
                self,
                &TenantId::default_tenant(),
                decision_id,
                at,
                record,
            )
        }

        fn grant_approval_recorded(
            &self,
            id: &str,
            approver: &Approver,
            now: OffsetDateTime,
            record: &dyn Fn(&Approval) -> DecisionRecord,
        ) -> Result<Recorded<Approval>, AuditError> {
            <S as PendingRecordsIn>::grant_approval_recorded(
                self,
                &TenantId::default_tenant(),
                id,
                approver,
                now,
                record,
            )
        }

        fn pending_records(&self) -> Result<u64, AuditError> {
            <S as PendingRecordsIn>::pending_records(self, &TenantId::default_tenant())
        }

        fn wait_recorded(
            &self,
            record_id: &str,
            timeout: Duration,
        ) -> Result<Option<AuditEntry>, AuditError> {
            <S as PendingRecordsIn>::wait_recorded(
                self,
                &TenantId::default_tenant(),
                record_id,
                timeout,
            )
        }
    }
}
