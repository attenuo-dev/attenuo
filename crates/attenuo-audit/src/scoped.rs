//! Tenant-scoped store handles (ADR-0039 section 7, "One way into the store"; PR 2 of the
//! multi-tenancy plan).
//!
//! A [`TenantScoped`] binds one [`TenantId`] to a store and implements the store traits a
//! request reaches for that tenant:
//!
//! - on the lease store: [`LeaseRegistry`], [`RunState`], [`ApprovalStore`], [`RunLimits`],
//!   [`LeaseTree`] and [`NoticeOutbox`] (so a scoped lease store is a [`TenantLeaseStore`] and a
//!   [`TenantServerStore`]), and [`DelegatedKeys`];
//! - on the audit log: [`AuditSink`], [`AuditLog`], [`AuditRetention`] and
//!   [`AuditExportCursors`] (so a scoped log is a [`TenantAuditStore`]): each reads or writes
//!   the handle's own chain (ADR-0039 section 6). The default tenant's handle forwards to the
//!   store's log as it is, so the default chain and every answer about it are unchanged.
//!   Another tenant's handle sends its appends, reads, verifies and checkpoints to that
//!   tenant's chain ([`AuditChainsIn`]), the timer's checkpoints, settling, the checkpoint
//!   reads, the filtered and indexed reads, prunes, anchors and exports included
//!   ([`AuditChainsIn::chain_retention`], [`AuditChainsIn::chain_entries_matching`] and the
//!   rest), the export cursors of its own sinks ([`AuditChainsIn::chain_export_cursors`],
//!   plan PR 12), and refuses with [`AuditError::ChainNotServed`] what a tenant's chain does
//!   not serve: the key changes of the store's signer, which is the platform's and signs every
//!   chain (plan PR 7). Each is listed at its method.
//!   It never answers one of those from the default chain;
//! - [`RecordedChanges`], with the [`ChangeUnit`]s it begins and its [`PendingRecords`]: the
//!   writes of a change and its records are a tenant's writes too.
//!
//! It implements them over the store's tenant-taking traits ([`LeaseRegistryIn`] and the rest,
//! [`RecordedChangesIn`], [`PendingRecordsIn`]; see [`crate::store`]) by passing its own tenant
//! as the first argument of every call: a handle cannot name another tenant, and a store has no
//! method that reaches a lease-store table without one. A change unit it begins is bound to its
//! tenant.
//!
//! It does not implement the traits of platform work, which hold the unscoped store and name
//! the tenant on each call: [`StoreRetention`] (the maintenance passes),
//! [`ReplayStore`](crate::ReplayStore) (a credential is used once anywhere, so its key stays
//! global) and [`NodeMarker`](crate::NodeMarker) (the DPoP liveness marker of the node). A
//! holder of a scoped handle cannot call them through it, and cannot get the store back: the
//! handle has no accessor for it.
//!
//! [`NoticeOutbox`] reaches the store's [`NoticeOutboxIn`] with the handle's tenant (schema 17,
//! plan PR 12): a tenant's notifier reads, settles and prunes its own rows only. A pending
//! record names its tenant (schema 15 on Postgres) and is drained into that tenant's chain.
//! Every method is forwarded, the provided ones too, so that a store that
//! overrides one keeps its own answer (`tests::every_trait_method_is_forwarded`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, DecisionRecord, LeaseId, TenantId, WindowCharge};
use serde_json::Value;
use time::OffsetDateTime;

use crate::approval::{Approval, ApprovalState, ApprovalTake, Approver, Holder, LeaseCnf};
#[cfg(doc)]
use crate::audit_store::AuditStore;
#[cfg(doc)]
use crate::audit_store::TenantAuditStore;
use crate::audit_store::{AuditExportCursors, AuditLog, AuditRetention, SignerSwap, StorageFlush};
use crate::budget::{ChargeOutcome, CounterSummary, HopLimit};
use crate::chains::AuditChainsIn;
use crate::checkpoint::{Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::delegated_keys::{DelegatedKeyRow, DelegatedKeys, DelegatedKeysIn};
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::key_rows::{KeyRow, KeyRowsIn};
use crate::lease::{
    IssuedLease, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree, RunLabel, SelectorRevocation,
    SessionBinding,
};
use crate::log::{AuditEntry, AuditSink, VerifyReport};
use crate::pending::ChainOptions;
use crate::pending::{
    ChangeUnit, PendingRecords, PendingRecordsIn, Recorded, RecordedChanges, RecordedChangesIn,
};
use crate::prune::{
    PlanBound, PruneExpect, PruneLimits, PruneOutcome, PrunePlan, PruneStep, StoredAnchor,
};
use crate::query::{EntryFilter, Order};
use crate::record_seal::PageEntry;
use crate::spans::SpanHit;
use crate::sqlite::{
    ExportCursor, ExportProgress, ExportSinkSpec, NewNotice, OutboxNotice, SpanCountMismatch,
};
use crate::store::{
    ApprovalStore, ApprovalStoreIn, LeaseRegistry, LeaseRegistryIn, LeaseTree, LeaseTreeIn,
    NoticeOutbox, NoticeOutboxIn, RunLimits, RunLimitsIn, RunState, RunStateIn,
};
#[cfg(doc)]
use crate::store::{StoreRetention, TenantLeaseStore, TenantServerStore};
use crate::user_connections::{
    ConnectionCredential, ConnectionOfUser, ConnectionPage, ConnectionUser, DeletedConnection,
    NewConnectionId, PutConnection, PutError, UserConnection, UserConnectionsIn,
};

/// A store bound to one tenant: what a request handler holds in place of the store itself
/// (see the module docs). Cheap to share behind an [`Arc`]; the store is shared, not copied.
pub struct TenantScoped<S: ?Sized> {
    /// The tenant every call made through this handle is for.
    tenant: TenantId,
    /// The unscoped store. Private, and no method hands it out.
    inner: Arc<S>,
}

impl<S: ?Sized> TenantScoped<S> {
    /// `store`, bound to `tenant`.
    pub fn new(tenant: TenantId, store: Arc<S>) -> Self {
        Self {
            tenant,
            inner: store,
        }
    }

    /// The tenant this handle is bound to.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// Tests only (`testing` feature): the unscoped store, so that a test can reach what has
    /// no scoped twin (the retention passes, the replay markers). A release build has no way
    /// out of the handle.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn unscoped(&self) -> &S {
        &self.inner
    }
}

impl<S: ?Sized> TenantScoped<S> {
    /// The handle's tenant when it is not the default one: its chain is then a tenant chain
    /// ([`AuditChainsIn`]), not the store's log.
    fn other_chain(&self) -> Option<&TenantId> {
        (!self.tenant.is_default()).then_some(&self.tenant)
    }
}

impl<S: AuditLog + AuditChainsIn + ?Sized> TenantScoped<S> {
    /// Refuse `kids`, keys about to be given to this handle's chain, when one is a key of
    /// another chain of the store (ADR-0039 section 6; plan PR 7): the store's own check
    /// ([`AuditChainsIn::chain_check_kids`]), made here too for the steps that only plan (a
    /// trust planned is checked before it is applied).
    ///
    /// Only once own keys are required ([`AuditChainsIn::chains_own_keys_required`], as the
    /// server requires them of every store): before, a chain never given keys is the store
    /// signer's and trusts the store's keys by design (the store tests of plan PR 5).
    fn refuse_foreign_kids<'k>(
        &self,
        kids: impl IntoIterator<Item = &'k str>,
    ) -> Result<(), AuditError> {
        let kids: Vec<String> = kids.into_iter().map(str::to_owned).collect();
        self.inner.chain_check_kids(&self.tenant, &kids)
    }

    /// This handle's chain in the form the store holds it ([`AuditChainsIn::chain_meta`]):
    /// the default chain for the default tenant; a tenant's chain (or the platform chain) as
    /// its `chain_meta` row gives it, or as the store starts it while it has none. What an
    /// export of the chain names in its header ([`crate::ExportHeader::new_in`]).
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::ChainNotServed`] for a stored form no chain may have.
    pub fn chain(&self) -> Result<crate::ChainRef, AuditError> {
        let Some(t) = self.other_chain() else {
            return Ok(crate::ChainRef::default_chain());
        };
        match self.inner.chain_meta(t)? {
            None => Ok(crate::ChainRef::of(t)),
            Some(meta) => crate::ChainRef::with_meta(t, meta).map_err(AuditError::ChainNotServed),
        }
    }

    /// The newest checkpoint of this handle's chain, and whether it verifies under `keys`
    /// ([`AuditChainsIn::chain_newest_checkpoint`]).
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn newest_checkpoint(
        &self,
        keys: &CheckpointKeys,
    ) -> Result<Option<crate::NewestCheckpoint>, AuditError> {
        self.inner.chain_newest_checkpoint(&self.tenant, keys)
    }
}

impl<S: LeaseRegistryIn + ?Sized> TenantScoped<S> {
    /// [`LeaseRegistryIn::check_quota`] for this handle's tenant: whether it has room for one
    /// more of `kind` at `now`, by a read. Its own count only; the caps stay the platform's.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistryIn::check_quota`].
    pub fn check_quota(
        &self,
        kind: crate::QuotaKind,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.inner.check_quota(&self.tenant, kind, now)
    }
}

impl<S: KeyRowsIn + ?Sized> TenantScoped<S> {
    /// [`KeyRowsIn::key_rows`] for this handle's tenant: every key it has, each wrapped under
    /// its KEK, by `created_at` and then id. A read: the writes of key rows are the key ring's,
    /// which names its tenant on each call.
    ///
    /// # Errors
    ///
    /// As [`KeyRowsIn::key_rows`].
    pub fn key_rows(&self) -> Result<Vec<KeyRow>, AuditError> {
        self.inner.key_rows(&self.tenant)
    }
}

impl<S: UserConnectionsIn + ?Sized> TenantScoped<S> {
    /// The connections of `user` of the handle's tenant
    /// ([`UserConnectionsIn::connections_of_user`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::connections_of_user`].
    pub fn connections_of_user(
        &self,
        user: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError> {
        self.inner.connections_of_user(&self.tenant, user)
    }

    /// Every connection of `user` of the handle's tenant
    /// ([`UserConnectionsIn::all_connections_of_user`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::all_connections_of_user`].
    pub fn all_connections_of_user(
        &self,
        user: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError> {
        self.inner.all_connections_of_user(&self.tenant, user)
    }

    /// Keep the credential of a user of the handle's tenant
    /// ([`UserConnectionsIn::put_user_connection`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::put_user_connection`].
    pub fn put_user_connection(
        &self,
        id: NewConnectionId,
        provider: &str,
        user: &ConnectionUser,
        credential: &ConnectionCredential,
        at: OffsetDateTime,
    ) -> Result<PutConnection, PutError> {
        self.inner
            .put_user_connection(&self.tenant, id, provider, user, credential, at)
    }

    /// Whether a credential could be stored for the handle's tenant now
    /// ([`UserConnectionsIn::ready_to_store_connection`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::ready_to_store_connection`].
    pub fn ready_to_store_connection(&self) -> Result<(), AuditError> {
        self.inner.ready_to_store_connection(&self.tenant)
    }

    /// The connection `id` of the handle's tenant ([`UserConnectionsIn::connection_by_id`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::connection_by_id`].
    pub fn connection_by_id(&self, id: &str) -> Result<Option<UserConnection>, AuditError> {
        self.inner.connection_by_id(&self.tenant, id)
    }

    /// Delete the connection `id` of the handle's tenant
    /// ([`UserConnectionsIn::delete_connection`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::delete_connection`].
    pub fn delete_connection(&self, id: &str) -> Result<Option<DeletedConnection>, AuditError> {
        self.inner.delete_connection(&self.tenant, id)
    }

    /// Delete every connection of `user` of the handle's tenant
    /// ([`UserConnectionsIn::delete_user_connections`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::delete_user_connections`].
    pub fn delete_user_connections(
        &self,
        user: &ConnectionUser,
    ) -> Result<Vec<DeletedConnection>, AuditError> {
        self.inner.delete_user_connections(&self.tenant, user)
    }

    /// A page of the connections of the handle's tenant
    /// ([`UserConnectionsIn::list_connections`]).
    ///
    /// # Errors
    ///
    /// As [`UserConnectionsIn::list_connections`].
    pub fn list_connections(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ConnectionPage, AuditError> {
        self.inner.list_connections(&self.tenant, after, limit)
    }
}

impl<S: std::fmt::Debug + ?Sized> std::fmt::Debug for TenantScoped<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantScoped")
            .field("tenant", &self.tenant)
            .field("store", &self.inner)
            .finish()
    }
}

impl<S: LeaseRegistryIn + ?Sized> LeaseRegistry for TenantScoped<S> {
    fn register(
        &self,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::register(&self.inner, &self.tenant, lease, parent, expires_at)
    }

    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::register_issued(&self.inner, &self.tenant, issued)
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        <S as LeaseRegistryIn>::revoke(&self.inner, &self.tenant, lease, reason, now)
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::renew(&self.inner, &self.tenant, lease, new_expires_at, now)
    }

    fn is_active(&self, lease: &LeaseId, now: OffsetDateTime) -> Result<bool, AuditError> {
        <S as LeaseRegistryIn>::is_active(&self.inner, &self.tenant, lease, now)
    }

    fn bind(&self, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::bind(&self.inner, &self.tenant, lease, binding)
    }

    fn binding(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        <S as LeaseRegistryIn>::binding(&self.inner, &self.tenant, lease)
    }

    fn record_resources(&self, lease: &LeaseId, resources: &[String]) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::record_resources(&self.inner, &self.tenant, lease, resources)
    }

    fn resources(&self, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        <S as LeaseRegistryIn>::resources(&self.inner, &self.tenant, lease)
    }

    fn record_cnf(
        &self,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::record_cnf(&self.inner, &self.tenant, lease, cnf)
    }

    fn lease_cnf(&self, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        <S as LeaseRegistryIn>::lease_cnf(&self.inner, &self.tenant, lease)
    }

    fn record_subject(&self, lease: &LeaseId, subject: &str) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::record_subject(&self.inner, &self.tenant, lease, subject)
    }

    fn record_originating_user(
        &self,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        <S as LeaseRegistryIn>::record_originating_user(
            &self.inner,
            &self.tenant,
            lease,
            issuer,
            subject,
        )
    }

    fn originating_user(&self, lease: &LeaseId) -> Result<Option<(String, String)>, AuditError> {
        <S as LeaseRegistryIn>::originating_user(&self.inner, &self.tenant, lease)
    }

    fn subject(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        <S as LeaseRegistryIn>::subject(&self.inner, &self.tenant, lease)
    }

    fn subjects(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        <S as LeaseRegistryIn>::subjects(&self.inner, &self.tenant, leases)
    }

    fn preview_selected(&self, selector: &LeaseSelector) -> Result<SelectorRevocation, AuditError> {
        <S as LeaseRegistryIn>::preview_selected(&self.inner, &self.tenant, selector)
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        <S as LeaseRegistryIn>::revoke_selected(&self.inner, &self.tenant, selector, reason, now)
    }

    fn check_all(
        &self,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        <S as LeaseRegistryIn>::check_all(&self.inner, &self.tenant, leases, now)
    }
}

impl<S: RunStateIn + ?Sized> RunState for TenantScoped<S> {
    fn record_session(
        &self,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        <S as RunStateIn>::record_session(&self.inner, &self.tenant, session, server, chain_id, now)
    }

    fn sessions(&self, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
        <S as RunStateIn>::sessions(&self.inner, &self.tenant, session)
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        <S as RunStateIn>::add_label(&self.inner, &self.tenant, chain_id, label)
    }

    fn labels(&self, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        <S as RunStateIn>::labels(&self.inner, &self.tenant, chain_id)
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        <S as RunStateIn>::add_spans(&self.inner, &self.tenant, chain_id, seq, spans)
    }

    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        <S as RunStateIn>::add_message_spans(&self.inner, &self.tenant, chain_id, seq, spans)
    }

    fn find_spans(
        &self,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        <S as RunStateIn>::find_spans(&self.inner, &self.tenant, chain_id, probes)
    }

    fn span_count_mismatches(&self) -> Result<Vec<SpanCountMismatch>, AuditError> {
        <S as RunStateIn>::span_count_mismatches(&self.inner, &self.tenant)
    }
}

impl<S: ApprovalStoreIn + ?Sized> ApprovalStore for TenantScoped<S> {
    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        <S as ApprovalStoreIn>::create_approval(&self.inner, &self.tenant, approval)
    }

    fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError> {
        <S as ApprovalStoreIn>::approval(&self.inner, &self.tenant, id)
    }

    fn approvals_for_call(
        &self,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        <S as ApprovalStoreIn>::approvals_for_call(
            &self.inner,
            &self.tenant,
            chain_id,
            call_hash,
            state,
        )
    }

    fn approvals(
        &self,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        <S as ApprovalStoreIn>::approvals(&self.inner, &self.tenant, chain_id, state, before, limit)
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        <S as ApprovalStoreIn>::decide_approval(&self.inner, &self.tenant, id, grant, approver, now)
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
        <S as ApprovalStoreIn>::take_approval(
            &self.inner,
            &self.tenant,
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
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        <S as ApprovalStoreIn>::take_approval_by_id(
            &self.inner,
            &self.tenant,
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
        <S as ApprovalStoreIn>::restore_approval(&self.inner, &self.tenant, id, decision_id)
    }

    fn remove_approval(&self, id: &str) -> Result<(), AuditError> {
        <S as ApprovalStoreIn>::remove_approval(&self.inner, &self.tenant, id)
    }

    fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError> {
        <S as ApprovalStoreIn>::pending_approvals(&self.inner, &self.tenant, limit)
    }
}

impl<S: RunLimitsIn + ?Sized> RunLimits for TenantScoped<S> {
    fn budget_used(&self, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        <S as RunLimitsIn>::budget_used(&self.inner, &self.tenant, charges)
    }

    fn charge(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        <S as RunLimitsIn>::charge(&self.inner, &self.tenant, decision_id, charges, at)
    }

    fn charge_sync_deferred(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        <S as RunLimitsIn>::charge_sync_deferred(
            &self.inner,
            &self.tenant,
            decision_id,
            charges,
            at,
        )
    }

    fn sync_file(&self) -> Option<&std::path::Path> {
        <S as RunLimitsIn>::sync_file(&self.inner)
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        <S as RunLimitsIn>::refund(&self.inner, &self.tenant, decision_id, at)
    }

    fn window_used(&self, windows: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
        <S as RunLimitsIn>::window_used(&self.inner, &self.tenant, windows)
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        <S as RunLimitsIn>::charge_windowed(
            &self.inner,
            &self.tenant,
            decision_id,
            charges,
            windows,
            at,
            defer,
        )
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        <S as RunLimitsIn>::record_hop_limits(&self.inner, &self.tenant, lease, limits)
    }

    fn hop_limits(&self, lease: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
        <S as RunLimitsIn>::hop_limits(&self.inner, &self.tenant, lease)
    }

    fn budget_summary(&self, lease: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
        <S as RunLimitsIn>::budget_summary(&self.inner, &self.tenant, lease)
    }
}

impl<S: LeaseTreeIn + ?Sized> LeaseTree for TenantScoped<S> {
    fn get(&self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        <S as LeaseTreeIn>::get(&self.inner, &self.tenant, lease)
    }

    fn rows(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
        <S as LeaseTreeIn>::rows(&self.inner, &self.tenant, leases)
    }

    fn expires_at(&self, lease: &LeaseId) -> Result<Option<OffsetDateTime>, AuditError> {
        <S as LeaseTreeIn>::expires_at(&self.inner, &self.tenant, lease)
    }

    fn parents(
        &self,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        <S as LeaseTreeIn>::parents(&self.inner, &self.tenant, leases)
    }

    fn subtree(
        &self,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        <S as LeaseTreeIn>::subtree(&self.inner, &self.tenant, lease, max_nodes)
    }
}

impl<S: NoticeOutboxIn + ?Sized> NoticeOutbox for TenantScoped<S> {
    fn outbox_insert(
        &self,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError> {
        self.inner.outbox_insert(&self.tenant, n, now)
    }

    fn outbox_open_between_of(
        &self,
        prefix: &str,
        after: i64,
        through: i64,
        limit: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError> {
        self.inner
            .outbox_open_between_of(&self.tenant, prefix, after, through, limit)
    }

    fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError> {
        self.inner.outbox_last_open_id_of(&self.tenant, prefix)
    }

    fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError> {
        self.inner.outbox_open_count_of(&self.tenant, prefix)
    }

    fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError> {
        self.inner.outbox_delivered(&self.tenant, id, now)
    }

    fn outbox_given_up(
        &self,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.outbox_given_up(&self.tenant, id, attempts, now)
    }

    fn outbox_retry(&self, id: i64, attempts: u32, next: OffsetDateTime) -> Result<(), AuditError> {
        self.inner.outbox_retry(&self.tenant, id, attempts, next)
    }

    fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.outbox_prune_of(&self.tenant, prefix, before)
    }
}

impl<S: DelegatedKeysIn + ?Sized> DelegatedKeys for TenantScoped<S> {
    fn insert_delegated_key(&self, row: &DelegatedKeyRow) -> Result<bool, AuditError> {
        self.inner.insert_delegated_key(&self.tenant, row)
    }

    fn delegated_key(&self, kid: &str) -> Result<Option<DelegatedKeyRow>, AuditError> {
        self.inner.delegated_key(&self.tenant, kid)
    }

    fn delegated_keys_in_force(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError> {
        self.inner.delegated_keys_in_force(&self.tenant, now)
    }

    fn withdraw_delegated_keys(&self, at: OffsetDateTime) -> Result<Vec<String>, AuditError> {
        self.inner.withdraw_delegated_keys(&self.tenant, at)
    }
}

impl<S: AuditSink + AuditChainsIn + ?Sized> AuditSink for TenantScoped<S> {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        match self.other_chain() {
            None => self.inner.append(record),
            Some(t) => self.inner.chain_append(t, record, ChainOptions::default()),
        }
    }

    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.head(),
            Some(t) => self.inner.chain_head(t),
        }
    }

    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.range(from_seq, limit),
            Some(t) => self.inner.chain_range(t, from_seq, limit),
        }
    }

    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        match self.other_chain() {
            None => self.inner.verify_chain(),
            Some(t) => self.inner.chain_verify(t),
        }
    }

    /// For a tenant chain: its head, or `(0, genesis)` with the tenant's genesis hash.
    fn checkpoint(&self) -> Result<(u64, String), AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoint(),
            Some(t) => Ok(match self.inner.chain_head(t)? {
                Some(h) => (h.seq, h.entry_hash),
                None => (0, crate::chain::genesis_v2(t.as_str())),
            }),
        }
    }

    fn append_synced(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        match self.other_chain() {
            None => self.inner.append_synced(record),
            Some(t) => self.inner.chain_append(
                t,
                record,
                ChainOptions {
                    slack: false,
                    synced: true,
                },
            ),
        }
    }

    fn sync_file(&self) -> Option<&std::path::Path> {
        self.inner.sync_file()
    }
}

impl<S: AuditLog + AuditChainsIn + ?Sized> AuditLog for TenantScoped<S> {
    fn append_with_slack(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        match self.other_chain() {
            None => self.inner.append_with_slack(record),
            Some(t) => self.inner.chain_append(
                t,
                record,
                ChainOptions {
                    slack: true,
                    synced: false,
                },
            ),
        }
    }

    /// For a tenant's chain: that chain's own key (plan PR 7, [`crate::chain_keys`]), never
    /// the store's signer, which signs the default chain. The `kid` of the key that signed the
    /// chain before (the store's, for a chain never given keys while own keys are not
    /// required), empty when nothing did.
    fn set_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<String, AuditError> {
        self.refuse_foreign_kids([signer.kid().as_str()])?;
        match self.other_chain() {
            None => self.inner.set_checkpoint_signer(signer),
            Some(t) => {
                crate::chains::tenant_chain(t)?;
                let before = self.inner.chain_signer_kid(t);
                self.inner.chain_set_signer(t, Some(signer))?;
                Ok(before.unwrap_or_default())
            }
        }
    }

    /// For a tenant's chain: the key that signs it ([`AuditChainsIn::chain_signer_kid`]).
    fn checkpoint_signer_kid(&self) -> Option<String> {
        match self.other_chain() {
            None => self.inner.checkpoint_signer_kid(),
            Some(t) => self.inner.chain_signer_kid(t),
        }
    }

    fn prepare_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<SignerSwap<'_>, AuditError> {
        self.refuse_foreign_kids([signer.kid().as_str()])?;
        match self.other_chain() {
            None => self.inner.prepare_checkpoint_signer(signer),
            Some(t) => {
                // Checked now, so the commit cannot fail for the tenant.
                crate::chains::tenant_chain(t)?;
                Ok(SignerSwap::new(move || {
                    let before = self.inner.chain_signer_kid(t);
                    self.inner.chain_set_signer(t, Some(signer))?;
                    Ok(before.unwrap_or_default())
                }))
            }
        }
    }

    /// For a tenant's chain: every key of `keys`, with no ceiling, and nothing read
    /// ([`crate::chain_keys`]): a key `keys` leaves out counts for none of the chain's
    /// checkpoints unless the chain has a ceiling stored for it, which the store adds when the
    /// plan is put in force (Postgres, [`AuditChainsIn::chain_apply_trust`]).
    fn plan_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        self.refuse_foreign_kids(keys.kids())?;
        match self.other_chain() {
            None => self.inner.plan_checkpoint_trust(keys),
            Some(_) => Ok(crate::CheckpointTrust::of_keys(keys)),
        }
    }

    /// As [`plan_checkpoint_trust`](Self::plan_checkpoint_trust) for a tenant's chain.
    fn listed_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        self.refuse_foreign_kids(keys.kids())?;
        match self.other_chain() {
            None => self.inner.listed_checkpoint_trust(keys),
            Some(_) => Ok(crate::CheckpointTrust::of_keys(keys)),
        }
    }

    /// For a tenant's chain: that chain's trust alone ([`AuditChainsIn::chain_apply_trust`]).
    fn apply_checkpoint_trust(&self, plan: crate::CheckpointTrust) {
        match self.other_chain() {
            None => self.inner.apply_checkpoint_trust(plan),
            Some(t) => {
                // A plan made by this handle was checked when it was made; one refused now
                // (a key another chain took meanwhile) changes nothing.
                if let Err(e) = self.inner.chain_apply_trust(t, plan) {
                    tracing::error!(tenant = %t, error = %e, "a tenant chain's trust was not applied");
                }
            }
        }
    }

    fn checkpoint_trust(&self) -> crate::CheckpointTrust {
        match self.other_chain() {
            None => self.inner.checkpoint_trust(),
            Some(t) => self.inner.chain_trust(t),
        }
    }

    fn trust_checkpoint_keys(&self, keys: &crate::CheckpointKeys) -> Result<(), AuditError> {
        self.refuse_foreign_kids(keys.kids())?;
        match self.other_chain() {
            None => self.inner.trust_checkpoint_keys(keys),
            Some(t) => {
                // Added to what the chain trusts, as for the default chain.
                let now = self.inner.chain_trust(t);
                let plan = now
                    .keys
                    .into_iter()
                    .filter(|(kid, _)| !now.ceilings.contains_key(kid))
                    .fold(crate::CheckpointTrust::of_keys(keys), |p, (kid, key)| {
                        p.with_key(kid, key)
                    });
                self.inner.chain_apply_trust(t, plan)
            }
        }
    }

    fn signing_kids(&self) -> Result<std::collections::BTreeSet<String>, AuditError> {
        match self.other_chain() {
            None => self.inner.signing_kids(),
            Some(t) => self.inner.chain_signing_kids(t),
        }
    }

    fn checkpoint_signed(&self, now: OffsetDateTime) -> Result<Checkpoint, AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoint_signed(now),
            Some(t) => self.inner.chain_checkpoint_signed(t, now),
        }
    }

    fn checkpoint_if_new(&self, now: OffsetDateTime) -> Result<Option<Checkpoint>, AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoint_if_new(now),
            Some(t) => self.inner.chain_checkpoint_if_new(t, now),
        }
    }

    fn settle_checkpoints(&self) -> Result<(), AuditError> {
        match self.other_chain() {
            None => self.inner.settle_checkpoints(),
            Some(t) => self.inner.chain_settle_checkpoints(t),
        }
    }

    fn checkpoints_between(&self, from: u64, to: u64) -> Result<Vec<Checkpoint>, AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoints_between(from, to),
            Some(t) => self.inner.chain_checkpoints_between(t, from, to),
        }
    }

    fn checkpoints_before(&self, before: u64, limit: usize) -> Result<Vec<Checkpoint>, AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoints_before(before, limit),
            Some(t) => self.inner.chain_checkpoints_before(t, before, limit),
        }
    }

    fn checkpoint_covering(&self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        match self.other_chain() {
            None => self.inner.checkpoint_covering(seq),
            Some(t) => self.inner.chain_checkpoint_covering(t, seq),
        }
    }

    fn verify_chain_signed(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError> {
        match self.other_chain() {
            None => self.inner.verify_chain_signed(keys),
            Some(t) => self.inner.chain_verify_signed(t, keys),
        }
    }

    fn open_entry(&self, entry: &AuditEntry) -> Result<DecisionRecord, AuditError> {
        match self.other_chain() {
            None => self.inner.open_entry(entry),
            Some(t) => self.inner.chain_open_entry(t, entry),
        }
    }

    fn holds_sealed(&self, from: u64, through: u64) -> Result<bool, AuditError> {
        match self.other_chain() {
            None => self.inner.holds_sealed(from, through),
            Some(t) => self.inner.chain_holds_sealed(t, from, through),
        }
    }

    fn open_page(
        &self,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.open_page(entries, until),
            Some(t) => self.inner.chain_open_page(t, entries, until),
        }
    }

    fn seals_records(&self) -> bool {
        match self.other_chain() {
            None => self.inner.seals_records(),
            // The chain is another tenant's than the default, which the only error is about.
            Some(t) => self.inner.chain_seals_records(t).unwrap_or(false),
        }
    }

    fn range_filtered(
        &self,
        from_seq: u64,
        to_seq: u64,
        filter: &RecordFilter,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.range_filtered(from_seq, to_seq, filter, limit),
            // As both stores read the default chain's: the same filter, oldest first.
            Some(t) => self.inner.chain_entries_matching(
                t,
                from_seq,
                to_seq,
                &EntryFilter::from(filter),
                Order::Ascending,
                limit,
            ),
        }
    }

    fn entries_matching(
        &self,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.entries_matching(lo, hi, filter, order, limit),
            Some(t) => self
                .inner
                .chain_entries_matching(t, lo, hi, filter, order, limit),
        }
    }

    fn entry_at(&self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.entry_at(seq),
            Some(t) => Ok(self
                .inner
                .chain_range(t, seq, 1)?
                .into_iter()
                .find(|e| e.seq == seq)),
        }
    }

    fn entry_by_record_id(&self, id: &str) -> Result<Option<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.entry_by_record_id(id),
            Some(t) => self.inner.chain_entry_by_record_id(t, id),
        }
    }

    fn first_entry_after(
        &self,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.first_entry_after(after, kind, tool, decision),
            Some(t) => self
                .inner
                .chain_first_entry_after(t, after, kind, tool, decision),
        }
    }

    fn issuance_records(
        &self,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        match self.other_chain() {
            None => self.inner.issuance_records(chain_id, leases),
            Some(t) => self.inner.chain_issuance_records(t, chain_id, leases),
        }
    }

    fn flush_storage(&self) -> Result<Option<StorageFlush>, AuditError> {
        self.inner.flush_storage()
    }
}

/// A call of `AuditRetention` on the handle's chain: the store itself for the default tenant,
/// the view of the tenant's own chain for another ([`AuditChainsIn::chain_retention`]).
macro_rules! retention {
    ($s:ident, $m:ident($($a:expr),*)) => {
        match $s.other_chain() {
            None => $s.inner.$m($($a),*),
            Some(t) => $s.inner.chain_retention(t)?.$m($($a),*),
        }
    };
}

impl<S: AuditRetention + AuditChainsIn + ?Sized> AuditRetention for TenantScoped<S> {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        retention!(self, pruned_through())
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        retention!(self, first_retained_seq())
    }

    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        retention!(self, newest_anchor())
    }

    fn anchors_before(&self, before: u64, limit: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        retention!(self, anchors_before(before, limit))
    }

    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        retention!(self, unshipped_anchors())
    }

    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        retention!(self, mark_anchor_shipped(through_seq, at))
    }

    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        retention!(self, prune_plan(bound, limits))
    }

    fn prune_through_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        retention!(
            self,
            prune_through_expecting(through, archive_sha256, expect, limits, record)
        )
    }

    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        retention!(self, verify_retained_through(through, keys))
    }

    fn write_export(
        &self,
        from: u64,
        through: u64,
        exported_at: String,
        out: &mut dyn std::io::Write,
    ) -> Result<u64, AuditError> {
        retention!(self, write_export(from, through, exported_at, out))
    }

    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError> {
        retention!(self, prune_step(batch_rows))
    }
}

/// For a tenant other than the default: the cursors of its own sinks over its own chain
/// ([`AuditChainsIn::chain_export_cursors`], plan PR 12).
macro_rules! export_cursors {
    ($s:ident, $m:ident($($a:expr),*)) => {
        match $s.other_chain() {
            None => $s.inner.$m($($a),*),
            Some(t) => $s.inner.chain_export_cursors(t)?.$m($($a),*),
        }
    };
}

impl<S: AuditExportCursors + AuditChainsIn + ?Sized> AuditExportCursors for TenantScoped<S> {
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        export_cursors!(self, export_register(sinks, now))
    }

    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        export_cursors!(self, export_cursor(name))
    }

    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        export_cursors!(self, export_cursors())
    }

    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        export_cursors!(self, export_mark_inflight(name, through))
    }

    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        export_cursors!(self, export_blind_key(name))
    }

    fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError> {
        export_cursors!(self, export_prune_hold())
    }

    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        export_cursors!(self, export_commit(name, p, now))
    }

    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        export_cursors!(self, export_skip_pruned(name, now))
    }

    fn export_head(&self) -> Result<u64, AuditError> {
        export_cursors!(self, export_head())
    }
}

impl<S: RecordedChangesIn + ?Sized> RecordedChanges for TenantScoped<S> {
    fn begin_change(&self) -> Box<dyn ChangeUnit + '_> {
        self.inner.begin_change(&self.tenant)
    }

    fn atomic(&self) -> bool {
        self.inner.atomic()
    }

    fn as_pending(&self) -> Option<&dyn PendingRecords> {
        // The handle itself, so that the pending writes go through it too.
        self.inner.as_pending().map(|_| self as &dyn PendingRecords)
    }
}

/// [`TenantScoped::as_pending`](RecordedChanges::as_pending) hands out the handle only when
/// the store keeps pending records, so the store always has them here; should it not, the
/// call fails as a store that is not as it must be, rather than writing anywhere else.
impl<S: RecordedChangesIn + ?Sized> TenantScoped<S> {
    fn pending(&self) -> Result<&dyn PendingRecordsIn, AuditError> {
        // A pending row names its tenant (schema 15 on Postgres), and is drained into that
        // tenant's chain only.
        self.inner
            .as_pending()
            .ok_or_else(|| AuditError::Storage("the store keeps no pending records".to_owned()))
    }
}

impl<S: RecordedChangesIn + ?Sized> PendingRecords for TenantScoped<S> {
    fn revoke_recorded(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        self.pending()?
            .revoke_recorded(&self.tenant, lease, reason, now, record)
    }

    fn revoke_selected_recorded(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError> {
        self.pending()?
            .revoke_selected_recorded(&self.tenant, selector, reason, now, record)
    }

    fn refund_recorded(
        &self,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        self.pending()?
            .refund_recorded(&self.tenant, decision_id, at, record)
    }

    fn grant_approval_recorded(
        &self,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError> {
        self.pending()?
            .grant_approval_recorded(&self.tenant, id, approver, now, record)
    }

    fn pending_records(&self) -> Result<u64, AuditError> {
        self.pending()?.pending_records(&self.tenant)
    }

    fn wait_recorded(
        &self,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError> {
        self.pending()?
            .wait_recorded(&self.tenant, record_id, timeout)
    }
}

#[cfg(test)]
mod tests {
    use crate::delegated_keys::{DelegatedKeyRow, DelegatedKeys};
    use std::sync::Arc;

    use attenuo_core::{LeaseId, TenantId};
    use time::{Duration, OffsetDateTime};

    use super::TenantScoped;
    use crate::{
        AuditSink, LeaseRegistry, LeaseRegistryIn, MemoryAudit, MemoryLeaseStore, RecordedChanges,
        TenantLeaseStore, TwoStep,
    };

    /// The names of the `fn`s declared directly in the block that opens at `open` (the index
    /// of its `{`), skipping the bodies of provided methods and any `#[cfg(...)]` one (the
    /// test hooks, which the blanket impls provide).
    fn fns_in_block(code: &str, open: usize) -> Vec<String> {
        let bytes = code.as_bytes();
        let (mut depth, mut i, mut names) = (0usize, open, Vec::new());
        let mut cfg_next = false;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ if depth == 1 && code[i..].starts_with("#[cfg(") => cfg_next = true,
                _ if depth == 1 && code[i..].starts_with("fn ") => {
                    let rest = &code[i + 3..];
                    let end = rest
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .expect("a name");
                    if !std::mem::take(&mut cfg_next) {
                        names.push(rest[..end].to_owned());
                    }
                    i += 3 + end;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        names.sort();
        names
    }

    /// The methods trait `name` declares in `code`.
    fn trait_fns(code: &str, name: &str) -> Vec<String> {
        let at = code
            .find(&format!("pub trait {name}"))
            .unwrap_or_else(|| panic!("trait {name}"));
        fns_in_block(code, at + code[at..].find('{').expect("its body"))
    }

    /// The methods of the impl of trait `name` for `ty` in this file.
    fn impl_fns(name: &str, ty: &str) -> Vec<String> {
        let code = include_str!("scoped.rs");
        let code = &code[..code.find("#[cfg(test)]\nmod tests").expect("the tests")];
        let head = format!(" {name} for {ty}");
        let at = code
            .find(&head)
            .unwrap_or_else(|| panic!("no impl of {name} for {ty}"));
        fns_in_block(code, at + code[at..].find('{').expect("its body"))
    }

    /// Every method of every wrapped trait is forwarded, the provided ones too: a provided
    /// method left out would answer with the trait's default instead of the store's own
    /// (`SqliteLeaseStore::subjects`, `PostgresAudit::append_synced`, ...), which is a change
    /// of behaviour no type check sees.
    #[test]
    fn every_trait_method_is_forwarded() {
        let sources = [
            (include_str!("store.rs"), "LeaseRegistry"),
            (include_str!("store.rs"), "RunState"),
            (include_str!("store.rs"), "ApprovalStore"),
            (include_str!("store.rs"), "RunLimits"),
            (include_str!("store.rs"), "LeaseTree"),
            (include_str!("store.rs"), "NoticeOutbox"),
            (include_str!("delegated_keys.rs"), "DelegatedKeys"),
            (include_str!("log.rs"), "AuditSink"),
            (include_str!("audit_store.rs"), "AuditLog"),
            (include_str!("audit_store.rs"), "AuditRetention"),
            (include_str!("audit_store.rs"), "AuditExportCursors"),
            (include_str!("pending.rs"), "RecordedChanges"),
            (include_str!("pending.rs"), "PendingRecords"),
        ];
        let mut total = 0;
        for (code, name) in sources {
            let declared = trait_fns(code, name);
            assert!(!declared.is_empty(), "{name}");
            total += declared.len();
            assert_eq!(
                impl_fns(name, "TenantScoped<S>"),
                declared,
                "TenantScoped forwards every method of {name}"
            );
        }
        assert!(total > 100, "{total}");
    }

    /// The check above reads what it must: a trait's provided methods count, and a test hook
    /// behind `#[cfg]` does not.
    #[test]
    fn the_method_lists_hold_provided_methods_and_skip_test_hooks() {
        let store = include_str!("store.rs");
        assert!(trait_fns(store, "LeaseRegistry").contains(&"subjects".to_owned()));
        assert!(trait_fns(store, "RunLimits").contains(&"sync_file".to_owned()));
        assert!(!trait_fns(store, "ServerStore").contains(&"as_any".to_owned()));
        assert!(impl_fns("RecordedChanges", "TenantScoped<S>").contains(&"as_pending".to_owned()));
    }

    /// A scoped handle answers as its store does for its tenant, and what it writes is in the
    /// store under that tenant only.
    #[test]
    fn a_handle_reads_and_writes_its_store() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let store = Arc::new(MemoryLeaseStore::new());
        let tenant = TenantId::parse("team-a").unwrap();
        let scoped: Arc<dyn TenantLeaseStore> =
            Arc::new(TenantScoped::new(tenant.clone(), store.clone()));
        let (root, child) = (LeaseId::new("root"), LeaseId::new("child"));
        scoped
            .register(&root, None, now + Duration::hours(1))
            .unwrap();
        <MemoryLeaseStore as LeaseRegistryIn>::register(
            &store,
            &tenant,
            &child,
            Some(&root),
            now + Duration::hours(1),
        )
        .unwrap();
        assert!(
            <MemoryLeaseStore as LeaseRegistryIn>::is_active(&store, &tenant, &root, now).unwrap()
        );
        assert!(scoped.is_active(&child, now).unwrap());
        // The default tenant does not see team-a's leases.
        assert!(!LeaseRegistry::is_active(&*store, &root, now).unwrap());
        assert_eq!(scoped.revoke(&root, "test", now).unwrap(), 2);
        assert!(
            !<MemoryLeaseStore as LeaseRegistryIn>::is_active(&store, &tenant, &child, now)
                .unwrap()
        );
        assert_eq!(TenantScoped::new(tenant.clone(), store).tenant(), &tenant);
    }

    /// The delegated token keys a handle inserts, reads and withdraws are its tenant's.
    #[test]
    fn the_delegated_keys_of_a_handle_are_its_tenants() {
        let from = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let authority = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        });
        let store = Arc::new(MemoryLeaseStore::new());
        let (a, b) = (
            TenantId::parse("team-a").unwrap(),
            TenantId::parse("team-b").unwrap(),
        );
        let row = |tenant: &TenantId| {
            let key = attenuo_token::DelegatedKey::generate().unwrap();
            let (to, until) = (from + Duration::hours(1), from + Duration::hours(2));
            let certificate = authority.certify(&key, tenant.as_str(), "node", from, to, until);
            DelegatedKeyRow::new(tenant, &certificate.unwrap(), None, from).unwrap()
        };
        let (of_a, of_b) = (row(&a), row(&b));
        let (in_a, in_b) = (
            TenantScoped::new(a.clone(), Arc::clone(&store)),
            TenantScoped::new(b.clone(), Arc::clone(&store)),
        );
        assert!(in_a.insert_delegated_key(&of_a).unwrap());
        assert!(in_b.insert_delegated_key(&of_b).unwrap());
        assert!(!in_a.insert_delegated_key(&of_a).unwrap(), "it is there");
        assert_eq!(in_a.delegated_key(&of_a.kid).unwrap(), Some(of_a.clone()));
        assert_eq!(in_a.delegated_key(&of_b.kid).unwrap(), None);
        assert_eq!(
            in_a.delegated_keys_in_force(from).unwrap(),
            std::slice::from_ref(&of_a)
        );
        assert_eq!(in_a.withdraw_delegated_keys(from).unwrap(), [of_a.kid]);
        assert_eq!(in_a.delegated_keys_in_force(from).unwrap(), []);
        assert_eq!(in_b.delegated_keys_in_force(from).unwrap(), [of_b]);
    }

    /// A change begun through a handle commits to the store, for the handle's tenant.
    #[test]
    fn a_change_through_a_handle_reaches_the_store_and_the_log() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let leases = Arc::new(MemoryLeaseStore::new());
        let audit = Arc::new(MemoryAudit::new());
        let recorded = Arc::new(TwoStep::over_sink(
            leases.clone() as Arc<dyn crate::LeaseStore>,
            audit.clone() as Arc<dyn AuditSink>,
        ));
        let tenant = TenantId::parse("team-a").unwrap();
        let scoped = TenantScoped::new(tenant.clone(), recorded);
        assert!(!RecordedChanges::atomic(&scoped));
        assert!(RecordedChanges::as_pending(&scoped).is_none());
        let lease = LeaseId::new("l");
        <MemoryLeaseStore as LeaseRegistryIn>::register(
            &leases,
            &tenant,
            &lease,
            None,
            now + Duration::hours(1),
        )
        .unwrap();
        let unit = RecordedChanges::begin_change(&scoped);
        assert_eq!(unit.revoke(&lease, "test", now).unwrap(), 1);
        unit.commit().unwrap();
        assert!(
            !<MemoryLeaseStore as LeaseRegistryIn>::is_active(&leases, &tenant, &lease, now)
                .unwrap()
        );
    }
}
