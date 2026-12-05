//! Tenant-scoped store handles (ADR-0039 section 7, "One way into the store"; PR 2 of the
//! multi-tenancy plan).
//!
//! A [`TenantScoped`] binds one [`TenantId`] to a store and implements the store traits a
//! request reaches for that tenant:
//!
//! - on the lease store: [`LeaseRegistry`], [`RunState`], [`ApprovalStore`], [`RunLimits`],
//!   [`LeaseTree`] and [`NoticeOutbox`] (so a scoped lease store is a [`TenantLeaseStore`] and a
//!   [`TenantServerStore`]);
//! - on the audit log: [`AuditSink`], [`AuditLog`], [`AuditRetention`] and
//!   [`AuditExportCursors`] (so a scoped log is an [`AuditStore`]): each tenant gets a chain of
//!   its own (plan PR 5), and every one of these reads or writes one chain;
//! - [`RecordedChanges`], with the [`ChangeUnit`]s it begins and its [`PendingRecords`]: the
//!   writes of a change and its records are a tenant's writes too.
//!
//! It does not implement the traits of platform work, which hold the unscoped store and will
//! name the tenant on each call: [`StoreRetention`] (the maintenance passes),
//! [`ReplayStore`](crate::ReplayStore) (a credential is used once anywhere, so its key stays
//! global) and [`NodeMarker`](crate::NodeMarker) (the DPoP liveness marker of the node). A
//! holder of a scoped handle cannot call them through it, and cannot get the store back: the
//! handle has no accessor for it.
//!
//! **Today every call goes to the store as it is.** The traits have no tenant argument yet,
//! and nothing reaches SQL: PR 3 adds the tenant column and the filter. Each forwarding method
//! below has the handle's tenant at hand (`self.tenant`), which is where PR 3 passes it on.
//! Every method is forwarded, the provided ones too, so that a store that overrides one keeps
//! its own answer (`tests::every_trait_method_is_forwarded`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, DecisionRecord, LeaseId, TenantId, WindowCharge};
use serde_json::Value;
use time::OffsetDateTime;

use crate::approval::{Approval, ApprovalState, ApprovalTake, Approver, Holder, LeaseCnf};
#[cfg(doc)]
use crate::audit_store::AuditStore;
use crate::audit_store::{AuditExportCursors, AuditLog, AuditRetention, SignerSwap, StorageFlush};
use crate::budget::{ChargeOutcome, CounterSummary, HopLimit};
use crate::checkpoint::{Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::lease::{
    IssuedLease, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree, RunLabel, SelectorRevocation,
    SessionBinding,
};
use crate::log::{AuditEntry, AuditSink, VerifyReport};
use crate::pending::{
    ChainOptions, ChangeFailed, ChangeUnit, PendingRecords, Recorded, RecordedChanges,
};
use crate::prune::{
    PlanBound, PruneExpect, PruneLimits, PruneOutcome, PrunePlan, PruneStep, StoredAnchor,
};
use crate::query::{EntryFilter, Order};
use crate::spans::SpanHit;
use crate::sqlite::{
    ExportCursor, ExportProgress, ExportSinkSpec, NewNotice, OutboxNotice, SpanCountMismatch,
};
use crate::store::{ApprovalStore, LeaseRegistry, LeaseTree, NoticeOutbox, RunLimits, RunState};
#[cfg(doc)]
use crate::store::{StoreRetention, TenantLeaseStore, TenantServerStore};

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
}

impl<S: std::fmt::Debug + ?Sized> std::fmt::Debug for TenantScoped<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantScoped")
            .field("tenant", &self.tenant)
            .field("store", &self.inner)
            .finish()
    }
}

impl<S: LeaseRegistry + ?Sized> LeaseRegistry for TenantScoped<S> {
    fn register(
        &self,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.inner.register(lease, parent, expires_at)
    }

    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        self.inner.register_issued(issued)
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        self.inner.revoke(lease, reason, now)
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.inner.renew(lease, new_expires_at, now)
    }

    fn is_active(&self, lease: &LeaseId, now: OffsetDateTime) -> Result<bool, AuditError> {
        self.inner.is_active(lease, now)
    }

    fn bind(&self, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        self.inner.bind(lease, binding)
    }

    fn binding(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        self.inner.binding(lease)
    }

    fn record_resources(&self, lease: &LeaseId, resources: &[String]) -> Result<(), AuditError> {
        self.inner.record_resources(lease, resources)
    }

    fn resources(&self, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        self.inner.resources(lease)
    }

    fn record_cnf(
        &self,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        self.inner.record_cnf(lease, cnf)
    }

    fn lease_cnf(&self, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        self.inner.lease_cnf(lease)
    }

    fn record_subject(&self, lease: &LeaseId, subject: &str) -> Result<(), AuditError> {
        self.inner.record_subject(lease, subject)
    }

    fn record_originating_user(
        &self,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.inner.record_originating_user(lease, issuer, subject)
    }

    fn originating_user(&self, lease: &LeaseId) -> Result<Option<(String, String)>, AuditError> {
        self.inner.originating_user(lease)
    }

    fn subject(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        self.inner.subject(lease)
    }

    fn subjects(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        self.inner.subjects(leases)
    }

    fn preview_selected(&self, selector: &LeaseSelector) -> Result<SelectorRevocation, AuditError> {
        self.inner.preview_selected(selector)
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        self.inner.revoke_selected(selector, reason, now)
    }

    fn check_all(
        &self,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        self.inner.check_all(leases, now)
    }
}

impl<S: RunState + ?Sized> RunState for TenantScoped<S> {
    fn record_session(
        &self,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.record_session(session, server, chain_id, now)
    }

    fn sessions(&self, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
        self.inner.sessions(session)
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        self.inner.add_label(chain_id, label)
    }

    fn labels(&self, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        self.inner.labels(chain_id)
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.inner.add_spans(chain_id, seq, spans)
    }

    fn find_spans(
        &self,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        self.inner.find_spans(chain_id, probes)
    }

    fn span_count_mismatches(&self) -> Result<Vec<SpanCountMismatch>, AuditError> {
        self.inner.span_count_mismatches()
    }
}

impl<S: ApprovalStore + ?Sized> ApprovalStore for TenantScoped<S> {
    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        self.inner.create_approval(approval)
    }

    fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError> {
        self.inner.approval(id)
    }

    fn approvals_for_call(
        &self,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        self.inner.approvals_for_call(chain_id, call_hash, state)
    }

    fn approvals(
        &self,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        self.inner.approvals(chain_id, state, before, limit)
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        self.inner.decide_approval(id, grant, approver, now)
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
        self.inner
            .take_approval(chain_id, lease, call_hash, holder, decision_id, now)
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
        self.inner
            .take_approval_by_id(id, chain_id, lease, call_hash, holder, decision_id, now)
    }

    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
        self.inner.restore_approval(id, decision_id)
    }

    fn remove_approval(&self, id: &str) -> Result<(), AuditError> {
        self.inner.remove_approval(id)
    }

    fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError> {
        self.inner.pending_approvals(limit)
    }
}

impl<S: RunLimits + ?Sized> RunLimits for TenantScoped<S> {
    fn budget_used(&self, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        self.inner.budget_used(charges)
    }

    fn charge(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.inner.charge(decision_id, charges, at)
    }

    fn charge_sync_deferred(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.inner.charge_sync_deferred(decision_id, charges, at)
    }

    fn sync_file(&self) -> Option<&std::path::Path> {
        self.inner.sync_file()
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.refund(decision_id, at)
    }

    fn window_used(&self, windows: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
        self.inner.window_used(windows)
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.inner
            .charge_windowed(decision_id, charges, windows, at, defer)
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        self.inner.record_hop_limits(lease, limits)
    }

    fn hop_limits(&self, lease: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
        self.inner.hop_limits(lease)
    }

    fn budget_summary(&self, lease: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
        self.inner.budget_summary(lease)
    }
}

impl<S: LeaseTree + ?Sized> LeaseTree for TenantScoped<S> {
    fn get(&self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        self.inner.get(lease)
    }

    fn parents(
        &self,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        self.inner.parents(leases)
    }

    fn subtree(
        &self,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        self.inner.subtree(lease, max_nodes)
    }
}

impl<S: NoticeOutbox + ?Sized> NoticeOutbox for TenantScoped<S> {
    fn outbox_insert(
        &self,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError> {
        self.inner.outbox_insert(n, now)
    }

    fn outbox_open_between_of(
        &self,
        prefix: &str,
        after: i64,
        through: i64,
        limit: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError> {
        self.inner
            .outbox_open_between_of(prefix, after, through, limit)
    }

    fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError> {
        self.inner.outbox_last_open_id_of(prefix)
    }

    fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError> {
        self.inner.outbox_open_count_of(prefix)
    }

    fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError> {
        self.inner.outbox_delivered(id, now)
    }

    fn outbox_given_up(
        &self,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.outbox_given_up(id, attempts, now)
    }

    fn outbox_retry(&self, id: i64, attempts: u32, next: OffsetDateTime) -> Result<(), AuditError> {
        self.inner.outbox_retry(id, attempts, next)
    }

    fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.outbox_prune_of(prefix, before)
    }
}

impl<S: AuditSink + ?Sized> AuditSink for TenantScoped<S> {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.inner.append(record)
    }

    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        self.inner.head()
    }

    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.range(from_seq, limit)
    }

    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        self.inner.verify_chain()
    }

    fn checkpoint(&self) -> Result<(u64, String), AuditError> {
        self.inner.checkpoint()
    }

    fn append_synced(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.inner.append_synced(record)
    }

    fn sync_file(&self) -> Option<&std::path::Path> {
        self.inner.sync_file()
    }
}

impl<S: AuditLog + ?Sized> AuditLog for TenantScoped<S> {
    fn append_with_slack(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.inner.append_with_slack(record)
    }

    fn set_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<String, AuditError> {
        self.inner.set_checkpoint_signer(signer)
    }

    fn checkpoint_signer_kid(&self) -> Option<String> {
        self.inner.checkpoint_signer_kid()
    }

    fn prepare_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<SignerSwap<'_>, AuditError> {
        self.inner.prepare_checkpoint_signer(signer)
    }

    fn plan_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        self.inner.plan_checkpoint_trust(keys)
    }

    fn listed_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        self.inner.listed_checkpoint_trust(keys)
    }

    fn apply_checkpoint_trust(&self, plan: crate::CheckpointTrust) {
        self.inner.apply_checkpoint_trust(plan)
    }

    fn checkpoint_trust(&self) -> crate::CheckpointTrust {
        self.inner.checkpoint_trust()
    }

    fn trust_checkpoint_keys(&self, keys: &crate::CheckpointKeys) -> Result<(), AuditError> {
        self.inner.trust_checkpoint_keys(keys)
    }

    fn signing_kids(&self) -> Result<std::collections::BTreeSet<String>, AuditError> {
        self.inner.signing_kids()
    }

    fn checkpoint_signed(&self, now: OffsetDateTime) -> Result<Checkpoint, AuditError> {
        self.inner.checkpoint_signed(now)
    }

    fn checkpoint_if_new(&self, now: OffsetDateTime) -> Result<Option<Checkpoint>, AuditError> {
        self.inner.checkpoint_if_new(now)
    }

    fn settle_checkpoints(&self) -> Result<(), AuditError> {
        self.inner.settle_checkpoints()
    }

    fn checkpoints_between(&self, from: u64, to: u64) -> Result<Vec<Checkpoint>, AuditError> {
        self.inner.checkpoints_between(from, to)
    }

    fn checkpoints_before(&self, before: u64, limit: usize) -> Result<Vec<Checkpoint>, AuditError> {
        self.inner.checkpoints_before(before, limit)
    }

    fn checkpoint_covering(&self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        self.inner.checkpoint_covering(seq)
    }

    fn verify_chain_signed(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError> {
        self.inner.verify_chain_signed(keys)
    }

    fn range_filtered(
        &self,
        from_seq: u64,
        to_seq: u64,
        filter: &RecordFilter,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.range_filtered(from_seq, to_seq, filter, limit)
    }

    fn entries_matching(
        &self,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.entries_matching(lo, hi, filter, order, limit)
    }

    fn entry_at(&self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        self.inner.entry_at(seq)
    }

    fn entry_by_record_id(&self, id: &str) -> Result<Option<AuditEntry>, AuditError> {
        self.inner.entry_by_record_id(id)
    }

    fn first_entry_after(
        &self,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        self.inner.first_entry_after(after, kind, tool, decision)
    }

    fn issuance_records(
        &self,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.issuance_records(chain_id, leases)
    }

    fn flush_storage(&self) -> Result<Option<StorageFlush>, AuditError> {
        self.inner.flush_storage()
    }
}

impl<S: AuditRetention + ?Sized> AuditRetention for TenantScoped<S> {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        self.inner.pruned_through()
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        self.inner.first_retained_seq()
    }

    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        self.inner.newest_anchor()
    }

    fn anchors_before(&self, before: u64, limit: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        self.inner.anchors_before(before, limit)
    }

    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        self.inner.unshipped_anchors()
    }

    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        self.inner.mark_anchor_shipped(through_seq, at)
    }

    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        self.inner.prune_plan(bound, limits)
    }

    fn prune_through_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        self.inner
            .prune_through_expecting(through, archive_sha256, expect, limits, record)
    }

    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        self.inner.verify_retained_through(through, keys)
    }

    fn write_export(
        &self,
        from: u64,
        through: u64,
        exported_at: String,
        out: &mut dyn std::io::Write,
    ) -> Result<u64, AuditError> {
        self.inner.write_export(from, through, exported_at, out)
    }

    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError> {
        self.inner.prune_step(batch_rows)
    }
}

impl<S: AuditExportCursors + ?Sized> AuditExportCursors for TenantScoped<S> {
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        self.inner.export_register(sinks, now)
    }

    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        self.inner.export_cursor(name)
    }

    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        self.inner.export_cursors()
    }

    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        self.inner.export_mark_inflight(name, through)
    }

    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        self.inner.export_blind_key(name)
    }

    fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError> {
        self.inner.export_prune_hold()
    }

    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        self.inner.export_commit(name, p, now)
    }

    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        self.inner.export_skip_pruned(name, now)
    }

    fn export_head(&self) -> Result<u64, AuditError> {
        self.inner.export_head()
    }
}

impl<S: RecordedChanges + ?Sized> RecordedChanges for TenantScoped<S> {
    fn begin_change(&self) -> Box<dyn ChangeUnit + '_> {
        Box::new(ScopedChange {
            tenant: &self.tenant,
            inner: self.inner.begin_change(),
        })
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
impl<S: RecordedChanges + ?Sized> TenantScoped<S> {
    fn pending(&self) -> Result<&dyn PendingRecords, AuditError> {
        self.inner
            .as_pending()
            .ok_or_else(|| AuditError::Storage("the store keeps no pending records".to_owned()))
    }
}

impl<S: RecordedChanges + ?Sized> PendingRecords for TenantScoped<S> {
    fn revoke_recorded(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        self.pending()?.revoke_recorded(lease, reason, now, record)
    }

    fn revoke_selected_recorded(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError> {
        self.pending()?
            .revoke_selected_recorded(selector, reason, now, record)
    }

    fn refund_recorded(
        &self,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError> {
        self.pending()?.refund_recorded(decision_id, at, record)
    }

    fn grant_approval_recorded(
        &self,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError> {
        self.pending()?
            .grant_approval_recorded(id, approver, now, record)
    }

    fn pending_records(&self) -> Result<u64, AuditError> {
        self.pending()?.pending_records()
    }

    fn wait_recorded(
        &self,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError> {
        self.pending()?.wait_recorded(record_id, timeout)
    }
}

/// A change begun through a [`TenantScoped`] handle: each write of the unit has the handle's
/// tenant at hand, as the handle's own methods do.
struct ScopedChange<'a> {
    #[expect(
        dead_code,
        reason = "PR 3 of the multi-tenancy plan passes it with each write"
    )]
    tenant: &'a TenantId,
    inner: Box<dyn ChangeUnit + 'a>,
}

impl ChangeUnit for ScopedChange<'_> {
    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        self.inner.register_issued(issued)
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        self.inner.record_hop_limits(lease, limits)
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.inner.renew(lease, new_expires_at, now)
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        self.inner.revoke(lease, reason, now)
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        self.inner.revoke_selected(selector, reason, now)
    }

    fn hold_run(&self, chain_id: &LeaseId) -> Result<(), AuditError> {
        self.inner.hold_run(chain_id)
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        self.inner.add_label(chain_id, label)
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.inner.add_spans(chain_id, seq, spans)
    }

    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        self.inner.create_approval(approval)
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        self.inner.decide_approval(id, grant, approver, now)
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
        self.inner
            .take_approval(chain_id, lease, call_hash, holder, decision_id, now)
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
        self.inner
            .take_approval_by_id(id, chain_id, lease, call_hash, holder, decision_id, now)
    }

    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
        self.inner.restore_approval(id, decision_id)
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.inner
            .charge_windowed(decision_id, charges, windows, at, defer)
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.refund(decision_id, at)
    }

    fn chain(
        &self,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.chain(records, opts)
    }

    fn commit(self: Box<Self>) -> Result<(), ChangeFailed> {
        self.inner.commit()
    }

    fn abandon(self: Box<Self>, error: AuditError) -> ChangeFailed {
        self.inner.abandon(error)
    }

    fn commit_with(
        self: Box<Self>,
        records: Vec<DecisionRecord>,
        opts: ChainOptions,
    ) -> Result<Vec<AuditEntry>, ChangeFailed> {
        self.inner.commit_with(records, opts)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use attenuo_core::{LeaseId, TenantId};
    use time::{Duration, OffsetDateTime};

    use super::TenantScoped;
    use crate::{
        AuditSink, LeaseRegistry, MemoryAudit, MemoryLeaseStore, RecordedChanges, TenantLeaseStore,
        TwoStep,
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
        assert_eq!(
            impl_fns("ChangeUnit", "ScopedChange<'_>"),
            trait_fns(include_str!("pending.rs"), "ChangeUnit"),
            "ScopedChange forwards every method of ChangeUnit"
        );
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

    /// A scoped handle answers as its store does, and what it writes is in the store: it binds
    /// a tenant and changes nothing else (PR 3 adds the filter).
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
        store
            .register(&child, Some(&root), now + Duration::hours(1))
            .unwrap();
        assert!(store.is_active(&root, now).unwrap());
        assert!(scoped.is_active(&child, now).unwrap());
        assert_eq!(scoped.revoke(&root, "test", now).unwrap(), 2);
        assert!(!store.is_active(&child, now).unwrap());
        assert_eq!(TenantScoped::new(tenant.clone(), store).tenant(), &tenant);
    }

    /// A change begun through a handle commits to the store and chains its records in the log.
    #[test]
    fn a_change_through_a_handle_reaches_the_store_and_the_log() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let leases = Arc::new(MemoryLeaseStore::new());
        let audit = Arc::new(MemoryAudit::new());
        let recorded: Arc<dyn RecordedChanges> = Arc::new(TwoStep::over_sink(
            leases.clone() as Arc<dyn crate::LeaseStore>,
            audit.clone() as Arc<dyn AuditSink>,
        ));
        let scoped = TenantScoped::new(TenantId::default_tenant(), recorded);
        assert!(!scoped.atomic());
        assert!(scoped.as_pending().is_none());
        let lease = LeaseId::new("l");
        leases
            .register(&lease, None, now + Duration::hours(1))
            .unwrap();
        let unit = scoped.begin_change();
        assert_eq!(unit.revoke(&lease, "test", now).unwrap(), 1);
        unit.commit().unwrap();
        assert!(!leases.is_active(&lease, now).unwrap());
    }
}
