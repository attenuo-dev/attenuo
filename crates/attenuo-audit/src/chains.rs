//! One audit chain per tenant: what a store answers for the chain of a tenant other than the
//! default (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a).
//!
//! The default tenant's chain is the store's log as it always was, reached through
//! [`AuditSink`](crate::AuditSink) and [`AuditLog`](crate::AuditLog). Every other tenant's
//! chain is reached through [`AuditChainsIn`], whose methods take the tenant first, as the
//! lease store's tenant-taking traits do (`crate::store`). A request never calls them: it holds
//! a [`TenantScoped`](crate::TenantScoped) handle, which sends its own tenant's appends,
//! reads and verifies here, and refuses with [`AuditError::ChainNotServed`] what a tenant's
//! chain does not serve yet (the export cursors, the key changes of the store's signer).
//!
//! What a tenant's chain is bound to (its genesis, the `tenant` field of its records, the
//! version 2 checkpoints) is in [`crate::chain`].

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, TenantId};
use time::OffsetDateTime;

use crate::audit_store::{AuditExportCursors, AuditRetention};
use crate::chain::ChainRef;
use crate::checkpoint::{Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::log::{AuditEntry, VerifyReport};
use crate::pending::ChainOptions;
use crate::query::{EntryFilter, Order};

/// The chains of the tenants other than the default (see the module docs). Every method
/// refuses the default tenant ([`tenant_chain`]): its chain is the store's log itself.
pub trait AuditChainsIn: Send + Sync {
    /// Append `record` to the chain of `tenant`, as an append to the log does: chained onto
    /// the chain's head in one transaction, under the chain's own bound of unsigned entries,
    /// with the slack only when `opts.slack` is set and the record may use it, durable at once
    /// when `opts.synced` is set. The record's `tenant` field is set to the tenant; a record
    /// that names another tenant is refused. A chain's first append starts it from the
    /// tenant's genesis ([`crate::chain::genesis_v2`]).
    ///
    /// # Errors
    ///
    /// As [`AuditSink::append`](crate::AuditSink::append), [`AuditError::OutcomeUnknown`]
    /// included; [`AuditError::ChainNotServed`] for the default tenant, for a record of another
    /// tenant, and where this release does not serve a tenant's chain yet (a store without a
    /// signer for tenant chains at the bound, a store whose single-writer latch is on).
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError>;

    /// Each tenant's share of the writer ([`crate::chain_share`]): the caps the platform sets,
    /// which [`chain_append`](Self::chain_append) holds each append of a chain to.
    fn chain_shares(&self) -> &crate::chain_share::ChainShares;

    /// The newest entry of the chain of `tenant`, `None` for a chain never written.
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_head(&self, tenant: &TenantId) -> Result<Option<AuditEntry>, AuditError>;

    /// Up to `limit` entries of the chain of `tenant` with `seq >= from_seq`, in order.
    ///
    /// # Errors
    ///
    /// A store fault, [`AuditError::Corrupt`] for a row that does not decode;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_range(
        &self,
        tenant: &TenantId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// Walk the chain of `tenant` from its genesis and report the first break: a seq out of
    /// order, a link that is not the entry before's, a hash that does not recompute, a record
    /// that does not name the tenant. A chain that holds an anchor (a prune, which this
    /// release does not make for a tenant's chain) is reported broken at its first seq.
    ///
    /// # Errors
    ///
    /// A store fault other than a corrupt row; [`AuditError::ChainNotServed`] for the default
    /// tenant.
    fn chain_verify(&self, tenant: &TenantId) -> Result<VerifyReport, AuditError>;

    /// [`chain_verify`](Self::chain_verify), and every checkpoint of the chain checked against
    /// `keys`: each must be a version 2 checkpoint of the tenant ([`CheckpointKeys::verify_in`])
    /// naming the hash of the entry at its seq. An anchor of the chain is reported bad.
    ///
    /// # Errors
    ///
    /// As [`chain_verify`](Self::chain_verify).
    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError>;

    /// Sign a checkpoint of the head of the chain of `tenant` at `now`, if the head has none,
    /// and store it: a version 2 checkpoint, signed by the store's checkpoint signer (the
    /// platform's key until each tenant has its own, plan PR 7). The entry at the head is
    /// checked first, as for the default chain. The stored one when the head has one.
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] without a signer; [`AuditError::Corrupt`] when the
    /// head does not hold together or a stored checkpoint disagrees; a signer's or the store's
    /// fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError>;

    /// The checkpoints of the chain of `tenant` with `from <= seq <= to`, in order, as stored
    /// (each a version 2 checkpoint of the tenant).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError>;

    /// The timer's checkpoint of the chain of `tenant`: [`chain_checkpoint_signed`] at `now`
    /// when the head is past the chain's newest checkpoint, `None` otherwise (an empty chain
    /// included), as [`AuditLog::checkpoint_if_new`](crate::AuditLog::checkpoint_if_new) for
    /// the default chain.
    ///
    /// # Errors
    ///
    /// As [`chain_checkpoint_signed`](Self::chain_checkpoint_signed).
    ///
    /// [`chain_checkpoint_signed`]: Self::chain_checkpoint_signed
    fn chain_checkpoint_if_new(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Checkpoint>, AuditError>;

    /// Ask the store's signer for every checkpoint the chain of `tenant` owes now and wait for
    /// the pass that serves it, at most [`SIGNING_BUDGET`](crate::SIGNING_BUDGET), as
    /// [`AuditLog::settle_checkpoints`](crate::AuditLog::settle_checkpoints) for the default
    /// chain. `Ok` for a store that signs no checkpoints.
    ///
    /// # Errors
    ///
    /// The signer's error for this chain, a timeout, or a store fault;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_settle_checkpoints(&self, tenant: &TenantId) -> Result<(), AuditError>;

    /// Up to `limit` checkpoints of the chain of `tenant` with `seq < before`, newest first,
    /// as [`AuditLog::checkpoints_before`](crate::AuditLog::checkpoints_before).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoints_before(
        &self,
        tenant: &TenantId,
        before: u64,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, AuditError>;

    /// The first checkpoint of the chain of `tenant` at or after `seq`, as
    /// [`AuditLog::checkpoint_covering`](crate::AuditLog::checkpoint_covering).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoint_covering(
        &self,
        tenant: &TenantId,
        seq: u64,
    ) -> Result<Option<Checkpoint>, AuditError>;

    /// The `kid`s that signed a checkpoint of the chain of `tenant`, as
    /// [`AuditLog::signing_kids`](crate::AuditLog::signing_kids) for the default chain (a
    /// tenant's chain has no anchors yet). On Postgres only the checkpoints that verify under
    /// a key the handle trusts.
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_signing_kids(&self, tenant: &TenantId) -> Result<BTreeSet<String>, AuditError>;

    /// The timer's checkpoints of every tenant's chain at once: a checkpoint of the head, at
    /// `now`, of each chain whose head is past its newest checkpoint, asked of the store's
    /// signer together and waited for at most [`SIGNING_BUDGET`](crate::SIGNING_BUDGET).
    /// The signer serves them in turn, a few chains a pass, so a chain waits at most one
    /// round of passes. The number of chains whose head was checkpointed (0 when none moved).
    /// The default chain is not among them: its timer is
    /// [`AuditLog::checkpoint_if_new`](crate::AuditLog::checkpoint_if_new).
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] when a chain moved and the store has no signer; the
    /// error of the first chain (in tenant order) whose pass failed, a timeout, or a store
    /// fault. The chains served before the error keep their checkpoints.
    fn chains_checkpoint_if_new(&self, now: OffsetDateTime) -> Result<usize, AuditError>;

    /// Audit retention of the chain of `tenant` (plan PR 5, part 5c): a view of that chain
    /// that answers every method of [`AuditRetention`] for it alone, as the store answers them
    /// for the default chain. A prune of the chain writes its prune record into the chain,
    /// signs its "before" checkpoint and its anchor as version 2 checkpoints and anchors of
    /// the tenant, deletes only the tenant's rows under the tenant's own anchor, and reads the
    /// tenant's own live runs; the other chains are not read or changed. The view's
    /// `write_export` writes the chain's records, its checkpoints and its anchor, as the
    /// default chain's export does, in the same format.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant, and on a store that keeps no
    /// signed log (the memory store).
    fn chain_retention<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn AuditRetention + 'a>, AuditError>;

    /// The `[[audit.export]]` cursors of the chain of `tenant` (plan PR 12): a view that
    /// answers every method of [`AuditExportCursors`] for that tenant's sinks and that chain
    /// alone, as the store answers them for the default chain's sinks. Its rows are keyed by
    /// the tenant and the sink's name (`tenant_export_cursors`), so two tenants, and a tenant
    /// and the platform, may name a sink alike. Its head, floor and records are the chain's;
    /// a prune of the chain is held back by, and moves, the tenant's active cursors only.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant (its cursors are the store's
    /// own), and on a store that keeps no export cursors (the memory store).
    fn chain_export_cursors<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn AuditExportCursors + 'a>, AuditError>;

    /// Sign the checkpoints and anchors of the chain of `tenant` with `signer` from now on, and
    /// with no other key (plan PR 7, [`crate::chain_keys`]): `Some` puts the chain under its
    /// own key; `None` leaves it with no key, so nothing of it is signed and its appends stop
    /// at its bound (a tenant whose key cannot be read: fail closed). What is stored already
    /// is kept. The swap waits for a transaction that is storing a checkpoint or anchor of a
    /// tenant's chain, as [`AuditLog::set_checkpoint_signer`](crate::AuditLog) does. A chain
    /// first put under its own key here trusts that key alone until
    /// [`chain_apply_trust`](Self::chain_apply_trust). Returns the `kid` of the chain's own
    /// key it replaces, if it had one.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant: its key is the store's signer.
    /// [`AuditError::KeyOfAnotherChain`] once own keys are required, for a key another chain
    /// signs with or trusts ([`chain_check_kids`](Self::chain_check_kids)): nothing changes.
    fn chain_set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError>;

    /// The `kid` of the key that signs the chain of `tenant` now: its own key; `None` for a
    /// chain with no key, for the default tenant, and on a store that signs nothing; the
    /// store's signer for a chain it signs ([`crate::chain_keys`], own keys not required).
    fn chain_signer_kid(&self, tenant: &TenantId) -> Option<String>;

    /// Put `plan` in force for the chain of `tenant` alone: from now on a checkpoint or anchor
    /// of that chain counts only when it verifies under a key of `plan` or the chain's own
    /// signer, with no ceiling ([`crate::chain_keys`]). Reads nothing. Nothing for the default
    /// tenant, whose trust is the store's ([`AuditLog::apply_checkpoint_trust`](crate::AuditLog)).
    /// On SQLite and in memory, where every stored checkpoint counts for the bound and only a
    /// verify checks signatures, the trust is kept and answered by
    /// [`chain_trust`](Self::chain_trust).
    ///
    /// # Errors
    ///
    /// [`AuditError::KeyOfAnotherChain`] once own keys are required, for a key of `plan` that
    /// another chain signs with or trusts ([`chain_check_kids`](Self::chain_check_kids)):
    /// nothing changes.
    fn chain_apply_trust(
        &self,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError>;

    /// What the chain of `tenant` trusts now: its own trust, the store's for a chain never
    /// given keys (own keys not required), nothing for a chain with no keys.
    fn chain_trust(&self, tenant: &TenantId) -> crate::CheckpointTrust;

    /// Every `kid` a tenant's chain that was given keys signs with or trusts (its own signer
    /// is among what it trusts), across every tenant: the keys a key of the store's own chain
    /// must not be ([`crate::TenantScoped`] refuses one). Empty when no chain was given keys.
    fn chain_kids(&self) -> BTreeSet<String>;

    /// Whether `kids` may be given to the chain of `tenant` (the default tenant: the store's
    /// own chain): once own keys are required, no key serves two chains, so a `kid` another
    /// chain signs with or trusts is refused. For a tenant's chain that is the store's own
    /// signer and the keys the store's chain trusts, and every key of another tenant's chain;
    /// for the store's own chain, every key of a tenant's chain. Every entry point that gives a
    /// chain a key checks it: [`chain_set_signer`](Self::chain_set_signer),
    /// [`chain_apply_trust`](Self::chain_apply_trust), and the store's own
    /// `set_checkpoint_signer`, `prepare_checkpoint_signer`, `plan_checkpoint_trust`,
    /// `listed_checkpoint_trust` and `trust_checkpoint_keys`
    /// ([`AuditLog`](crate::AuditLog)). Each change holds the others off from its check to its
    /// swap, but for the two steps of a prepared signer swap and of a planned trust, whose
    /// caller holds its own lock across them (the server's keyring lock).
    ///
    /// # Errors
    ///
    /// [`AuditError::KeyOfAnotherChain`] naming the key and the chain that holds it.
    fn chain_check_kids(&self, tenant: &TenantId, kids: &[String]) -> Result<(), AuditError>;

    /// Whether [`chains_require_own_keys`](Self::chains_require_own_keys) was called: then no
    /// key serves two chains ([`crate::TenantScoped`] refuses one), where before a chain never
    /// given keys was the store signer's and trusted the store's keys.
    fn chains_own_keys_required(&self) -> bool;

    /// From now on, a tenant's chain that was never given keys has none
    /// ([`crate::chain_keys`]): the store's signer signs no tenant's chain and the store's keys
    /// count for none. The server requires this of every store it opens. It cannot be undone.
    fn chains_require_own_keys(&self);

    /// Up to `limit` entries of the chain of `tenant` with `lo <= seq <= hi` that match
    /// `filter`, in `order`, as [`AuditLog::entries_matching`](crate::AuditLog::entries_matching)
    /// for the default chain: above the chain's newest anchor (a prune's rows are gone to a
    /// reader from its commit on), at or below its head, every row decoded and matched again.
    /// Only that tenant's rows are read, and a row whose record names another tenant is an
    /// error, never an answer.
    ///
    /// # Errors
    ///
    /// As [`AuditLog::entries_matching`](crate::AuditLog::entries_matching);
    /// [`AuditError::Corrupt`] for a row whose record does not name the tenant;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_entries_matching(
        &self,
        tenant: &TenantId,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// The entry of the chain of `tenant` whose record has id `id`, above the chain's newest
    /// anchor, as [`AuditLog::entry_by_record_id`](crate::AuditLog::entry_by_record_id). The
    /// same id in another chain is not found here.
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_entry_by_record_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<AuditEntry>, AuditError>;

    /// The first entry of the chain of `tenant` after `after` of `kind` with this `tool` and
    /// `decision`, above the chain's newest anchor, as
    /// [`AuditLog::first_entry_after`](crate::AuditLog::first_entry_after).
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_first_entry_after(
        &self,
        tenant: &TenantId,
        after: u64,
        kind: RecordKind,
        tool: &str,
        decision: &Decision,
    ) -> Result<Option<AuditEntry>, AuditError>;

    /// The issuance record of each lease of `leases` in the run `chain_id` of the chain of
    /// `tenant`, above the chain's newest anchor, as
    /// [`AuditLog::issuance_records`](crate::AuditLog::issuance_records).
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_issuance_records(
        &self,
        tenant: &TenantId,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError>;
}

/// `entries`, read for the chain of `tenant`, each checked to be a record of that tenant: a
/// read of a tenant's chain never answers with a row of another chain, even if a statement
/// lost its tenant filter (the filter is the first layer, this the second).
///
/// # Errors
///
/// [`AuditError::Corrupt`] at the first entry whose record does not name `tenant`.
pub(crate) fn own_entries(
    tenant: &TenantId,
    entries: Vec<AuditEntry>,
) -> Result<Vec<AuditEntry>, AuditError> {
    if let Some(e) = entries
        .iter()
        .find(|e| e.record.tenant.as_deref() != Some(tenant.as_str()))
    {
        return Err(AuditError::Corrupt {
            seq: e.seq,
            detail: format!("a row read for the chain of tenant `{tenant}` is not a record of it"),
        });
    }
    Ok(entries)
}

/// The issuance record of each lease of `wanted` among `entries` (the issuance rows of one
/// run, in seq order): the earliest whose last lease it is, as the default chain's read
/// picks it.
pub(crate) fn issuance_of(entries: Vec<AuditEntry>, wanted: &[&LeaseId]) -> Vec<AuditEntry> {
    let wanted: BTreeSet<&LeaseId> = wanted.iter().copied().collect();
    let mut found: BTreeMap<LeaseId, AuditEntry> = BTreeMap::new();
    for entry in entries {
        let Some(last) = entry.record.leases.last() else {
            continue;
        };
        if wanted.contains(last) && !found.contains_key(last) {
            found.insert(last.clone(), entry);
        }
    }
    found.into_values().collect()
}

/// The chain of `tenant`, a tenant other than the default.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for the default tenant: its chain is the log itself, never
/// reached through [`AuditChainsIn`].
pub fn tenant_chain(tenant: &TenantId) -> Result<ChainRef, AuditError> {
    if tenant.is_default() {
        return Err(AuditError::ChainNotServed(
            "the default tenant's chain is the store's log, not a tenant chain".into(),
        ));
    }
    Ok(ChainRef::of(tenant))
}

/// `record` for the chain of `tenant` ([`ChainRef::stamp`]).
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for a record that names another tenant.
pub(crate) fn stamped(
    chain: &ChainRef,
    record: DecisionRecord,
) -> Result<DecisionRecord, AuditError> {
    chain.stamp(record).map_err(AuditError::ChainNotServed)
}

/// The refusal of `what` for the chain of `tenant` (see [`AuditError::ChainNotServed`]).
pub(crate) fn not_served(tenant: &TenantId, what: &str) -> AuditError {
    AuditError::ChainNotServed(format!(
        "{what} is not served for the chain of tenant `{tenant}` yet"
    ))
}
