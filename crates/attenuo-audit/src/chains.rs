//! One audit chain per tenant: what a store answers for the chain of a tenant other than the
//! default (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a).
//!
//! The default tenant's chain is the store's log as it always was, reached through
//! [`AuditSink`](crate::AuditSink) and [`AuditLog`](crate::AuditLog). Every other tenant's
//! chain is reached through [`AuditChainsIn`], whose methods take the tenant first, as the
//! lease store's tenant-taking traits do (`crate::store`). A request never calls them: it holds
//! a [`TenantScoped`](crate::TenantScoped) handle, which sends its own tenant's appends,
//! reads and verifies here, and refuses with [`AuditError::ChainNotServed`] what a tenant's
//! chain does not serve yet (prunes, anchors, exports, the timer's checkpoints, the queries).
//!
//! What a tenant's chain is bound to (its genesis, the `tenant` field of its records, the
//! version 2 checkpoints) is in [`crate::chain`].

use attenuo_core::{DecisionRecord, TenantId};
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::checkpoint::{Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::log::{AuditEntry, VerifyReport};
use crate::pending::ChainOptions;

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
