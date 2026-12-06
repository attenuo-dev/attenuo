//! In-memory audit sink, for tests and single-process deployments.

use std::collections::BTreeMap;
use std::sync::Mutex;

use attenuo_core::{DecisionRecord, TenantId};
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::chains::{stamped, tenant_chain, AuditChainsIn};
use crate::checkpoint::{
    verify_with_checkpoints_in, Checkpoint, CheckpointKeys, SignedVerifyReport, Start,
};
use crate::error::AuditError;
use crate::log::{verify_entries, verify_entries_in, AuditEntry, AuditSink, VerifyReport};
use crate::pending::ChainOptions;

/// A `Mutex<Vec<AuditEntry>>`. Appends are serialized by the lock, so the chain never forks.
/// The chains of tenants other than the default ([`AuditChainsIn`]) are kept apart, one
/// `Vec` per tenant, with no bound and no checkpoints.
#[derive(Debug, Default)]
pub struct MemoryAudit {
    entries: Mutex<Vec<AuditEntry>>,
    tenants: Mutex<BTreeMap<TenantId, Vec<AuditEntry>>>,
}

impl MemoryAudit {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when an appender panicked while holding the log's lock.
    pub fn len(&self) -> Result<usize, AuditError> {
        Ok(self.entries.lock()?.len())
    }

    /// Whether the log has no entries.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when an appender panicked while holding the log's lock.
    pub fn is_empty(&self) -> Result<bool, AuditError> {
        Ok(self.len()? == 0)
    }

    /// Snapshot of every entry, in order.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when an appender panicked while holding the log's lock.
    pub fn snapshot(&self) -> Result<Vec<AuditEntry>, AuditError> {
        Ok(self.entries.lock()?.clone())
    }
}

impl AuditSink for MemoryAudit {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        let mut entries = self.entries.lock()?;
        let entry = AuditEntry::next(entries.last(), record);
        entries.push(entry.clone());
        Ok(entry)
    }

    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.lock()?.last().cloned())
    }

    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let entries = self.entries.lock()?;
        Ok(entries
            .iter()
            .filter(|e| e.seq >= from_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        let entries = self.entries.lock()?.clone();
        verify_entries(entries.into_iter().map(Ok))
    }
}

impl MemoryAudit {
    fn chain_entries(&self, tenant: &TenantId) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        Ok(self
            .tenants
            .lock()?
            .get(tenant)
            .cloned()
            .unwrap_or_default())
    }
}

impl AuditChainsIn for MemoryAudit {
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        _opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        let record = stamped(&chain, record)?;
        let mut tenants = self.tenants.lock()?;
        let entries = tenants.entry(tenant.clone()).or_default();
        let entry = AuditEntry::next_in(&chain, entries.last(), record);
        entries.push(entry.clone());
        Ok(entry)
    }

    fn chain_head(&self, tenant: &TenantId) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.chain_entries(tenant)?.pop())
    }

    fn chain_range(
        &self,
        tenant: &TenantId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        Ok(self
            .chain_entries(tenant)?
            .into_iter()
            .filter(|e| e.seq >= from_seq)
            .take(limit)
            .collect())
    }

    fn chain_verify(&self, tenant: &TenantId) -> Result<VerifyReport, AuditError> {
        let entries = self.chain_entries(tenant)?;
        verify_entries_in(&ChainRef::of(tenant), entries.into_iter().map(Ok))
    }

    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let entries = self.chain_entries(tenant)?;
        verify_with_checkpoints_in(
            &ChainRef::of(tenant),
            entries.into_iter().map(Ok),
            &[],
            keys,
            Start::Genesis,
        )
    }

    /// The memory log signs no checkpoints.
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        _now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError> {
        tenant_chain(tenant)?;
        Err(AuditError::NoCheckpointSigner)
    }

    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        _from: u64,
        _to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        Ok(Vec::new())
    }
}
