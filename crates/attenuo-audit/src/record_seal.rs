//! Sealing of audit records under customer-held keys (ADR-0040 sections 2 and 3, plan PR 5):
//! what a store needs to write a tenant's records sealed.
//!
//! **Not reachable yet.** No server gives a store a [`RecordSealing`]: `[encryption]` is
//! refused at start until plan PR 7. Without one, a store writes every record as it always has.
//!
//! # Interfaces
//!
//! This crate knows nothing of key services. The server gives the audit log a
//! [`RecordSealing`], which gives the [`RecordSealer`] of a tenant, or `None` for a tenant that
//! is not encrypted. The keys of a tenant are vouched for by clear records in its own chain
//! ([`crate::sealed_log::key_record`]), so the server's side needs the log in turn: the log
//! implements [`ChainKeyRecords`] for it, and takes the [`RecordSealing`] once it is open
//! (`set_record_sealing` of either store).
//!
//! - [`RecordSealer::prepare`] does every call that can block, and returns only once the
//!   records of the keys it gives are in the tenant's chain. **No lock of the store may be held
//!   and no transaction may be open** when it is called.
//! - The [`ReadyRecordSealer`] it gives works in memory only, so it is safe under a store's
//!   lock or inside a transaction.
//!
//! # What is sealed
//!
//! Every record of a tenant that has a sealer, but the ones a chain takes in the clear after a
//! sealed entry ([`clear_after_sealed`]: the records of its keys, and the records that hold
//! their header only), and the `tenant.import` record an imported chain's own section starts
//! with. Its twin in the platform's chain is sealed as any other record there. The store
//! decides it here, from the record alone, so no caller can leave a record in the clear by the
//! way it appends it. The record of a prune is not appended this way: the prune of a chain with
//! a sealer is refused until its record can be sealed.
//!
//! A record is sealed before it waits for the writer, a lock or a connection. A call that cannot
//! have its keys fails there, with nothing written.

use std::fmt;
use std::sync::{Arc, OnceLock};

use attenuo_core::tenant::PLATFORM;
use attenuo_core::{DecisionRecord, RecordKind, TenantId};

use crate::chain::ChainRef;
use crate::chain_engine::Item;
use crate::enable::ENABLE_SERVER;
use crate::error::{AuditError, SealingFault};
use crate::log::AuditEntry;
use crate::seal::RecordEnvelope;
use crate::sealed_log::{clear_after_sealed, KEY_RECORD_TOOLS};
use crate::tenant_import::IMPORT_TOOL;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

/// Which tenants' audit records a store seals, and with what.
pub trait RecordSealing: Send + Sync {
    /// The sealer of `tenant`'s chain (the default tenant's is the default chain), or `None`
    /// when it is not encrypted: its records are written clear.
    ///
    /// Answered from memory: a store may ask while it holds its locks or has a transaction
    /// open. What can block belongs in [`RecordSealer::prepare`].
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>>;
}

/// One tenant's sealer.
pub trait RecordSealer: Send + Sync {
    /// Get or make the keys to seal with, and have their key records written to the tenant's
    /// chain, through [`ChainKeyRecords::append_key_record`] of the same log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when the keys cannot be had; a store or chain fault.
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError>;
}

/// The keys [`RecordSealer::prepare`] got ready. In memory only.
pub trait ReadyRecordSealer: Send + Sync {
    /// The envelope of `record`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`]: of kind [`SealingFault::Unavailable`] when a new
    /// [`RecordSealer::prepare`] may help.
    fn seal(&self, record: &DecisionRecord) -> Result<RecordEnvelope, AuditError>;
}

/// The records of a tenant's keys in its audit chain, written and read by the log that holds
/// it ([`crate::sealed_log`]). Not for a caller of the log: the server's key ring uses it.
pub trait ChainKeyRecords: Send + Sync {
    /// Append `record`, the record of a key taken into use
    /// ([`crate::sealed_log::key_record`]), to `tenant`'s chain, and return once it is
    /// durable. The store sets its tenant. It may use the checkpoint slack: a revocation, which
    /// may, waits for it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for any other record; whatever the append answers.
    fn append_key_record(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError>;

    /// The records of `tool` (one of [`KEY_RECORD_TOOLS`]) in `tenant`'s retained chain, oldest
    /// first. Each row is checked against its own hash; whether the chain links is for its
    /// signer and its verifiers to say.
    ///
    /// # Errors
    ///
    /// [`AuditError::Corrupt`] for a row that is no key record; a store fault.
    fn key_records(&self, tenant: &TenantId, tool: &str)
        -> Result<Vec<DecisionRecord>, AuditError>;
}

/// Refuse a record [`ChainKeyRecords::append_key_record`] does not take.
pub(crate) fn check_key_record(record: &DecisionRecord) -> Result<(), AuditError> {
    if is_key_record(record) {
        Ok(())
    } else {
        Err(AuditError::Storage(
            "the record is not the record of a key taken into use".into(),
        ))
    }
}

/// The records of `entries`, which must all be key records of `tenant`'s chain.
pub(crate) fn key_records_of(
    tenant: &TenantId,
    entries: Vec<AuditEntry>,
) -> Result<Vec<DecisionRecord>, AuditError> {
    let chain = ChainRef::of(tenant);
    entries
        .into_iter()
        .map(|e| {
            let of_chain = e.record.tenant.as_deref() == chain.tenant().map(TenantId::as_str);
            if e.is_sealed() || !of_chain || !is_key_record(&e.record) {
                return Err(AuditError::Corrupt {
                    seq: e.seq,
                    detail: format!(
                        "the entry names the tool `{}` and is no key record",
                        e.record.tool
                    ),
                });
            }
            if !e.hash_matches() {
                return Err(AuditError::Corrupt {
                    seq: e.seq,
                    detail: "the key record does not match its entry hash".into(),
                });
            }
            Ok(e.record)
        })
        .collect()
}

/// Whether `record` is a key record, member for member.
pub(crate) fn is_key_record(record: &DecisionRecord) -> bool {
    record.encryption.is_some() && clear_after_sealed(record)
}

/// Refuse a tool that no key record has.
pub(crate) fn check_key_tool(tool: &str) -> Result<(), AuditError> {
    if KEY_RECORD_TOOLS.contains(&tool) {
        Ok(())
    } else {
        Err(AuditError::Storage(format!(
            "`{tool}` is no key record's tool"
        )))
    }
}

/// Whether `record`, stamped with its chain's tenant, is stored in the clear in a chain whose
/// records are sealed. The module's text has the rule.
pub(crate) fn stays_clear(record: &DecisionRecord) -> bool {
    clear_after_sealed(record) || is_import_record(record)
}

/// Whether `record` is the one an imported tenant chain's own section starts with. The platform
/// chain holds a copy of it, at any place, which is not that.
pub(crate) fn is_import_record(record: &DecisionRecord) -> bool {
    record.kind == RecordKind::Admin
        && record.server == ENABLE_SERVER
        && record.tool == IMPORT_TOOL
        && record.tenant.as_deref().is_some_and(|t| t != PLATFORM)
}

/// Where a store keeps the [`RecordSealing`] it was given.
#[derive(Default)]
pub(crate) struct SealingSlot(OnceLock<Arc<dyn RecordSealing>>);

impl fmt::Debug for SealingSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SealingSlot").field(&self.is_set()).finish()
    }
}

impl SealingSlot {
    /// Keep `sealing`, once.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the store has one: the records of one chain are sealed by
    /// one ring for as long as the store is open.
    pub(crate) fn set(&self, sealing: Arc<dyn RecordSealing>) -> Result<(), AuditError> {
        self.0.set(sealing).map_err(|_| {
            AuditError::Storage("the audit log has been given its record sealing before".into())
        })
    }

    /// Whether one was given.
    pub(crate) fn is_set(&self) -> bool {
        self.0.get().is_some()
    }

    /// The sealer of `chain`, `None` for a chain written clear.
    pub(crate) fn sealer(&self, chain: &ChainRef) -> Option<Arc<dyn RecordSealer>> {
        let sealing = self.0.get()?;
        match chain.tenant() {
            Some(t) => sealing.tenant(t),
            None => sealing.tenant(&TenantId::default_tenant()),
        }
    }

    /// Refuse to prune a chain whose records are sealed.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when `chain` has a sealer.
    pub(crate) fn refuse_prune(&self, chain: &ChainRef) -> Result<(), AuditError> {
        match self.sealer(chain) {
            None => Ok(()),
            Some(_) => Err(AuditError::Storage(
                "the records of this log are sealed, and this build cannot seal the record of a \
                 prune: the prune is refused"
                    .into(),
            )),
        }
    }

    /// What `chain`'s records are stored with, its keys got ready: it may block, so no lock of
    /// the store may be held and no transaction open.
    ///
    /// # Errors
    ///
    /// As [`RecordSealer::prepare`], and never [`AuditError::OutcomeUnknown`]: a key record may
    /// be in the log then, the caller's own record is not.
    pub(crate) fn ready(&self, chain: &ChainRef) -> Result<Ready, AuditError> {
        self.sealer(chain)
            .map_or(Ok(Ready(None)), |s| prepared(&*s))
    }

    /// `record` as `chain` stores it, sealed or not. It may block, as [`Self::ready`].
    ///
    /// # Errors
    ///
    /// As [`Self::ready`]; [`AuditError::Sealing`] when it cannot be sealed.
    pub(crate) fn item(
        &self,
        chain: &ChainRef,
        record: DecisionRecord,
    ) -> Result<Item, AuditError> {
        let Some(sealer) = self.sealer(chain).filter(|_| !stays_clear(&record)) else {
            return Ok(record.into());
        };
        match prepared(&*sealer)?.seal(&record) {
            // The keys were dropped, or the data key made its last encryption, since they were
            // got ready: once more.
            Err(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            }) => prepared(&*sealer)?.item(record),
            Err(e) => Err(e),
            Ok(None) => Ok(record.into()),
            Ok(Some(envelope)) => Item::sealed(record, envelope),
        }
    }
}

fn prepared(sealer: &dyn RecordSealer) -> Result<Ready, AuditError> {
    match sealer.prepare() {
        Ok(ready) => Ok(Ready(Some(ready))),
        Err(AuditError::OutcomeUnknown { .. }) => Err(AuditError::Storage(
            "it is not known whether the record of the audit log's new key was written; this \
             record was not"
                .into(),
        )),
        Err(e) => Err(e),
    }
}

/// What the records of one chain are stored with, ready to use under a lock or in a
/// transaction ([`SealingSlot::ready`]). `Default`: in the clear.
#[derive(Clone, Default)]
pub(crate) struct Ready(Option<Arc<dyn ReadyRecordSealer>>);

impl fmt::Debug for Ready {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ready").field(&self.0.is_some()).finish()
    }
}

impl Ready {
    /// Whether the chain's records are sealed.
    #[cfg(feature = "postgres")]
    pub(crate) fn seals(&self) -> bool {
        self.0.is_some()
    }

    fn seal(&self, record: &DecisionRecord) -> Result<Option<RecordEnvelope>, AuditError> {
        match &self.0 {
            Some(ready) if !stays_clear(record) => ready.seal(record).map(Some),
            _ => Ok(None),
        }
    }

    /// `record` as its chain stores it, from memory.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when it cannot be sealed with these keys.
    pub(crate) fn item(&self, record: DecisionRecord) -> Result<Item, AuditError> {
        match self.seal(&record)? {
            None => Ok(record.into()),
            Some(envelope) => Item::sealed(record, envelope),
        }
    }
}

#[cfg(test)]
mod tests {
    use attenuo_core::Decision;
    use time::macros::datetime;
    use uuid::Uuid;

    use super::*;
    use crate::sealed_log::{header_only_denial, header_only_revocation};

    /// What an encrypted chain takes in the clear, and nothing near it: a record of another
    /// tool, server or kind, or a header-only one with something more, is sealed.
    #[test]
    fn only_the_records_a_sealed_chain_takes_stay_clear() {
        let at = datetime!(2026-12-10 09:00:00 UTC);
        let id = Uuid::from_u128(7);
        let denial = header_only_denial(RecordKind::Decision, None, Vec::new(), id, at);
        let subject = "urn:attenuo:admin:ops";
        let revocation = header_only_revocation(subject, Vec::new(), id, at);
        let mut import = denial.clone();
        import.kind = RecordKind::Admin;
        import.decision = Decision::Allow;
        import.server = ENABLE_SERVER.into();
        import.tool = IMPORT_TOOL.into();
        import.originating_subject = subject.into();
        import.tenant = Some("acme".into());
        for r in [&denial, &revocation, &import] {
            assert!(stays_clear(r), "{r:?}");
        }
        let changed = |r: &DecisionRecord, change: fn(&mut DecisionRecord)| {
            let mut r = r.clone();
            change(&mut r);
            assert!(!stays_clear(&r), "{r:?}");
        };
        changed(&denial, |r| r.originating_subject = "user:alice".into());
        changed(&denial, |r| r.reason = "policy_deny".into());
        changed(&revocation, |r| r.session_id = Some("s".into()));
        changed(&import, |r| r.tool = "tenant.retired".into());
        changed(&import, |r| r.server = "github".into());
        changed(&import, |r| r.kind = RecordKind::Decision);
        // The platform chain's copy, and a record of the default chain.
        changed(&import, |r| r.tenant = Some("platform".into()));
        changed(&import, |r| r.tenant = None);
    }

    /// The rows a store reads as key records are key records of the chain asked for, each with
    /// its own hash; one that is not is an error, never left out.
    #[test]
    fn a_row_that_is_no_key_record_is_refused() {
        use crate::sealed_log::{key_record, DEK_CREATED_TOOL};
        use crate::{entry_hash_from_json, GENESIS_HASH};
        let at = datetime!(2026-12-10 09:00:00 UTC);
        let info = attenuo_core::EncryptionInfo {
            key_id: "dek-1".into(),
            commitment: "ab".repeat(32),
            kek_backend: "file".into(),
            kek_ref: "keys/kek".into(),
            kek_version: 1,
            node: "node-1/00112233445566778899aabbccddeeff".into(),
            epoch: 7,
            made_at: at,
        };
        let subject = "urn:attenuo:admin";
        let key = key_record(DEK_CREATED_TOOL, info, subject, Uuid::from_u128(7), at);
        let read = |r: &DecisionRecord| {
            let json = crate::canonical_record_json(r);
            let hash = entry_hash_from_json(1, GENESIS_HASH, &json);
            let entry = AuditEntry::clear(1, GENESIS_HASH.into(), r.clone(), hash);
            key_records_of(&TenantId::default_tenant(), vec![entry])
        };
        assert_eq!(read(&key).unwrap(), std::slice::from_ref(&key));
        let mut of_tenant = key.clone();
        of_tenant.tenant = Some("acme".into());
        let mut with_more = key.clone();
        with_more.session_id = Some("s".into());
        let mut no_key = key;
        no_key.encryption = None;
        for r in [of_tenant, with_more, no_key] {
            let e = read(&r).unwrap_err();
            assert!(matches!(e, AuditError::Corrupt { seq: 1, .. }), "{e}");
        }
    }
}
