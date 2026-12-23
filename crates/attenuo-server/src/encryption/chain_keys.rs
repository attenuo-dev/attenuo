//! The records of the tenants' keys in the audit chains, as the key ring writes and reads
//! them (ADR-0040 sections 2 and 5, plan PR 5): [`KeyRecorder`] and [`ChainCommitments`] over
//! the audit log ([`ChainKeyRecords`]).
//!
//! **Not reachable yet**, as the ring: nothing in the server builds one until plan PR 7.
//!
//! A key's record is written before anything sealed under the key, by itself, and once: the
//! chain is read first, and a key it names already is left alone. When two writers race, or a
//! failed append was written after all, the chain can hold the record of one key twice. That
//! is harmless: the two say the same, and a key whose records disagree is refused here and by
//! every verifier.

use std::fmt;
use std::sync::{Arc, Weak};

use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::seal::Commitment;
use attenuo_audit::sealed_log::{key_record, INDEX_KEY_CREATED_TOOL};
use attenuo_audit::{AuditError, KeyRowPurpose, SealingFault};
use attenuo_core::{EncryptionInfo, TenantId};
use time::OffsetDateTime;

use super::ring::{ChainCommitments, ChainKey, KeyEvent, KeyRecord};
use super::sealer::KeyRecorder;

/// Who a key record names as the one who took the key into use.
const SUBJECT: &str = "urn:attenuo:admin:key-ring";

/// The key records in the chains of one audit log.
///
/// The log holds the sealers, which hold the rings, which hold this: so it does not hold the
/// log, or none of them would ever be dropped.
pub struct ChainKeys(Weak<dyn ChainKeyRecords>);

impl fmt::Debug for ChainKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ChainKeys").finish_non_exhaustive()
    }
}

impl ChainKeys {
    /// The key records of `log`.
    pub fn new(log: Weak<dyn ChainKeyRecords>) -> Self {
        Self(log)
    }

    fn log(&self) -> Result<Arc<dyn ChainKeyRecords>, AuditError> {
        self.0
            .upgrade()
            .ok_or_else(|| AuditError::Storage("the audit log is closed".into()))
    }

    /// The key `id` as the records of `tool` in the chain of `tenant` have it.
    fn key(
        log: &dyn ChainKeyRecords,
        tenant: &TenantId,
        tool: &str,
        id: &str,
    ) -> Result<Option<EncryptionInfo>, AuditError> {
        let mut found: Option<EncryptionInfo> = None;
        let records = log.key_records(tenant, tool)?;
        for info in records.into_iter().filter_map(|r| r.encryption) {
            if info.key_id != id {
                continue;
            }
            match &found {
                Some(first) if *first != info => {
                    return Err(refused(
                        id,
                        "has two records in the audit chain that disagree",
                    ))
                }
                Some(_) => {}
                None => found = Some(info),
            }
        }
        Ok(found)
    }
}

fn refused(id: &str, why: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("key `{id}` {why}"),
    }
}

/// What the chain says of the key of `r`.
fn info_of(r: &KeyRecord) -> EncryptionInfo {
    EncryptionInfo {
        key_id: r.key_id.clone(),
        commitment: r.commitment.to_string(),
        kek_backend: r.kek_backend.clone(),
        kek_ref: r.kek_ref.clone(),
        kek_version: r.kek_version,
        node: r.node.clone(),
        epoch: r.epoch,
        made_at: r.made_at,
    }
}

impl KeyRecorder for ChainKeys {
    fn record(&self, tenant: &TenantId, records: &[KeyRecord]) -> Result<(), AuditError> {
        let log = self.log()?;
        for r in records {
            let (tool, info) = (r.event.tool(), info_of(r));
            match Self::key(&*log, tenant, tool, &r.key_id)? {
                Some(there) if there == info => continue,
                Some(_) => return Err(refused(&r.key_id, "has another record in the audit chain")),
                None => {}
            }
            let now = OffsetDateTime::now_utc();
            let record = key_record(tool, info, SUBJECT, uuid::Uuid::new_v4(), now);
            log.append_key_record(tenant, record)?;
        }
        Ok(())
    }
}

impl ChainCommitments for ChainKeys {
    fn committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<Option<ChainKey>, AuditError> {
        let event = match purpose {
            KeyRowPurpose::Dek => KeyEvent::DekCreated,
            KeyRowPurpose::Index => KeyEvent::IndexKeyCreated,
        };
        let Some(info) = Self::key(&*self.log()?, tenant, event.tool(), id)? else {
            return Ok(None);
        };
        let commitment = Commitment::parse(&info.commitment)
            .map_err(|_| refused(id, "has a record whose commitment is not one"))?;
        Ok(Some(ChainKey {
            commitment,
            made_at: info.made_at,
        }))
    }

    fn index_keys(&self, tenant: &TenantId) -> Result<Vec<String>, AuditError> {
        let records = self.log()?.key_records(tenant, INDEX_KEY_CREATED_TOOL)?;
        let mut ids: Vec<String> = Vec::new();
        for info in records.into_iter().filter_map(|r| r.encryption) {
            if !ids.contains(&info.key_id) {
                ids.push(info.key_id);
            }
        }
        Ok(ids)
    }
}
