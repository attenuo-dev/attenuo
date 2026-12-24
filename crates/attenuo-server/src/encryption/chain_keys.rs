//! The records of the tenants' keys in the audit chains, as the key ring writes and reads
//! them (ADR-0040 sections 2 and 5, plan PR 5): [`KeyRecorder`] and [`ChainCommitments`] over
//! the audit log ([`ChainKeyRecords`]).
//!
//! **Not reachable yet**, as the ring: no config that has `[encryption]` starts.
//!
//! A key's record is written before anything sealed under the key, by itself, and once: the
//! chain is read first, and a key it names already is left alone. When two writers race, or a
//! failed append was written after all, the chain can hold the record of one key twice. That
//! is harmless: the two say the same, and a key whose records disagree is refused here.

use std::collections::hash_map::{Entry, HashMap};
use std::fmt;
use std::sync::{Arc, Weak};

use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::seal::Commitment;
use attenuo_audit::sealed_log::{key_record, INDEX_KEY_CREATED_TOOL};
use attenuo_audit::{AuditError, KeyRowPurpose, SealingFault};
use attenuo_core::{EncryptionInfo, TenantId};
use time::OffsetDateTime;

use super::ring::{ChainCommitments, ChainKey, CommittedKeys, KeyEvent, KeyRecord};
use super::sealer::KeyRecorder;

/// Who a key record names as the one who took the key into use.
pub(super) const SUBJECT: &str = "urn:attenuo:admin:key-ring";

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

    /// Every key the records of `tool` in the chain of `tenant` name, by id: what they say of
    /// it, `None` when two of them disagree.
    fn keys(
        log: &dyn ChainKeyRecords,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<HashMap<String, Option<EncryptionInfo>>, AuditError> {
        let mut found = HashMap::new();
        let records = log.key_records(tenant, tool)?;
        for info in records.into_iter().filter_map(|r| r.encryption) {
            match found.entry(info.key_id.clone()) {
                Entry::Vacant(e) => {
                    e.insert(Some(info));
                }
                Entry::Occupied(mut e) => {
                    if e.get().as_ref() != Some(&info) {
                        e.insert(None);
                    }
                }
            }
        }
        Ok(found)
    }

    /// The key `id` as the records of `tool` in the chain of `tenant` have it.
    fn key(
        log: &dyn ChainKeyRecords,
        tenant: &TenantId,
        tool: &str,
        id: &str,
    ) -> Result<Option<EncryptionInfo>, AuditError> {
        match Self::keys(log, tenant, tool)?.remove(id) {
            None => Ok(None),
            Some(Some(info)) => Ok(Some(info)),
            Some(None) => Err(refused(id, DISAGREE)),
        }
    }
}

/// Why a key whose records disagree is refused.
const DISAGREE: &str = "has two records in the audit chain that disagree";
/// Why a key whose record holds no commitment is refused.
const NO_COMMITMENT: &str = "has a record whose commitment is not one";

/// What the ring takes from `info`.
fn chain_key(info: &EncryptionInfo) -> Result<ChainKey, &'static str> {
    Ok(ChainKey {
        commitment: Commitment::parse(&info.commitment).map_err(|_| NO_COMMITMENT)?,
        made_at: info.made_at,
    })
}

/// The tool of the records that take a key of `purpose` into use.
fn tool_of(purpose: KeyRowPurpose) -> &'static str {
    event_of(purpose).tool()
}

fn refused(id: &str, why: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("key `{id}` {why}"),
    }
}

/// The record that takes a key of `purpose` into use.
fn event_of(purpose: KeyRowPurpose) -> KeyEvent {
    match purpose {
        KeyRowPurpose::Dek => KeyEvent::DekCreated,
        KeyRowPurpose::Index => KeyEvent::IndexKeyCreated,
    }
}

/// The newest key of `tenant` that a record of `tool` vouches for.
pub(super) fn newest_key(
    log: &dyn ChainKeyRecords,
    tenant: &TenantId,
    tool: &str,
) -> Result<Option<EncryptionInfo>, AuditError> {
    let records = log.key_records(tenant, tool)?;
    Ok(records
        .into_iter()
        .filter_map(|r| r.encryption)
        .max_by_key(|k| k.made_at))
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
        let info = Self::key(&*self.log()?, tenant, tool_of(purpose), id)?;
        info.map(|info| chain_key(&info).map_err(|why| refused(id, why)))
            .transpose()
    }

    fn all_committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<CommittedKeys, AuditError> {
        let keys = Self::keys(&*self.log()?, tenant, tool_of(purpose))?;
        let of = |info: Option<EncryptionInfo>| chain_key(&info.ok_or(DISAGREE)?);
        Ok(keys.into_iter().map(|(id, info)| (id, of(info))).collect())
    }

    fn newest(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<Option<String>, AuditError> {
        let newest = newest_key(&*self.log()?, tenant, tool_of(purpose))?;
        Ok(newest.map(|k| k.key_id))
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
