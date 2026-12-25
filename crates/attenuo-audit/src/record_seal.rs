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
//! way it appends it. The record of a prune is sealed the same way.
//!
//! A record is sealed before it waits for the writer, a lock or a connection. A call that cannot
//! have its keys fails there, with nothing written.
//!
//! # While the keys cannot be used
//!
//! When the key service cannot be used, or refuses the tenant's key
//! ([`AuditError::is_key_unusable`]), a denial and an operator's lease revocation are written all
//! the same, holding their header only (`crate::sealed_log`): the entry an append gives back is
//! then what was written, with the reason
//! [`KEY_UNAVAILABLE_REASON`](crate::sealed_log::KEY_UNAVAILABLE_REASON) for a denial
//! ([`AuditEntry::is_header_only`]). The store decides that too from the record alone. Every
//! other record fails as above. A key that is refused for what it is, one that does not match
//! its commitment say, is no such time: nothing is written then.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use attenuo_core::tenant::{DEFAULT_TENANT, PLATFORM};
use attenuo_core::{
    Decision, DecisionRecord, EncryptionInfo, RecordKind, TenantId, RECORD_FORMAT_SEALED,
};
use attenuo_token::DetachedSigner;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::chain::ChainRef;
use crate::chain_engine::{copy_error, fault, refuse_unopened, Item, SealedRun};
use crate::enable::ENABLE_SERVER;
use crate::error::{AuditError, SealingFault};
use crate::log::AuditEntry;
use crate::opening::{open_through, Marks, NotOpened, OpenTx, Reads, Within};
use crate::seal::{RecordEnvelope, TagField};
use crate::sealed_log::{
    clear_after_sealed, header_only_form, key_record, DEK_CREATED_TOOL, KEY_RECORD_TOOLS,
    KEY_STATE_TOOLS, REWRAP_TOOL,
};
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

    /// The record `envelope` holds, checked against the envelope's header. It may ask a key
    /// service, as [`prepare`](Self::prepare), but writes nothing to the log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`]: of kind [`SealingFault::Refused`] when the envelope does not
    /// open under a key the tenant's chain vouches for or does not match its header, of kind
    /// [`SealingFault::KeyRefused`] when the key service refuses that one key, and of the two
    /// other kinds when the tenant's keys cannot be had or were withdrawn; a store fault.
    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError>;

    /// What a sealed record that says `value` for `field` can have there: its tag under each
    /// index key the tenant's chain vouches for as it is now, also those of other processes. It
    /// may ask a key service, as [`prepare`](Self::prepare), but writes nothing to the log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when one of the keys cannot be had: no key is left out of the
    /// answer; a store or chain fault.
    fn record_tags(&self, field: TagField, value: &str) -> Result<Vec<String>, AuditError>;

    /// What opens the envelopes of one answer, which may ask a key service until `until`, or not
    /// at all with `None`. The sealer has a bound of its own on how often it asks for one
    /// answer. Making it asks nothing.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn page(&self, until: Option<Instant>) -> Result<Box<dyn PageOpener>, AuditError>;
}

/// Opens the envelopes of one answer ([`RecordSealer::page`]), within its bounds.
pub trait PageOpener {
    /// The record `envelope` holds, as [`RecordSealer::open`]; `None` when its key would have to
    /// be asked for and may not, for the bounds of the answer: nothing is known of it then, and
    /// a later answer may show it.
    ///
    /// After a key service that cannot be used, no other envelope has it asked. A key that the
    /// key service gives no valid answer for is
    /// [`KeyRefused`](SealingFault::KeyRefused): that is about the one key.
    ///
    /// # Errors
    ///
    /// As [`RecordSealer::open`].
    fn open(&self, envelope: &RecordEnvelope) -> Result<Option<DecisionRecord>, AuditError>;
}

/// An entry of one answer, as [`AuditLog::open_page`](crate::AuditLog::open_page) has it.
#[derive(Debug)]
pub enum PageEntry {
    /// The entry is in the clear.
    Clear,
    /// It is sealed, and this is the record it holds.
    Opened(Box<DecisionRecord>),
    /// It is sealed and did not open, for this cause.
    NotOpened(SealingFault),
    /// It is sealed, and its key was not asked for, for the bounds of the answer. An answer that
    /// starts at this entry may show it.
    NotAsked,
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

    /// The record `envelope` holds, when it is sealed with these keys, as
    /// [`RecordSealer::open`].
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`]: of kind [`SealingFault::Refused`] when it does not open or does
    /// not match its header; of kind [`SealingFault::Unavailable`] when it is under other keys,
    /// or a new [`RecordSealer::prepare`] may help.
    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError>;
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

    /// Append `record`, a record about an outage of `tenant`'s keys
    /// ([`KEY_STATE_TOOLS`]), to its chain, and return once it is durable.
    /// It needs no key. It may not use the checkpoint slack.
    ///
    /// # Errors
    ///
    /// As [`append_key_record`](Self::append_key_record).
    fn append_key_state(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError>;

    /// Append `record`, that every key of `tenant` was wrapped again ([`REWRAP_TOOL`]), to its
    /// chain, and return once it is durable. It needs no key. It may not use the checkpoint slack.
    /// The key it names has a record in the chain, and `record` says the same of it but for a
    /// KEK version that may be newer: the signer signs over no other. [`rewrap_record`] makes it.
    ///
    /// # Errors
    ///
    /// As [`append_key_record`](Self::append_key_record), and as
    /// [`key_records`](Self::key_records).
    fn append_rewrap(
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

    /// The records about outages of `tenant`'s keys ([`KEY_STATE_TOOLS`]) in its retained chain,
    /// oldest first, each checked against its own hash. They say when keys could be used, and
    /// vouch for no key.
    ///
    /// # Errors
    ///
    /// [`AuditError::Corrupt`] for a row that names such a tool and is no such record; a store
    /// fault.
    fn key_states(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError>;

    /// The records that `tenant`'s keys were wrapped again ([`REWRAP_TOOL`]) in its retained
    /// chain, oldest first, each checked against its own hash. They vouch for no key.
    ///
    /// # Errors
    ///
    /// As [`key_states`](Self::key_states).
    fn rewraps(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError>;
}

/// The tenant whose chain `chain` is.
fn tenant_of(chain: &ChainRef) -> TenantId {
    chain
        .tenant()
        .cloned()
        .unwrap_or_else(TenantId::default_tenant)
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

/// Refuse a record [`ChainKeyRecords::append_key_state`] does not take.
pub(crate) fn check_key_state(record: &DecisionRecord) -> Result<(), AuditError> {
    if is_key_state(record) {
        Ok(())
    } else {
        Err(AuditError::Storage(
            "the record is not one about an outage of the keys".into(),
        ))
    }
}

/// Whether `record` is a record about an outage of a tenant's keys, member for member.
fn is_key_state(record: &DecisionRecord) -> bool {
    clear_after_sealed(record) && KEY_STATE_TOOLS.contains(&record.tool.as_str())
}

/// The record that every key of `tenant` is wrapped with version `kek_version` of its KEK or a newer
/// one now ([`REWRAP_TOOL`]), by `subject`, for [`ChainKeyRecords::append_rewrap`]. It names the data
/// key that the chain in `log` says was made last, in the words of that key's own record: a KEK
/// that has another reference since (a key file that was moved) is named as it was then.
///
/// # Errors
///
/// As [`ChainKeyRecords::key_records`]; [`AuditError::Storage`] when the chain vouches for no data
/// key.
pub fn rewrap_record(
    log: &dyn ChainKeyRecords,
    tenant: &TenantId,
    kek_version: u32,
    subject: &str,
    id: Uuid,
    at: OffsetDateTime,
) -> Result<DecisionRecord, AuditError> {
    let records = log.key_records(tenant, DEK_CREATED_TOOL)?;
    let keys = records.into_iter().filter_map(|r| r.encryption);
    let newest = keys.max_by_key(|key| key.made_at).ok_or_else(|| {
        AuditError::Storage("the chain has no record of a data key to name in a rewrap".into())
    })?;
    let info = EncryptionInfo {
        kek_version,
        ..newest
    };
    Ok(key_record(REWRAP_TOOL, info, subject, id, at))
}

/// Refuse a record [`ChainKeyRecords::append_rewrap`] does not take for `tenant`'s chain in `log`.
/// What the signer would refuse is not written, since it would stop at that entry for good.
pub(crate) fn check_rewrap(
    log: &impl ChainKeyRecords,
    tenant: &TenantId,
    record: &DecisionRecord,
) -> Result<(), AuditError> {
    let refused = |why: &str| Err(AuditError::Storage(why.into()));
    let named = match &record.encryption {
        Some(named) if is_rewrap(record) => named,
        _ => return refused("the record is not one that the keys were wrapped again"),
    };
    let mut keys = Vec::new();
    for tool in KEY_RECORD_TOOLS {
        let records = log.key_records(tenant, tool)?;
        keys.extend(records.into_iter().filter_map(|r| r.encryption));
    }
    if !keys.iter().any(|key| key.key_id == named.key_id) {
        return refused("the record that the keys were wrapped again names a key with no record");
    }
    if !agrees_with_keys(REWRAP_TOOL, named, &keys) {
        return refused(
            "the record that the keys were wrapped again does not agree with its key's record",
        );
    }
    Ok(())
}

/// Whether `record` is a record that a tenant's keys were wrapped again, member for member.
fn is_rewrap(record: &DecisionRecord) -> bool {
    record.tool == REWRAP_TOOL && clear_after_sealed(record)
}

/// The records of `entries`, which must all be key records of `tenant`'s chain.
pub(crate) fn key_records_of(
    tenant: &TenantId,
    entries: Vec<AuditEntry>,
) -> Result<Vec<DecisionRecord>, AuditError> {
    clear_records_of(tenant, entries, is_key_record)
}

/// The records of `entries`, those of each of [`KEY_STATE_TOOLS`] in `tenant`'s chain, in the
/// chain's order.
pub(crate) fn key_states_of(
    tenant: &TenantId,
    mut entries: Vec<AuditEntry>,
) -> Result<Vec<DecisionRecord>, AuditError> {
    entries.sort_by_key(|e| e.seq);
    clear_records_of(tenant, entries, is_key_state)
}

/// The records of `entries`, those of [`REWRAP_TOOL`] in `tenant`'s chain, oldest first.
pub(crate) fn rewraps_of(
    tenant: &TenantId,
    entries: Vec<AuditEntry>,
) -> Result<Vec<DecisionRecord>, AuditError> {
    clear_records_of(tenant, entries, is_rewrap)
}

/// The records of `entries`, which must all be clear ones of `tenant`'s chain that `is` takes.
fn clear_records_of(
    tenant: &TenantId,
    entries: Vec<AuditEntry>,
    is: impl Fn(&DecisionRecord) -> bool,
) -> Result<Vec<DecisionRecord>, AuditError> {
    let chain = ChainRef::of(tenant);
    entries
        .into_iter()
        .map(|e| check_clear_entry(&chain, &e, &is).map(|()| e.record))
        .collect()
}

/// Refuse `e` unless it is in the clear, names `chain`'s tenant, holds a record that `is`
/// takes, and matches its own hash.
fn check_clear_entry(
    chain: &ChainRef,
    e: &AuditEntry,
    is: impl Fn(&DecisionRecord) -> bool,
) -> Result<(), AuditError> {
    let corrupt = |detail| AuditError::Corrupt { seq: e.seq, detail };
    let of_chain = e.record.tenant.as_deref() == chain.tenant().map(TenantId::as_str);
    if e.is_sealed() || !of_chain || !is(&e.record) {
        return Err(corrupt(format!(
            "the entry names the tool `{}` and is no key record",
            e.record.tool
        )));
    }
    if !e.hash_matches() {
        return Err(corrupt(
            "the key record does not match its entry hash".into(),
        ));
    }
    Ok(())
}

/// The key that `e` records as taken into use in `chain`: `e` is in the clear, names the
/// chain's tenant, is a key record member for member, and matches its own hash. Every reader
/// that takes a key's commitment from a chain asks this.
pub(crate) fn key_record_of<'e>(
    chain: &ChainRef,
    e: &'e AuditEntry,
) -> Result<&'e EncryptionInfo, AuditError> {
    check_clear_entry(chain, e, is_key_record)?;
    e.record
        .encryption
        .as_ref()
        .ok_or_else(|| AuditError::Corrupt {
            seq: e.seq,
            detail: "the key record names no key".into(),
        })
}

/// The records of one key in a chain do not say the same of it ([`agreed_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRecordsDisagree;

/// What `records`, all the records a chain has of one key, say of it; `None` for none. A chain
/// can hold the record of a key more than once, and then they are the same: a key whose
/// records differ in anything is used by nobody.
///
/// # Errors
///
/// [`KeyRecordsDisagree`].
pub fn agreed_key<T: std::borrow::Borrow<EncryptionInfo>>(
    records: impl IntoIterator<Item = T>,
) -> Result<Option<T>, KeyRecordsDisagree> {
    let mut records = records.into_iter();
    let Some(first) = records.next() else {
        return Ok(None);
    };
    match records.all(|r| r.borrow() == first.borrow()) {
        true => Ok(Some(first)),
        false => Err(KeyRecordsDisagree),
    }
}

/// Whether `record` says the same of its key as each of `others` that is of the same key: the
/// rule for the key records of one chain, by the key's id, whichever tools the records name.
/// The signer signs over no record that breaks it, the records about an outage included. An
/// offline verify that opens a log asks the same of the records of keys taken into use only.
pub(crate) fn key_record_agrees<'a>(
    record: &EncryptionInfo,
    others: impl IntoIterator<Item = &'a EncryptionInfo>,
) -> bool {
    let mut others = others.into_iter();
    others.all(|other| other.key_id != record.key_id || other == record)
}

/// Whether what `record`, a clear record with `tool`, says of its key agrees with `keys`, what the
/// records of the keys taken into use in its chain say: the signer's rule. A record that the keys
/// were wrapped again ([`REWRAP_TOOL`]) names a version of the KEK of its own, never an older one
/// than the key's record; in all else it is held to that record as every other is.
pub(crate) fn agrees_with_keys(
    tool: &str,
    record: &EncryptionInfo,
    keys: &[EncryptionInfo],
) -> bool {
    if tool != REWRAP_TOOL {
        return key_record_agrees(record, keys);
    }
    keys.iter().all(|key| {
        let as_wrapped = EncryptionInfo {
            kek_version: record.kek_version,
            ..key.clone()
        };
        key.key_id != record.key_id
            || (as_wrapped == *record && record.kek_version >= key.kek_version)
    })
}

/// Whether `record` is the record of a key taken into use, member for member.
pub(crate) fn is_key_record(record: &DecisionRecord) -> bool {
    KEY_RECORD_TOOLS.contains(&record.tool.as_str()) && clear_after_sealed(record)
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

/// How many records one log gave their header-only form, since it was opened: the denials and
/// the lease revocations it met while their keys could not be used. A write that is tried again
/// counts again. A clone is the same counts.
#[derive(Debug, Clone, Default)]
pub struct HeaderOnlyCounts(Arc<[AtomicU64; 2]>);

impl HeaderOnlyCounts {
    /// The denials.
    pub fn denials(&self) -> u64 {
        self.0[0].load(Ordering::Relaxed)
    }

    /// The lease revocations.
    pub fn revocations(&self) -> u64 {
        self.0[1].load(Ordering::Relaxed)
    }

    fn count(&self, form: &DecisionRecord) {
        let revocation = form.decision == Decision::Allow;
        self.0[usize::from(revocation)].fetch_add(1, Ordering::Relaxed);
    }
}

/// Where a store keeps the [`RecordSealing`] it was given.
#[derive(Default)]
pub(crate) struct SealingSlot {
    /// The records written with their header only.
    pub(crate) header_only: HeaderOnlyCounts,
    sealing: OnceLock<Arc<dyn RecordSealing>>,
    /// How far each chain was opened under it.
    marks: Arc<Marks>,
}

/// The opening of the sealed entries of one chain, for a thread of its own. It holds nothing of the
/// store: what it reads, it is given.
pub(crate) struct Opening {
    sealer: Arc<dyn RecordSealer>,
    marks: Arc<Marks>,
    signer: DetachedSigner,
    pub(crate) chain: ChainRef,
}

impl Opening {
    /// Run it up to `target`, `(seq, hash)`. It may block, as [`RecordSealer::open`].
    ///
    /// # Errors
    ///
    /// As [`open_through`].
    pub(crate) fn run<S: Reads>(
        &self,
        target: (u64, &str),
        reads: &mut S,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), NotOpened> {
        let open = |e: &RecordEnvelope| self.sealer.open(e);
        open_through(
            &open,
            &self.signer,
            &self.chain,
            &self.marks,
            target,
            reads,
            stop,
        )
    }
}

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
        self.sealing.set(sealing).map_err(|_| {
            AuditError::Storage("the audit log has been given its record sealing before".into())
        })
    }

    /// Whether one was given.
    pub(crate) fn is_set(&self) -> bool {
        self.sealing.get().is_some()
    }

    /// The sealer of `chain`, `None` for a chain written clear.
    pub(crate) fn sealer(&self, chain: &ChainRef) -> Option<Arc<dyn RecordSealer>> {
        self.sealing.get()?.tenant(&tenant_of(chain))
    }

    /// Whether [`Self::item`] asks for keys for `record`, and so may wait for a key service.
    pub(crate) fn needs_keys(&self, chain: &ChainRef, record: &DecisionRecord) -> bool {
        !stays_clear(record) && self.seals(chain)
    }

    /// Whether the records of `chain` are sealed as they are written.
    pub(crate) fn seals(&self, chain: &ChainRef) -> bool {
        self.sealer(chain).is_some()
    }

    /// The record of `entry`, an entry of `chain` ([`open_entry`]). It may block, as
    /// [`Self::ready`].
    ///
    /// # Errors
    ///
    /// As [`open_entry`].
    pub(crate) fn open(
        &self,
        chain: &ChainRef,
        entry: &AuditEntry,
    ) -> Result<DecisionRecord, AuditError> {
        open_entry(self.sealer(chain).as_deref(), chain, entry)
    }

    /// `entries`, entries of `chain`, opened for one answer ([`open_page`]). It may block, as
    /// [`Self::ready`].
    ///
    /// # Errors
    ///
    /// As [`open_page`].
    pub(crate) fn open_page(
        &self,
        chain: &ChainRef,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        open_page(self.sealer(chain).as_deref(), entries, until)
    }

    /// What the entries of `chain` whose record says `value` for `field` have stored there:
    /// `value`, and its tags when the chain is sealed. It may block, as [`Self::ready`].
    ///
    /// # Errors
    ///
    /// As [`RecordSealer::record_tags`].
    pub(crate) fn stored_as(
        &self,
        chain: &ChainRef,
        field: TagField,
        value: &str,
    ) -> Result<Vec<String>, AuditError> {
        let mut stored = vec![value.to_owned()];
        if let Some(sealer) = self.sealer(chain) {
            stored.extend(sealer.record_tags(field, value)?);
        }
        Ok(stored)
    }

    /// Who opens the sealed entries under a checkpoint of `chain`.
    pub(crate) fn sealed_run(&self, chain: &ChainRef) -> SealedRun {
        match self.sealer(chain) {
            Some(_) => SealedRun::Opened,
            None => SealedRun::Refuse,
        }
    }

    /// Open the sealed entries of `chain` up to `target`, `(seq, hash)`, before `signer` signs
    /// it ([`open_through`]); nothing to do for a chain written clear. It may block, as
    /// [`Self::ready`].
    ///
    /// # Errors
    ///
    /// As [`open_through`].
    pub(crate) fn open_through<S: Reads>(
        &self,
        signer: &DetachedSigner,
        chain: &ChainRef,
        target: (u64, &str),
        reads: &mut S,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), NotOpened> {
        match self.sealer(chain) {
            None if !self.is_set() || target.0 == 0 => Ok(()),
            // Asked for once more, in case the chain had one when the caller read it.
            None => {
                let seq = target.0;
                Ok(reads.read(|tx| match tx.entry(seq)? {
                    Some(entry) => refuse_unopened(tx, &entry, SealedRun::Refuse),
                    None => Err(AuditError::Corrupt {
                        seq,
                        detail: fault::MISSING.into(),
                    }),
                })?)
            }
            Some(sealer) => {
                let open = |e: &RecordEnvelope| sealer.open(e);
                open_through(&open, signer, chain, &self.marks, target, reads, stop)
            }
        }
    }

    /// [`Self::open_through`] with the keys that are in memory, with no call to a key service:
    /// `Some` with the opening when it needs another key, or when what is in memory does not open
    /// an entry. It got as far as it could then.
    ///
    /// # Errors
    ///
    /// As [`open_through`], but no fault of a key.
    pub(crate) fn open_from_memory<S: Reads>(
        &self,
        signer: &DetachedSigner,
        chain: &ChainRef,
        target: (u64, &str),
        reads: &mut S,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Opening>, NotOpened> {
        let Some(sealer) = self.sealer(chain) else {
            return self
                .open_through(signer, chain, target, reads, stop)
                .map(|()| None);
        };
        let of_a_key = std::cell::Cell::new(false);
        let opened = sealer.page(None).map_err(|e| {
            of_a_key.set(true);
            e.into()
        });
        let opened = opened.and_then(|page| {
            let open = |e: &RecordEnvelope| {
                let opened = page.open(e).and_then(|record| {
                    record.ok_or_else(|| AuditError::Sealing {
                        kind: SealingFault::Unavailable,
                        detail: "the key of a sealed audit entry is not in memory".into(),
                    })
                });
                of_a_key.set(opened.is_err());
                opened
            };
            open_through(&open, signer, chain, &self.marks, target, reads, stop)
        });
        match opened {
            Ok(()) => Ok(None),
            Err(e) if !of_a_key.get() => Err(e),
            Err(_) => Ok(Some(Opening {
                sealer,
                marks: self.marks.clone(),
                signer: signer.clone(),
                chain: chain.clone(),
            })),
        }
    }

    /// What is left to do before `chain` is pruned through `through` with `head`, `(seq, hash)`,
    /// as its head, read in the transaction of `tx`. `ready` is what the chain's records are
    /// stored with: what it cannot open from memory is for the caller to open with no
    /// transaction open ([`Self::open_through`]), and then to ask again.
    ///
    /// # Errors
    ///
    /// As [`open_through`]; [`AuditError::Corrupt`] for a row that is no key record.
    pub(crate) fn before_prune(
        &self,
        ready: &Ready,
        signer: &DetachedSigner,
        chain: &ChainRef,
        through: u64,
        head: (u64, &str),
        tx: &mut dyn OpenTx,
    ) -> Result<BeforePrune, NotOpened> {
        // A store of a format before sealed records holds no key records either.
        if !ready.seals() && tx.min_reader_version()? < RECORD_FORMAT_SEALED {
            return Ok(BeforePrune::Nothing);
        }
        let keys = keys_only_through(tx, chain, through)?;
        if !keys.is_empty() {
            return Ok(BeforePrune::Restate(keys));
        }
        let ready = match &ready.0 {
            Keys::Clear => return Ok(BeforePrune::Nothing),
            Keys::Got(ready) => ready,
            Keys::Without(e) => return Err(copy_error(e).into()),
        };
        if !self.marks.near(chain, head.0) {
            return Ok(BeforePrune::Open);
        }
        let open = |e: &RecordEnvelope| ready.open(e);
        let reads = &mut Within(tx);
        match open_through(&open, signer, chain, &self.marks, head, reads, &|| false) {
            Ok(()) => Ok(BeforePrune::Nothing),
            Err(NotOpened::Failed(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            })) => Ok(BeforePrune::Open),
            Err(e) => Err(e),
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
            .map_or(Ok(Ready::default()), |s| self.prepared(&*s))
    }

    /// As [`Self::ready`], for a write whose effect must not wait for a key: a failure to get
    /// the keys ready, whatever it is, is no error yet, but one of each record that needs them
    /// ([`Ready::item`]).
    #[cfg(feature = "postgres")]
    pub(crate) fn ready_or_without(&self, chain: &ChainRef) -> Ready {
        self.ready(chain)
            .unwrap_or_else(|e| Ready(Keys::Without(Arc::new(e)), self.header_only.clone()))
    }

    /// `record` as `chain` stores it: sealed or not, and its header only while the keys cannot be
    /// used. It may block, as [`Self::ready`].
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
        let ready = match self.prepared(&*sealer) {
            Ok(ready) => ready,
            Err(e) => return header_only(&record, e, &self.header_only),
        };
        match ready.seal(&record) {
            // The keys were dropped, or the data key made its last encryption, since they were
            // got ready: once more.
            Err(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            }) => match self.prepared(&*sealer) {
                Ok(ready) => ready.last_item(record),
                Err(e) => header_only(&record, e, &self.header_only),
            },
            Err(e) => Err(e),
            Ok(None) => Ok(record.into()),
            Ok(Some(envelope)) => Item::sealed(record, envelope),
        }
    }

    fn prepared(&self, sealer: &dyn RecordSealer) -> Result<Ready, AuditError> {
        sealer
            .prepare()
            .map(|ready| Ready(Keys::Got(ready), self.header_only.clone()))
            .map_err(of_key_record)
    }
}

/// The record of `entry`, an entry of `chain`: its own when it is in the clear, what `sealer`
/// opens when it is sealed. A clear entry needs no sealer and asks it nothing.
///
/// # Errors
///
/// As [`RecordSealer::open`]; [`AuditError::Sealing`] of kind [`SealingFault::Refused`] for a
/// sealed entry with no sealer.
pub(crate) fn open_entry(
    sealer: Option<&dyn RecordSealer>,
    chain: &ChainRef,
    entry: &AuditEntry,
) -> Result<DecisionRecord, AuditError> {
    match (entry.envelope(), sealer) {
        (None, _) => Ok(entry.record.clone()),
        (Some(envelope), Some(sealer)) => sealer.open(envelope),
        (Some(_), None) => Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            detail: format!(
                "the entry at seq {} is sealed, and this log has no keys for {}",
                entry.seq,
                chain.describe()
            ),
        }),
    }
}

/// Each of `entries`, entries of `chain`, opened with `sealer` for one answer. Clear entries need
/// no sealer and ask it nothing. An entry whose hash does not fit what it holds is not opened: it
/// was changed, or is not where it was written. A key that kept one entry shut is not asked for
/// again.
///
/// # Errors
///
/// A store fault or [`AuditError::Corrupt`] while a key's row, or its record in the chain, is
/// read.
pub(crate) fn open_page(
    sealer: Option<&dyn RecordSealer>,
    entries: &[AuditEntry],
    until: Option<Instant>,
) -> Result<Vec<PageEntry>, AuditError> {
    let mut opener = None;
    // What became of the entries under a data key and an index key, one of which failed.
    let mut shut: HashMap<(&str, &str), Option<SealingFault>> = HashMap::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(envelope) = entry.envelope() else {
            out.push(PageEntry::Clear);
            continue;
        };
        let (Some(sealer), true) = (sealer, entry.hash_matches()) else {
            out.push(PageEntry::NotOpened(SealingFault::Refused));
            continue;
        };
        let header = envelope.header();
        let keys = (header.dek.as_str(), header.ix.as_str());
        if let Some(fault) = shut.get(&keys) {
            out.push(fault.map_or(PageEntry::NotAsked, PageEntry::NotOpened));
            continue;
        }
        let opener = match &opener {
            Some(opener) => opener,
            None => opener.insert(sealer.page(until)?),
        };
        out.push(match opener.open(envelope) {
            Ok(Some(record)) => PageEntry::Opened(Box::new(record)),
            Ok(None) => {
                shut.insert(keys, None);
                PageEntry::NotAsked
            }
            Err(AuditError::Sealing { kind, detail }) => {
                tracing::debug!(seq = entry.seq, %kind, %detail, "a sealed entry is not opened");
                // `Refused` can be about the envelope alone.
                if kind != SealingFault::Refused {
                    shut.insert(keys, Some(kind));
                }
                PageEntry::NotOpened(kind)
            }
            Err(e) => return Err(e),
        });
    }
    Ok(out)
}

/// `e`, met while the record of a key was appended before the caller's own record, which was
/// not: never [`AuditError::OutcomeUnknown`].
fn of_key_record(e: AuditError) -> AuditError {
    match e {
        AuditError::OutcomeUnknown { .. } => AuditError::Storage(
            "it is not known whether the record of a key of the audit log was written; this \
             record was not"
                .into(),
        ),
        e => e,
    }
}

/// What [`SealingSlot::before_prune`] leaves to do. Each is done with no transaction open and no
/// lock held, and then the chain is read again.
pub(crate) enum BeforePrune {
    /// The prune can be signed.
    Nothing,
    /// Append these key records ([`restate`]): the prune takes the last record of each key.
    Restate(Vec<DecisionRecord>),
    /// Open the sealed entries up to the head.
    Open,
}

/// How often a prune reads the chain again after what [`BeforePrune`] told it to do. Records
/// appended meanwhile are opened from memory, so once is enough but for a key changed at that
/// moment.
pub(crate) const PRUNE_ATTEMPTS: usize = 8;

/// The error of a prune that is still not ready after [`PRUNE_ATTEMPTS`].
pub(crate) fn prune_not_started() -> AuditError {
    AuditError::Storage(
        "the keys of the log changed each time the prune was made ready; nothing was pruned, try \
         again"
            .into(),
    )
}

/// The records to append before the entries of `chain` through `through` go: one for each key
/// whose every record is among them, the same but for its id and its time. What a key sealed may
/// outlive its record, and the chain is what vouches for the key. That the records of one key
/// agree is checked as each is signed over (`opening.rs`).
///
/// # Errors
///
/// [`AuditError::Corrupt`] for a row that is no key record; a store fault.
fn keys_only_through(
    tx: &mut dyn OpenTx,
    chain: &ChainRef,
    through: u64,
) -> Result<Vec<DecisionRecord>, AuditError> {
    let mut again = Vec::new();
    for tool in KEY_RECORD_TOOLS {
        let entries = tx.key_entries(tool)?;
        let go = entries.partition_point(|e| e.seq <= through);
        let records = key_records_of(&tenant_of(chain), entries)?;
        let mut seen = BTreeSet::new();
        // The newest first: a key met among those that go has no other record then.
        for (i, record) in records.into_iter().enumerate().rev() {
            let Some(info) = record.encryption else {
                continue;
            };
            if seen.insert(info.key_id.clone()) && i < go {
                let (id, now) = (Uuid::new_v4(), OffsetDateTime::now_utc());
                again.push(key_record(tool, info, &record.originating_subject, id, now));
            }
        }
    }
    Ok(again)
}

/// Append `records`, those of [`BeforePrune::Restate`], to the chain of `log` they are of.
///
/// # Errors
///
/// As [`ChainKeyRecords::append_key_record`], and never [`AuditError::OutcomeUnknown`]: the
/// prune was not made.
pub(crate) fn restate(
    log: &dyn ChainKeyRecords,
    chain: &ChainRef,
    records: Vec<DecisionRecord>,
) -> Result<(), AuditError> {
    let tenant = tenant_of(chain);
    for record in records {
        log.append_key_record(&tenant, record)
            .map_err(of_key_record)?;
    }
    Ok(())
}

/// What the records of one chain are stored with, ready to use under a lock or in a
/// transaction ([`SealingSlot::ready`]), and where the log counts the records that get their
/// header only. `Default`: in the clear.
#[derive(Clone, Default)]
pub(crate) struct Ready(Keys, HeaderOnlyCounts);

#[derive(Clone, Default)]
enum Keys {
    /// The chain is written clear.
    #[default]
    Clear,
    /// The chain is sealed with these.
    Got(Arc<dyn ReadyRecordSealer>),
    /// The chain is sealed and its keys were not got ready, for this reason
    /// ([`SealingSlot::ready_or_without`]).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    Without(Arc<AuditError>),
}

impl fmt::Debug for Ready {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Keys::Clear => "Ready(Clear)",
            Keys::Got(_) => "Ready(Got)",
            Keys::Without(_) => "Ready(Without)",
        })
    }
}

impl Ready {
    /// The keys of a sealed chain that were not got ready for the reason `e`.
    #[cfg(test)]
    fn without(e: Arc<AuditError>) -> Self {
        Self(Keys::Without(e), HeaderOnlyCounts::default())
    }

    /// Who opens the sealed entries under a checkpoint of the chain these keys are for.
    pub(crate) fn sealed_run(&self) -> SealedRun {
        if self.seals() {
            SealedRun::Opened
        } else {
            SealedRun::Refuse
        }
    }

    /// Whether the chain's records are sealed.
    pub(crate) fn seals(&self) -> bool {
        !matches!(self.0, Keys::Clear)
    }

    fn seal(&self, record: &DecisionRecord) -> Result<Option<RecordEnvelope>, AuditError> {
        match &self.0 {
            Keys::Clear => Ok(None),
            _ if stays_clear(record) => Ok(None),
            Keys::Got(ready) => ready.seal(record).map(Some),
            Keys::Without(e) => Err(copy_error(e)),
        }
    }

    /// `record` as its chain stores it, from memory. While the keys cannot be used
    /// ([`AuditError::is_key_unusable`]) a denial or a lease revocation is stored with its header
    /// only.
    ///
    /// # Errors
    ///
    /// The error the keys were not got ready for. [`AuditError::Sealing`] when the record cannot
    /// be sealed with keys that were: other keys may do then, so a record that has a header-only
    /// form is not given it here.
    pub(crate) fn item(&self, record: DecisionRecord) -> Result<Item, AuditError> {
        match self.seal(&record) {
            Ok(None) => Ok(record.into()),
            Ok(Some(envelope)) => Item::sealed(record, envelope),
            Err(e) if matches!(self.0, Keys::Without(_)) => header_only(&record, e, &self.1),
            Err(e) => Err(e),
        }
    }

    /// [`item`](Self::item) when no other keys are asked for after these: a record with a
    /// header-only form takes it too when they were dropped since they were got ready.
    ///
    /// # Errors
    ///
    /// As [`item`](Self::item), for a record with no such form.
    pub(crate) fn last_item(&self, record: DecisionRecord) -> Result<Item, AuditError> {
        match self.seal(&record) {
            Ok(None) => Ok(record.into()),
            Ok(Some(envelope)) => Item::sealed(record, envelope),
            Err(e) => header_only(&record, e, &self.1),
        }
    }
}

/// The header-only form of `record`, which could not be sealed for the reason `e`. `e` for a
/// record that has none, and for any other failure than that of a key that cannot be used
/// ([`AuditError::is_key_unusable`]): nothing is written then.
fn header_only(
    record: &DecisionRecord,
    e: AuditError,
    counts: &HeaderOnlyCounts,
) -> Result<Item, AuditError> {
    let Some(form) = header_only_form(record).filter(|_| e.is_key_unusable()) else {
        return Err(e);
    };
    tracing::warn!(
        record = %record.id,
        kind = record.kind.as_str(),
        chain = record.tenant.as_deref().unwrap_or(DEFAULT_TENANT),
        error = %e,
        "attenuo-audit: a record is written with its header only: the keys it is sealed with \
         cannot be used"
    );
    counts.count(&form);
    Ok(form.into())
}

#[cfg(test)]
pub(crate) mod tests {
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

    /// Which records have a form that needs no key, and what it holds: a denial but of an
    /// approval's own records, and an operator's lease revocation. A chain takes that form in the
    /// clear, and it has nothing of the record but its header.
    #[test]
    fn a_denial_and_a_lease_revocation_have_a_header_only_form() {
        let at = datetime!(2026-12-10 09:00:00 UTC);
        let full = |kind: RecordKind, decision: Decision| {
            let id = Uuid::from_u128(7);
            let mut r = header_only_denial(kind, Some("run".into()), Vec::new(), id, at);
            r.decision = decision;
            r.reason = "policy_deny".into();
            r.originating_subject = "urn:attenuo:admin:ops".into();
            r.leases = vec![attenuo_core::LeaseId::new("lease-1")];
            r.server = "github".into();
            r.tool = "delete_repo".into();
            r.arguments_digest = "ab".repeat(32);
            r.session_id = Some("s".into());
            r.tenant = Some("acme".into());
            r
        };
        for kind in RecordKind::ALL {
            for decision in [Decision::Allow, Decision::Deny] {
                let record = full(kind, decision.clone());
                let form = header_only_form(&record);
                let approval = matches!(
                    kind,
                    RecordKind::ApprovalRequest | RecordKind::ApprovalGrant
                );
                let has_one = match decision {
                    Decision::Deny => !approval,
                    Decision::Allow => kind == RecordKind::LeaseRevoke,
                };
                assert_eq!(form.is_some(), has_one, "{kind:?} {decision:?}");
                let Some(form) = form else { continue };
                assert!(stays_clear(&form), "{form:?}");
                assert_eq!((form.id, form.at, form.kind), (record.id, record.at, kind));
                assert_eq!(form.decision, record.decision);
                assert_eq!(
                    (&form.leases, &form.tenant),
                    (&record.leases, &record.tenant)
                );
                assert_eq!(
                    (&*form.arguments_digest, form.session_id.as_ref()),
                    ("", None)
                );
                let json = crate::canonical_record_json(&form);
                assert!(!json.contains("delete_repo") && !json.contains("policy_deny"));
                assert!(!json.contains("github"), "{json}");
            }
        }
        // The user's own name for itself stays out of the clear.
        let mut by_user = full(RecordKind::LeaseRevoke, Decision::Allow);
        by_user.originating_subject = "user:alice".into();
        assert_eq!(header_only_form(&by_user), None);
    }

    /// Without keys a record that has a header-only form is stored in it, a record that stays
    /// clear as it is, and any other fails with the error the keys failed with.
    #[test]
    fn without_keys_only_records_that_need_none_are_stored() {
        let at = datetime!(2026-12-10 09:00:00 UTC);
        let clear = header_only_denial(RecordKind::Decision, None, vec![], Uuid::nil(), at);
        let mut denied = clear.clone();
        denied.reason = "policy_deny".into();
        let mut allowed = denied.clone();
        allowed.decision = Decision::Allow;
        let faults = [
            SealingFault::Unavailable,
            SealingFault::Withdrawn,
            SealingFault::KeyRefused,
        ];
        for kind in faults {
            let detail = "the key".to_owned();
            let ready = Ready::without(Arc::new(AuditError::Sealing { kind, detail }));
            for record in [&clear, &denied] {
                assert_eq!(ready.item(record.clone()).unwrap().record, clear);
                assert_eq!(ready.last_item(record.clone()).unwrap().record, clear);
            }
            assert_eq!((ready.1.denials(), ready.1.revocations()), (2, 0));
            let mut revoked = header_only_revocation("urn:attenuo:admin", vec![], Uuid::nil(), at);
            revoked.session_id = Some("s".into());
            ready.item(revoked).unwrap();
            assert_eq!((ready.1.denials(), ready.1.revocations()), (2, 1));
            for e in [
                ready.item(allowed.clone()),
                ready.last_item(allowed.clone()),
            ] {
                let e = e.err().unwrap();
                assert!(
                    matches!(&e, AuditError::Sealing { kind: k, .. } if *k == kind),
                    "{e}"
                );
            }
        }
        // Any other failure is given back as it is, also for a record that has such a form: the
        // module's text.
        let refused = AuditError::Sealing {
            kind: SealingFault::Refused,
            detail: "the commitment".into(),
        };
        let others = [
            refused,
            AuditError::Storage("no answer".into()),
            AuditError::Overloaded("busy"),
        ];
        for e in others {
            let text = e.to_string();
            let ready = Ready::without(Arc::new(e));
            assert_eq!(ready.item(clear.clone()).unwrap().record, clear);
            for e in [ready.item(denied.clone()), ready.last_item(denied.clone())] {
                assert_eq!(e.err().unwrap().to_string(), text);
            }
            assert_eq!(ready.1.denials(), 0, "nothing was written");
        }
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

    /// The sealing of the default chain with no store behind it, and its sealer.
    #[cfg(feature = "testing")]
    pub(crate) fn in_memory() -> (Arc<testing::TestRecordSealer>, SealingSlot) {
        let tenant = TenantId::default_tenant();
        let log: std::sync::Weak<dyn ChainKeyRecords> =
            std::sync::Weak::<crate::SqliteAudit>::new();
        let rows = crate::MemoryLeaseStore::default();
        let sealing = testing::TestRecordSealing::new(std::slice::from_ref(&tenant), &rows, log);
        let sealer = sealing.sealer(&tenant).clone();
        sealer
            .skip_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let slot = SealingSlot::default();
        slot.set(sealing).unwrap();
        (sealer, slot)
    }

    /// Append a sealed entry to `held`: its seq and hash.
    #[cfg(feature = "testing")]
    pub(crate) fn append_sealed(
        held: &mut crate::chain_engine::memory::MemoryChain,
        ready: &Ready,
    ) -> (u64, String) {
        let at = datetime!(2026-12-10 09:00:00 UTC);
        let mut r = header_only_denial(RecordKind::Decision, None, Vec::new(), Uuid::new_v4(), at);
        r.session_id = Some("s".into());
        let envelope = ready.seal(&r).unwrap().unwrap();
        let prev = held.entries.values().next_back().map(|(e, _)| e.clone());
        let chain = ChainRef::default_chain();
        let e = AuditEntry::next_sealed_in(&chain, prev.as_ref(), envelope).unwrap();
        held.entries.insert(e.seq, (e.clone(), e.stored_json()));
        (e.seq, e.entry_hash)
    }

    /// Where a run starts, the clear entries say whether a sealed one came before them, however
    /// many of them there are: those that may follow a sealed one leave it open.
    #[cfg(feature = "testing")]
    #[test]
    fn a_start_finds_the_sealed_entry_behind_clear_ones() {
        use crate::chain_engine::memory::MemoryChain;
        use crate::opening::tests::{append_clear, sealed_by_head};
        let (_, slot) = in_memory();
        let ready = slot.ready(&ChainRef::default_chain()).unwrap();
        let mut held = MemoryChain::default();
        assert!(!sealed_by_head(&mut held));
        append_clear(&mut held, 300, false);
        assert!(!sealed_by_head(&mut held), "to the start of the chain");
        append_sealed(&mut held, &ready);
        assert!(sealed_by_head(&mut held));
        append_clear(&mut held, 300, false);
        assert!(sealed_by_head(&mut held), "over a page");
        let kept = held.entries.split_off(&302);
        let all = std::mem::replace(&mut held.entries, kept);
        assert!(!sealed_by_head(&mut held), "pruned");
        held.entries.extend(all);
        // A changed entry on the way, one that would end the look back, and a missing one do not
        // hide what is behind them.
        let sound = held.entries[&400].clone();
        held.entries.get_mut(&400).unwrap().0.record.session_id = Some("s".into());
        assert!(sealed_by_head(&mut held), "changed");
        held.entries.remove(&400);
        assert!(sealed_by_head(&mut held), "missing");
        held.entries.insert(400, sound);
        append_clear(&mut held, 1, true);
        assert!(!sealed_by_head(&mut held), "none can be behind this one");
    }

    /// Under the lock a prune opens a few entries from memory. It goes back to open with no lock
    /// held when there are more, and when the keys got ready do not open one.
    #[cfg(feature = "testing")]
    #[test]
    fn a_prune_goes_back_for_what_it_cannot_open_from_memory() {
        use crate::chain_engine::memory::MemoryChain;
        let (sealer, slot) = in_memory();
        let chain = ChainRef::default_chain();
        let ready = slot.ready(&chain).unwrap();
        let signer = crate::opening::tests::signer();

        let mut held = MemoryChain::default();
        let append = |held: &mut MemoryChain| append_sealed(held, &ready);
        let left = |held: &mut MemoryChain, head: &(u64, String)| {
            let head = (head.0, head.1.as_str());
            slot.before_prune(&ready, &signer, &chain, 1, head, held)
                .unwrap()
        };
        let first = append(&mut held);
        assert!(matches!(left(&mut held, &first), BeforePrune::Open));
        assert_eq!(sealer.opened(), 0);
        slot.open_through(
            &signer,
            &chain,
            (first.0, &first.1),
            &mut Within(&mut held),
            &|| false,
        )
        .unwrap();
        assert!(matches!(left(&mut held, &first), BeforePrune::Nothing));
        let next = append(&mut held);
        sealer.fail_open(testing::unavailable());
        assert!(matches!(left(&mut held, &next), BeforePrune::Open));
        assert!(matches!(left(&mut held, &next), BeforePrune::Nothing));
        assert_eq!(sealer.opened(), 3);
    }
}
