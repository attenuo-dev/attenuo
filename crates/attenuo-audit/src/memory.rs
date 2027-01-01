//! In-memory audit sink, for tests and single-process deployments.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Instant;

use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, TenantId};
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::chains::{issuance_of, own_entries, stamped, tenant_chain, AuditChainsIn};
use crate::checkpoint::{
    verify_with_checkpoints_in, Checkpoint, CheckpointKeys, SignedVerifyReport, Start,
};
use crate::error::AuditError;
use crate::log::{
    check_format_gate, verify_entries, verify_entries_in, AuditEntry, AuditSink, VerifyReport,
};
use crate::pending::ChainOptions;
use crate::query::{EntryFilter, Order};
use crate::record_seal::PageEntry;

/// The `min_reader_version` of every memory log: it is never raised, so tenancy is never on
/// for one and a record of a later format is never taken.
const MEMORY_MIN_READER_VERSION: u32 = attenuo_core::RECORD_FORMAT_FIRST;

/// A `Mutex<Vec<AuditEntry>>`. Appends are serialized by the lock, so the chain never forks.
/// The chains of tenants other than the default ([`AuditChainsIn`]) are kept apart, one
/// `Vec` per tenant, with no bound and no checkpoints: as for its own chain, nothing signs
/// them.
#[derive(Debug, Default)]
pub struct MemoryAudit {
    entries: Mutex<Vec<AuditEntry>>,
    tenants: Mutex<BTreeMap<TenantId, Vec<AuditEntry>>>,
    /// The keys each tenant's chain was given (plan PR 7): kept and answered, though the
    /// memory log signs nothing.
    keys: crate::chain_keys::ChainKeys<crate::CheckpointTrust>,
    /// Each tenant's share of the writer (`crate::chain_share`), held as on every store.
    shares: crate::chain_share::ChainShares,
    /// `tenant_names` ([`crate::names`]), in memory.
    names: Mutex<BTreeMap<TenantId, crate::names::TenantName>>,
    /// `key_history` ([`crate::key_history`]), in memory.
    history: crate::key_history::MemoryKeyHistory,
    /// The key of the tenants' files, made when it is first asked for.
    file_key: Mutex<Option<crate::TenantFileKey>>,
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

impl crate::KeyHistoryIn for MemoryAudit {
    fn key_history(&self, tenant: &TenantId) -> Result<Vec<crate::KeyHistoryRow>, AuditError> {
        self.history.read(tenant)
    }

    fn add_key_history(
        &self,
        tenant: &TenantId,
        rows: &[crate::KeyHistoryRow],
    ) -> Result<(), AuditError> {
        self.history.add(tenant, rows)
    }

    /// Nothing signs the memory log: no key is named.
    fn log_names_signer(&self, _tenant: &TenantId, _kid: &str) -> Result<bool, AuditError> {
        Ok(false)
    }
}

impl AuditSink for MemoryAudit {
    /// The memory log's readers read the first record format only: a record of a later one is
    /// refused ([`check_format_gate`]), as a store at `min_reader_version` 1 refuses it.
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        check_format_gate(&record, MEMORY_MIN_READER_VERSION)?;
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

/// The memory store keeps no marker and no tenant chain table: it is never enabled for
/// tenancy, and the marker cannot be written.
impl crate::AuditTenancy for MemoryAudit {
    fn tenancy_facts(&self) -> Result<crate::TenancyFacts, AuditError> {
        Ok(crate::TenancyFacts::default())
    }

    fn tenant_file_key(&self) -> Result<crate::TenantFileKey, AuditError> {
        use aws_lc_rs::rand::SecureRandom;
        let mut key = self.file_key.lock()?;
        if let Some(key) = &*key {
            return Ok(key.clone());
        }
        let mut random = zeroize::Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut *random)
            .map_err(|_| AuditError::Storage("could not make the key of the files".into()))?;
        Ok(key.insert(crate::TenantFileKey::derive(&random)?).clone())
    }

    /// The memory store holds no imported chain: no rows.
    fn import_rows(
        &self,
        tenant: &TenantId,
        _first_own: u64,
        _twin: uuid::Uuid,
        _trust: Option<&crate::CheckpointTrust>,
    ) -> Result<crate::ImportRows, AuditError> {
        tenant_chain(tenant)?;
        Ok(crate::ImportRows::default())
    }

    fn pruned_through_under(
        &self,
        tenant: &TenantId,
        _trust: &crate::CheckpointTrust,
    ) -> Result<Option<u64>, AuditError> {
        tenant_chain(tenant)?;
        Ok(None)
    }

    fn enable_mark(
        &self,
        _marker: &crate::TenancyMarker,
    ) -> Result<crate::TenancyMarker, AuditError> {
        Err(AuditError::ChainNotServed(
            "the memory store keeps no tenancy marker".into(),
        ))
    }

    fn tenant_names(&self) -> Result<Vec<crate::names::TenantName>, AuditError> {
        Ok(self.names.lock()?.values().cloned().collect())
    }

    fn tenant_names_serve(
        &self,
        names: &[TenantId],
        now: time::OffsetDateTime,
    ) -> Result<Vec<TenantId>, AuditError> {
        for n in names {
            crate::names::check_name(n)?;
        }
        let mut rows = self.names.lock()?;
        let mut inserted = Vec::new();
        for n in names {
            if !rows.contains_key(n) {
                rows.insert(
                    n.clone(),
                    crate::names::TenantName {
                        tenant: n.clone(),
                        state: crate::names::NameState::Served,
                        changed_at: now,
                        record_id: None,
                    },
                );
                inserted.push(n.clone());
            }
        }
        Ok(inserted)
    }

    fn tenant_name_retire(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.name_move(tenant, crate::names::NameState::Retired, record_id, now)
    }

    fn tenant_name_reuse(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.name_move(tenant, crate::names::NameState::Served, record_id, now)
    }

    /// The memory store holds no lease-store table and no export cursor of a tenant: only
    /// the chain counts.
    fn tenant_name_counts(
        &self,
        tenant: &TenantId,
        _now: time::OffsetDateTime,
    ) -> Result<crate::names::NameCounts, AuditError> {
        crate::names::check_name(tenant)?;
        let chain = self.tenants.lock()?;
        let entries = chain.get(tenant).map_or(&[][..], Vec::as_slice);
        Ok(crate::names::NameCounts {
            head_seq: entries.last().map_or(0, |e| e.seq),
            entries: u64::try_from(entries.len()).unwrap_or(u64::MAX),
            ..crate::names::NameCounts::default()
        })
    }

    /// The memory store signs no checkpoint.
    fn tenant_chain_signed(
        &self,
        tenant: &TenantId,
    ) -> Result<crate::names::ChainSigned, AuditError> {
        crate::names::check_name(tenant)?;
        let chains = self.tenants.lock()?;
        let head = chains.get(tenant).and_then(|c| c.last());
        Ok(crate::names::ChainSigned {
            head_seq: head.map_or(0, |e| e.seq),
            signed_through: None,
        })
    }
}

impl MemoryAudit {
    /// Move `tenant`'s name to `to` from the other state.
    fn name_move(
        &self,
        tenant: &TenantId,
        to: crate::names::NameState,
        record_id: &str,
        now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        use crate::names::NameState;
        crate::names::check_name(tenant)?;
        let mut rows = self.names.lock()?;
        let found = rows.get(tenant).map(|r| r.state);
        let from = match to {
            NameState::Retired => NameState::Served,
            NameState::Served => NameState::Retired,
        };
        if found != Some(from) {
            return Err(match to {
                NameState::Retired => crate::names::not_served(tenant, found),
                NameState::Served => crate::names::not_retired(tenant, found),
            });
        }
        if let Some(row) = rows.get_mut(tenant) {
            row.state = to;
            row.changed_at = now;
            row.record_id = Some(record_id.to_owned());
        }
        Ok(())
    }
}

impl AuditChainsIn for MemoryAudit {
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        check_format_gate(&record, MEMORY_MIN_READER_VERSION)?;
        let record = stamped(&chain, record)?;
        let _share = self.shares.hold(&chain, opts.slack)?;
        let mut tenants = self.tenants.lock()?;
        let entries = tenants.entry(tenant.clone()).or_default();
        let entry = AuditEntry::next_in(&chain, entries.last(), record);
        entries.push(entry.clone());
        Ok(entry)
    }

    fn chain_shares(&self) -> &crate::chain_share::ChainShares {
        &self.shares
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

    /// No checkpoint is ever owed: the memory log signs none, on any chain.
    fn chain_checkpoint_if_new(
        &self,
        tenant: &TenantId,
        _now: OffsetDateTime,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        Ok(None)
    }

    fn chain_settle_checkpoints(&self, tenant: &TenantId) -> Result<(), AuditError> {
        tenant_chain(tenant)?;
        Ok(())
    }

    fn chain_checkpoints_before(
        &self,
        tenant: &TenantId,
        _before: u64,
        _limit: usize,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        Ok(Vec::new())
    }

    fn chain_checkpoint_covering(
        &self,
        tenant: &TenantId,
        _seq: u64,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        Ok(None)
    }

    fn chain_signing_kids(&self, tenant: &TenantId) -> Result<BTreeSet<String>, AuditError> {
        tenant_chain(tenant)?;
        Ok(BTreeSet::new())
    }

    /// No checkpoint is ever owed, as for one chain.
    fn chains_checkpoint_if_new(&self, _now: OffsetDateTime) -> Result<usize, AuditError> {
        Ok(0)
    }

    /// Nothing is asked: the memory store signs no checkpoint.
    fn chains_checkpoint_heads(
        &self,
        tenants: &[TenantId],
        _now: OffsetDateTime,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        tenants.iter().try_for_each(|t| tenant_chain(t).map(drop))?;
        Ok(tenants.iter().map(|_| Ok(())).collect())
    }

    /// Nothing: the memory store keeps no checkpoint and no anchor.
    fn chains_owed(
        &self,
        tenants: &[TenantId],
        _store_keys: &CheckpointKeys,
    ) -> Result<Vec<Result<crate::ChainOwed, AuditError>>, AuditError> {
        Ok(tenants
            .iter()
            .map(|_| Ok(crate::ChainOwed::default()))
            .collect())
    }

    /// The memory store keeps no signed log on any chain: nothing to prune.
    fn chain_retention<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditRetention + 'a>, AuditError> {
        tenant_chain(tenant)?;
        Err(crate::chains::not_served(tenant, "audit retention"))
    }

    fn chain_export_cursors<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditExportCursors + 'a>, AuditError> {
        tenant_chain(tenant)?;
        Err(crate::chains::not_served(tenant, "audit export"))
    }

    fn chain_set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError> {
        tenant_chain(tenant)?;
        let _changing = self.keys.changing();
        if let Some(s) = &signer {
            self.chain_check_kids(tenant, &[s.kid()])?;
            // The memory store holds no imported chain: only a source's key it trusts counts.
            let trust = self
                .keys
                .given_trust(tenant)
                .map(|t| (*t).clone())
                .unwrap_or_default();
            crate::chains::refuse_source_key_promoted(
                tenant,
                &std::collections::BTreeSet::new(),
                &trust,
                Some(&s.kid()),
            )?;
        }
        Ok(self.keys.set_signer_plain(tenant, signer))
    }

    /// The chain's own key: the memory log has no signer of its own.
    fn chain_signer_kid(&self, tenant: &TenantId) -> Option<String> {
        self.keys.own_kid(tenant)
    }

    fn chain_apply_trust(
        &self,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError> {
        if tenant.is_default() {
            return Ok(());
        }
        let _changing = self.keys.changing();
        let kids: Vec<String> = plan.kids().map(str::to_owned).collect();
        self.chain_check_kids(tenant, &kids)?;
        crate::chains::refuse_source_key_promoted(
            tenant,
            &std::collections::BTreeSet::new(),
            &plan,
            self.keys.own_kid(tenant).as_deref(),
        )?;
        self.keys.put_trust(tenant, plan);
        Ok(())
    }

    fn chains_give_keys(&self, chains: Vec<crate::GiveKeys>) -> Vec<Result<(), AuditError>> {
        crate::chains::give_each(
            chains,
            |t| self.chain_signer_kid(t),
            |t, signer| self.chain_set_signer(t, signer).map(drop),
            |t, trust| self.chain_apply_trust(t, trust),
        )
    }

    fn chain_trust(&self, tenant: &TenantId) -> crate::CheckpointTrust {
        (*self.keys.trust_of(
            tenant,
            &std::sync::Arc::new(crate::CheckpointTrust::default()),
        ))
        .clone()
    }

    fn chain_kids(&self) -> std::collections::BTreeSet<String> {
        self.keys
            .kids_by_chain(|t| self.chain_trust(t).kids().map(str::to_owned).collect())
            .into_values()
            .flatten()
            .collect()
    }

    /// The memory log has no chain of its own that signs or trusts a key: only the tenants'
    /// chains are checked against each other.
    fn chain_check_kids(&self, tenant: &TenantId, kids: &[String]) -> Result<(), AuditError> {
        if !self.keys.own_required() {
            return Ok(());
        }
        let holders = self.keys.holders(Clone::clone);
        holders.check_kids(tenant, kids, &std::collections::BTreeSet::new(), true)
    }

    fn chains_own_keys_required(&self) -> bool {
        self.keys.own_required()
    }

    fn chains_require_own_keys(&self) {
        self.keys.require_own();
    }

    /// Every chain the memory log holds is one it started: native once written, `None`
    /// before.
    fn chain_meta(&self, tenant: &TenantId) -> Result<Option<crate::ChainMeta>, AuditError> {
        tenant_chain(tenant)?;
        Ok(self
            .tenants
            .lock()?
            .contains_key(tenant)
            .then_some(crate::ChainMeta::NATIVE))
    }

    /// The memory log keeps no signed log, so it holds no imported chain: refused, nothing
    /// written.
    fn chain_import(
        &self,
        tenant: &TenantId,
        _import: &crate::ChainImport,
        _keys: &CheckpointKeys,
    ) -> Result<crate::ChainMeta, AuditError> {
        tenant_chain(tenant)?;
        Err(crate::chains::not_served(tenant, "the import of a chain"))
    }

    /// The tenant's own list, filtered in the process. It is never pruned, so there is no
    /// anchor to clamp to.
    fn chain_entries_matching(
        &self,
        tenant: &TenantId,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries: Vec<AuditEntry> = self
            .chain_entries(tenant)?
            .into_iter()
            .filter(|e| e.seq >= lo && e.seq <= hi && filter.matches(&e.record))
            .collect();
        if order == Order::Descending {
            entries.reverse();
        }
        entries.truncate(limit);
        own_entries(&ChainRef::of(tenant), entries)
    }

    /// The memory log seals nothing.
    fn chain_open_entry(
        &self,
        tenant: &TenantId,
        entry: &AuditEntry,
    ) -> Result<DecisionRecord, AuditError> {
        crate::record_seal::open_entry(None, &tenant_chain(tenant)?, entry)
    }

    /// The memory log seals nothing.
    fn chain_holds_sealed(
        &self,
        tenant: &TenantId,
        _from: u64,
        _through: u64,
    ) -> Result<bool, AuditError> {
        tenant_chain(tenant).map(|_| false)
    }

    fn chain_open_page(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        tenant_chain(tenant)?;
        crate::record_seal::open_page(None, entries, until)
    }

    fn chain_seals_records(&self, tenant: &TenantId) -> Result<bool, AuditError> {
        tenant_chain(tenant).map(|_| false)
    }

    fn chain_entry_by_record_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let found: Vec<AuditEntry> = self
            .chain_entries(tenant)?
            .into_iter()
            .filter(|e| e.record.id.to_string() == id)
            .take(1)
            .collect();
        Ok(own_entries(&ChainRef::of(tenant), found)?.pop())
    }

    fn chain_first_entry_after(
        &self,
        tenant: &TenantId,
        after: u64,
        kind: RecordKind,
        tool: &str,
        decision: &Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let found: Vec<AuditEntry> = self
            .chain_entries(tenant)?
            .into_iter()
            .filter(|e| {
                e.seq > after
                    && e.record.kind == kind
                    && e.record.tool == tool
                    && e.record.decision == *decision
            })
            .take(1)
            .collect();
        Ok(own_entries(&ChainRef::of(tenant), found)?.pop())
    }

    fn chain_issuance_records(
        &self,
        tenant: &TenantId,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let rows: Vec<AuditEntry> = self
            .chain_entries(tenant)?
            .into_iter()
            .filter(|e| {
                e.record.chain_id.as_deref() == Some(chain_id)
                    && matches!(e.record.kind, RecordKind::RootToken | RecordKind::Exchange)
            })
            .collect();
        Ok(issuance_of(
            own_entries(&ChainRef::of(tenant), rows)?,
            leases,
        ))
    }
}

#[cfg(test)]
mod format_gate_tests {
    use attenuo_core::{AccessInfo, Decision, DecisionRecord, RecordKind, TenantId};
    use time::OffsetDateTime;

    use super::MemoryAudit;
    use crate::chains::AuditChainsIn;
    use crate::error::AuditError;
    use crate::log::AuditSink;
    use crate::pending::ChainOptions;

    fn record(i: u128, access: bool) -> DecisionRecord {
        let chain = attenuo_core::DelegationChain {
            originating_user: attenuo_core::OriginatingUser {
                subject: "urn:attenuo:admin".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: OffsetDateTime::UNIX_EPOCH,
                attributes: Default::default(),
            },
            hops: Vec::new(),
        };
        let call = attenuo_core::ToolCall::new("attenuo", "admin.audit", serde_json::json!({}));
        let mut r = DecisionRecord::new(
            OffsetDateTime::UNIX_EPOCH,
            Decision::Allow,
            "admin_action",
            &chain,
            &call,
            Vec::new(),
        )
        .with_kind(RecordKind::Admin);
        r.id = uuid::Uuid::from_u128(i);
        if access {
            r.access = Some(AccessInfo {
                tenant: "acme".into(),
                reason: "support case".into(),
                expires_at: OffsetDateTime::UNIX_EPOCH,
                tenant_record_id: uuid::Uuid::from_u128(100 + i),
                platform_record_id: uuid::Uuid::from_u128(200 + i),
            });
        }
        r
    }

    fn gated<T: std::fmt::Debug>(r: Result<T, AuditError>) {
        match r {
            Err(AuditError::FormatGate {
                needed: 2,
                min_reader_version: 1,
            }) => {}
            other => panic!("expected the format gate, got {other:?}"),
        }
    }

    /// The memory log reads the first record format only: a record of format 2 is refused on
    /// the default chain and on a tenant's chain, and nothing is written to either.
    #[test]
    fn a_format_2_record_is_refused_on_every_chain() {
        let log = MemoryAudit::default();
        gated(log.append(record(1, true)));
        assert!(log.head().unwrap().is_none());
        log.append(record(2, false)).unwrap();

        let acme = TenantId::parse("acme").unwrap();
        gated(log.chain_append(&acme, record(3, true), ChainOptions::default()));
        assert!(log.chain_entries(&acme).unwrap().is_empty());
        let e = log
            .chain_append(&acme, record(4, false), ChainOptions::default())
            .unwrap();
        assert_eq!(e.seq, 1);
    }
}
