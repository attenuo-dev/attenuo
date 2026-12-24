//! Tests: the chain engine over a store in memory, to check the engine's rules apart from
//! SQL, and the SQLite store's implementation of the transaction traits against it.
//!
//! A transaction is a copy of the whole store: what it writes replaces the store at commit,
//! and is dropped at rollback. The store has no leases and no `[[audit.export]]` sinks, so no
//! run is live and no sink holds a prune back. Its signer runs inline: a pass
//! ([`MemoryChain::sign_pass`]) runs right after each commit that owes a checkpoint and when an
//! append waits at the bound, as the SQLite store's passes do in its inline test mode.

use std::collections::BTreeMap;

use attenuo_core::DecisionRecord;
use serde_json::Value;

use super::{
    append_batch, append_in, owed_in, prune_commit, prune_prepare, prune_sign, sign_target,
    store_signed, Bound, ChainTx, CheckpointTx, Item, PruneStart, PruneTx, SealedRun,
};
use crate::chain::ChainRef;
use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;
use crate::log::{AuditEntry, GENESIS_HASH};
use crate::prune::{AnchorState, PruneExpect, PruneLimits, PruneOutcome, StoredAnchor};

/// The rows of a chain kept in memory: what the SQLite store keeps in `audit`, `checkpoints`
/// and `audit_anchors`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MemoryChain {
    /// Each entry with its `record_json`, by seq.
    pub(crate) entries: BTreeMap<u64, (AuditEntry, String)>,
    /// By seq.
    pub(crate) checkpoints: BTreeMap<u64, Checkpoint>,
    /// By `through_seq`.
    pub(crate) anchors: BTreeMap<u64, StoredAnchor>,
    /// The head the signer last saw ([`owed_in`]); not a row.
    pub(crate) observed: Option<u64>,
    /// The store's `min_reader_version`; `None` reads as 1, as a store migrated to schema 18
    /// writes it.
    pub(crate) min_reader_version: Option<u32>,
    /// The chain's form, for the tests of [`crate::opening`]; `None` for the default chain.
    pub(crate) form: Option<ChainRef>,
}

fn duplicate(what: &str, key: u64) -> AuditError {
    AuditError::Storage(format!("{what} {key} is stored already"))
}

impl ChainTx for MemoryChain {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        if let Some((seq, (e, _))) = self.entries.last_key_value() {
            return Ok((*seq, e.entry_hash.clone()));
        }
        let anchor = self
            .anchors
            .values()
            .max_by_key(|a| a.anchor.prune_seq)
            .map(|a| (a.anchor.prune_seq, a.anchor.prune_entry_hash.clone()));
        let checkpoint = self
            .checkpoints
            .last_key_value()
            .map(|(s, c)| (*s, c.head_hash.clone()));
        let link = match (anchor, checkpoint) {
            (Some(a), Some(c)) => Some(if c.0 > a.0 { c } else { a }),
            (a, _) => a,
        };
        Ok(link.unwrap_or((0, GENESIS_HASH.to_string())))
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        Ok(self.checkpoints.last_key_value().map_or(0, |(s, _)| *s))
    }

    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        let own = self.form.as_ref().map(ChainRef::meta);
        Ok(own
            .filter(|m| m.is_imported())
            .map_or(0, |m| m.v2_from_seq()))
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        if self.entries.contains_key(&entry.seq)
            || self
                .entries
                .values()
                .any(|(e, _)| e.entry_hash == entry.entry_hash)
        {
            return Err(duplicate("entry", entry.seq));
        }
        self.entries
            .insert(entry.seq, (entry.clone(), record_json.to_string()));
        Ok(())
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        Ok(self.checkpoints.get(&seq).cloned())
    }

    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        if self.checkpoints.contains_key(&cp.seq) {
            return Ok(false);
        }
        self.checkpoints.insert(cp.seq, cp.clone());
        Ok(true)
    }

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        Ok(self.min_reader_version.unwrap_or(1))
    }
}

impl CheckpointTx for MemoryChain {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.get(&seq).map(|(e, _)| e.clone()))
    }

    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.last_key_value().map(|(_, a)| a.clone()))
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        Ok(self
            .entries
            .range(after + 1..=through)
            .find(|(_, (e, _))| e.is_sealed())
            .map(|(seq, _)| *seq))
    }
}

impl PruneTx for MemoryChain {
    /// The memory store keeps no imported chain.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        Ok(())
    }

    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.get(&through).cloned())
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self
            .anchors
            .values()
            .find(|a| a.state == AnchorState::Deleting)
            .cloned())
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        self.entries
            .get(&seq)
            .map(|(e, _)| {
                let at = e
                    .record
                    .at
                    .format(&time::format_description::well_known::Rfc3339)?;
                Ok((e.entry_hash.clone(), at))
            })
            .transpose()
    }

    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        Ok(None)
    }

    fn export_prune_bound(&mut self, _head: u64) -> Result<Option<(u64, String)>, AuditError> {
        Ok(None)
    }

    fn record_prune_drops(
        &mut self,
        _through: u64,
        _through_hash: &str,
        _now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        Ok(())
    }

    fn insert_anchor(&mut self, anchor: &Anchor, state: AnchorState) -> Result<(), AuditError> {
        if self.anchors.contains_key(&anchor.through_seq) {
            return Err(duplicate("anchor", anchor.through_seq));
        }
        self.anchors.insert(
            anchor.through_seq,
            StoredAnchor {
                anchor: anchor.clone(),
                state,
                shipped_at: None,
            },
        );
        Ok(())
    }
}

impl MemoryChain {
    /// What the SQLite writer does with a batch: [`append_batch`] over one copy of the store
    /// per transaction, with automatic checkpoints every `every` entries (0: none) signed by
    /// `signer` in a pass after each commit that owes one, and in a pass when the batch waits
    /// at the bound.
    pub(crate) fn append(
        &mut self,
        records: Vec<DecisionRecord>,
        slack: &[bool],
        every: u64,
        signer: &attenuo_token::DetachedSigner,
    ) -> Vec<Result<AuditEntry, AuditError>> {
        if self.observed.is_none() {
            self.observed = self.head_link().ok().map(|(seq, _)| seq);
        }
        let chain = std::cell::RefCell::new(self);
        append_batch(
            records.into_iter().map(Item::from).collect(),
            slack,
            |records, slack| {
                let mut chain = chain.borrow_mut();
                let mut tx = chain.clone();
                let appended = append_in(
                    &mut tx,
                    records,
                    (every > 0).then_some(every),
                    Bound::of(slack),
                )?;
                **chain = tx;
                if appended.owes {
                    let _ = chain.sign_pass(every, signer, None);
                }
                Ok((appended.entries, appended.rest))
            },
            // One thread, one copy of the store: a pass that answers has signed what the
            // bound needs, so a record waits at most once and the retry loop ends.
            || chain.borrow_mut().sign_pass(every, signer, None),
        )
    }

    /// One pass of the signer, as the SQLite store's: what is owed read in one copy, signed,
    /// then stored in another copy (kept only when every signature stored), with `signer`'s
    /// key as the one in force. `head_request` asks for a checkpoint of the head at that time.
    pub(crate) fn sign_pass(
        &mut self,
        every: u64,
        signer: &attenuo_token::DetachedSigner,
        head_request: Option<time::OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let observed = self.observed;
        let (head, targets) = owed_in(
            &mut self.clone(),
            every,
            observed,
            head_request,
            SealedRun::Refuse,
        )?;
        let mut signed = Vec::new();
        let mut failed = None;
        for t in &targets {
            match sign_target(signer, t, None) {
                Ok(cp) => signed.push(cp),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let mut tx = self.clone();
        let stored = signed
            .iter()
            .try_for_each(|cp| store_signed(&mut tx, cp, &signer.kid()).map(|_| ()));
        self.observed = Some(head);
        stored?;
        if !signed.is_empty() {
            let observed = self.observed;
            *self = tx;
            self.observed = observed;
        }
        failed.map_or(Ok(()), Err)
    }

    /// A prune as the SQLite store makes it: prepared in one copy, signed, committed in
    /// another copy (kept when it wrote), then the signer's pass for the "after" checkpoint.
    pub(crate) fn prune(
        &mut self,
        every: u64,
        signer: &attenuo_token::DetachedSigner,
        through: u64,
        archive_sha256: Option<String>,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let expect = PruneExpect::default();
        let prepared = match prune_prepare(
            &mut self.clone(),
            &ChainRef::default_chain(),
            SealedRun::Refuse,
            through,
            archive_sha256,
            &expect,
            limits,
        )? {
            PruneStart::Already(outcome) => return Ok(*outcome),
            PruneStart::Checked(p) => p.prepared(|arguments| Ok(record(arguments).into()))?,
        };
        let signed = prune_sign(&prepared, signer, limits.now)?;
        let mut tx = self.clone();
        let pruned = prune_commit(
            &mut tx,
            &ChainRef::default_chain(),
            &prepared,
            &signed,
            &expect,
            limits,
            &signer.kid(),
        )?;
        if !pruned.wrote() {
            return Ok(pruned.outcome);
        }
        *self = tx;
        let _ = self.sign_pass(every, signer, None);
        let mut outcome = pruned.outcome;
        outcome.checkpoint_after = self.checkpoints.get(&prepared.entry.seq).cloned();
        Ok(outcome)
    }

    /// The batched deletes of the prune that is deleting, all at once: the entries at or
    /// below its boundary, the checkpoints below it, and the anchor set done.
    pub(crate) fn finish_prune(&mut self) {
        let Some(through) = self
            .anchors
            .values()
            .find(|a| a.state == AnchorState::Deleting)
            .map(|a| a.anchor.through_seq)
        else {
            return;
        };
        self.entries.retain(|seq, _| *seq > through);
        self.checkpoints.retain(|seq, _| *seq >= through);
        if let Some(a) = self.anchors.get_mut(&through) {
            a.state = AnchorState::Done;
        }
    }
}

#[cfg(test)]
mod format_gate_tests {
    use attenuo_core::{
        AccessInfo, Decision, DecisionRecord, RecordKind, TenancyInfo, TenancyStep,
    };
    use time::OffsetDateTime;

    use super::*;
    use crate::chain_engine::{append_in, Bound, Item};

    fn plain(i: u128) -> DecisionRecord {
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
        r
    }

    fn with_tenancy(i: u128) -> DecisionRecord {
        let mut r = plain(i);
        r.tenancy = Some(TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: "a".repeat(64),
            platform_kid: "k".into(),
            default_head_seq: Some(0),
            default_head_hash: Some(GENESIS_HASH.into()),
            platform_first_hash: None,
            marker: "b".repeat(64),
        });
        r
    }

    fn with_access(i: u128) -> DecisionRecord {
        let mut r = plain(i);
        r.access = Some(AccessInfo {
            tenant: "acme".into(),
            reason: "ticket".into(),
            expires_at: OffsetDateTime::UNIX_EPOCH,
            tenant_record_id: uuid::Uuid::from_u128(1),
            platform_record_id: uuid::Uuid::from_u128(2),
        });
        r
    }

    /// Rule 5 of the tenancy design: a record with a member of format 2 is never appended to
    /// a store whose `min_reader_version` is 1. The whole batch is refused, with the records
    /// back in order and nothing written, whichever member it carries and wherever in the
    /// batch it is; at `min_reader_version` 2 the same batch is appended.
    #[test]
    fn a_v2_member_is_refused_below_reader_version_2() {
        for v2 in [with_tenancy(10), with_access(10)] {
            let batch = [plain(1), v2.clone(), plain(2)].map(Item::from).to_vec();
            let mut chain = MemoryChain::default();
            let (err, back) = match append_in(&mut chain, batch.clone(), None, Bound::Ordinary) {
                Err(failure) => failure,
                Ok(_) => panic!("a format 2 record was appended below reader version 2"),
            };
            assert!(
                matches!(
                    err,
                    AuditError::FormatGate {
                        needed: 2,
                        min_reader_version: 1
                    }
                ),
                "{err:?}"
            );
            assert_eq!(back, batch);
            assert!(chain.entries.is_empty());

            chain.min_reader_version = Some(2);
            let appended = append_in(&mut chain, batch.clone(), None, Bound::Ordinary).unwrap();
            assert_eq!(appended.entries.len(), 3);
            assert_eq!(appended.entries[1].record, v2);
        }
    }

    /// A batch of records of the first format never reads the store's gate: a store that
    /// cannot answer it still takes them.
    #[test]
    fn records_of_the_first_format_never_read_the_gate() {
        struct NoGate(MemoryChain);
        impl ChainTx for NoGate {
            fn head_link(&mut self) -> Result<(u64, String), AuditError> {
                self.0.head_link()
            }
            fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
                self.0.newest_checkpoint_seq()
            }
            fn insert_entry(&mut self, e: &AuditEntry, json: &str) -> Result<(), AuditError> {
                self.0.insert_entry(e, json)
            }
            fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
                self.0.checkpoint_at(seq)
            }
            fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
                self.0.insert_checkpoint_if_absent(cp)
            }
            fn min_reader_version(&mut self) -> Result<u32, AuditError> {
                panic!("the gate was read for records of the first format")
            }
        }
        let mut tx = NoGate(MemoryChain::default());
        let appended = append_in(
            &mut tx,
            [plain(1), plain(2)].map(Item::from).to_vec(),
            Some(10),
            Bound::Ordinary,
        )
        .unwrap();
        assert_eq!(appended.head, 2);
    }
}
