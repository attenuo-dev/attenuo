//! Tests: the chain engine over a store in memory, to check the engine's rules apart from
//! SQL, and the SQLite store's implementation of the transaction traits against it.
//!
//! A transaction is a copy of the whole store: what it writes replaces the store at commit,
//! and is dropped at rollback. The store has no leases and no `[[audit.export]]` sinks, so no
//! run is live and no sink holds a prune back.

use std::collections::BTreeMap;

use attenuo_core::DecisionRecord;
use serde_json::Value;

use super::{append_batch, append_in, prune_in, AppendFailure, ChainTx, CheckpointRule, PruneTx};
use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;
use crate::log::{AuditEntry, GENESIS_HASH};
use crate::sqlite::{AnchorState, PruneExpect, PruneLimits, PruneOutcome, StoredAnchor};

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

    fn insert_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), AuditError> {
        if self.checkpoints.contains_key(&cp.seq) {
            return Err(duplicate("checkpoint", cp.seq));
        }
        self.checkpoints.insert(cp.seq, cp.clone());
        Ok(())
    }
}

impl PruneTx for MemoryChain {
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.get(&through).cloned())
    }

    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.last_key_value().map(|(_, a)| a.clone()))
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self
            .anchors
            .values()
            .find(|a| a.state == AnchorState::Deleting)
            .cloned())
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        Ok(self.checkpoints.get(&seq).cloned())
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
    /// per transaction. Every transaction here can sign, so none asks to run again synced.
    pub(crate) fn append(
        &mut self,
        records: Vec<DecisionRecord>,
        slack: &[bool],
        rule: Option<CheckpointRule<'_>>,
    ) -> Vec<Result<AuditEntry, AuditError>> {
        append_batch(records, slack, |records, slack| {
            let mut tx = self.clone();
            match append_in(&mut tx, records, rule, slack, true) {
                Ok(appended) => {
                    *self = tx;
                    Ok(appended.entries)
                }
                Err(AppendFailure::Error(e, records)) => Err((e, records)),
                Err(AppendFailure::NeedsSync(records)) => Err((
                    AuditError::Storage("a memory transaction asked for a sync".into()),
                    records,
                )),
            }
        })
    }

    /// [`prune_in`] in one copy of the store, kept when it wrote.
    pub(crate) fn prune(
        &mut self,
        signer: &attenuo_token::DetachedSigner,
        through: u64,
        archive_sha256: Option<String>,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let mut tx = self.clone();
        let pruned = prune_in(
            &mut tx,
            signer,
            through,
            archive_sha256,
            &PruneExpect::default(),
            limits,
            record,
        )?;
        if pruned.wrote() {
            *self = tx;
        }
        Ok(pruned.outcome)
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
