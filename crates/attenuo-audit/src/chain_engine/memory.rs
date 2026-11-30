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
    store_signed, ChainTx, CheckpointTx, PruneStart, PruneTx,
};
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
}

impl CheckpointTx for MemoryChain {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.get(&seq).map(|(e, _)| e.clone()))
    }

    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.last_key_value().map(|(_, a)| a.clone()))
    }
}

impl PruneTx for MemoryChain {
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
        let by = std::time::Instant::now() + super::SIGNING_BUDGET;
        append_batch(
            records,
            slack,
            |records, slack| {
                let mut chain = chain.borrow_mut();
                let mut tx = chain.clone();
                let appended = append_in(&mut tx, records, (every > 0).then_some(every), slack)?;
                **chain = tx;
                if appended.owes {
                    let _ = chain.sign_pass(every, signer, None);
                }
                Ok((appended.entries, appended.rest))
            },
            || {
                // As the store's wait: within one budget for the whole batch, so that a record
                // tried again after each pass cannot be tried for ever.
                if std::time::Instant::now() >= by {
                    return Err(AuditError::Signer(attenuo_token::SignerError::new(
                        "key file",
                        attenuo_token::SignerErrorKind::Timeout,
                        "no checkpoint was signed within the signing budget",
                    )));
                }
                chain.borrow_mut().sign_pass(every, signer, None)
            },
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
        let (head, targets) = owed_in(&mut self.clone(), every, observed, head_request)?;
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
            through,
            archive_sha256,
            &expect,
            limits,
            record,
        )? {
            PruneStart::Already(outcome) => return Ok(*outcome),
            PruneStart::Prepared(p) => p,
        };
        let signed = prune_sign(&prepared, signer, limits.now)?;
        let mut tx = self.clone();
        let pruned = prune_commit(&mut tx, &prepared, &signed, &expect, limits, &signer.kid())?;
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
