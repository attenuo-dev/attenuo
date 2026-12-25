//! The chains that owe the signer nothing, found for many chains in one read.
//!
//! A pass looks at every chain whose head moved since the signer last read it. A signer that
//! has just started, as on a new leader, has read none, so it looks at them all. Most of them
//! owe nothing: their newest checkpoint is at or past their last boundary. A pass reads
//! [`CHAINS_PER_READ`] of those chains together, a few statements for them all, and counts each
//! one that read settles as served. Every other chain is read on its own (`chain_steps`), which
//! is also the only way anything is signed.
//!
//! So this read only ever finds that there is nothing to do, and by the rules of a chain's own
//! read: only a checkpoint and an anchor that verify under the chain's trust count, and the
//! rows this handle handed over hold what it wrote. A row that does not hold up, or a read that
//! fails, leaves the chain to its own read.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::TenantId;

use super::super::deliveries::CHAINS_PER_READ;
use super::super::{tenant_chain, trust, Tx};
use super::{Inner, PassAsk};
use crate::chain_book::{Handed, Link};
use crate::chains::signed_floor;
use crate::checkpoint::Anchor;
use crate::error::AuditError;

/// What a pass goes on with after it read many chains together.
pub(super) struct Unsettled {
    /// The chains it reads on their own.
    pub(super) chains: Vec<TenantId>,
    /// Whether it left out a chain that is to be read together with others.
    pub(super) left: bool,
}

impl Inner {
    /// Of the chains `may_owe`, each with its head, those pass `pass` reads on their own. The
    /// chains the shared read settled are noted as served.
    ///
    /// # Errors
    ///
    /// The fence's refusal: this node no longer leads.
    pub(super) fn unsettled(
        &self,
        ask: &PassAsk,
        pass: u64,
        every: u64,
        may_owe: &BTreeMap<TenantId, u64>,
    ) -> Result<Unsettled, AuditError> {
        let names = may_owe.keys().cloned().collect();
        let (mut page, mut chains, mut left) = ask.together(names, CHAINS_PER_READ);
        if page.is_empty() {
            return Ok(Unsettled { chains, left });
        }
        // Before the snapshot, so that every row named is in it.
        let handed: Vec<Handed> = {
            let f = self.signer.flags();
            page.iter().map(|t| f.chains.handed(t)).collect()
        };
        let asked: Vec<(&TenantId, u64, Handed)> = page
            .iter()
            .zip(handed)
            .map(|(t, handed)| (t, may_owe.get(t).copied().unwrap_or(0), handed))
            .collect();
        let read = self
            .store
            .platform_fenced_snapshot(|tx| self.settled_in(tx, every, &asked));
        let settled = match read {
            Ok(settled) => settled,
            Err(e @ (AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. })) => {
                return Err(e)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    chains = page.len(),
                    "what the chains owe the checkpoint signer could not be read for several \
                     chains at once: each chain is read on its own"
                );
                // The chains left out too: a read that ran out of time is not tried again for
                // each page, with the callers of the other chains waiting.
                let alone: BTreeSet<&TenantId> = chains.iter().collect();
                page = may_owe
                    .keys()
                    .filter(|t| !alone.contains(t))
                    .cloned()
                    .collect();
                left = false;
                BTreeMap::new()
            }
        };
        self.signer
            .flags()
            .chains
            .read_together(pass, &page, &settled);
        chains.extend(page.into_iter().filter(|t| !settled.contains_key(t)));
        Ok(Unsettled { chains, left })
    }

    /// The chains of `asked` that owe nothing, each with the head named beside it, read in `tx`,
    /// a platform snapshot that started after the heads and the rows handed over were read.
    ///
    /// # Errors
    ///
    /// A store fault; a checkpoint or an anchor row that does not decode.
    fn settled_in(
        &self,
        tx: &mut Tx<'_>,
        every: u64,
        asked: &[(&TenantId, u64, Handed)],
    ) -> Result<BTreeMap<TenantId, u64>, AuditError> {
        let tenants: Vec<&TenantId> = asked.iter().map(|(t, ..)| *t).collect();
        // Each chain in its stored form; one of no form this build reads is left out.
        let forms: BTreeMap<String, _> = tenant_chain::stored_forms(tx, &tenants)?
            .into_iter()
            .map(|(t, chain)| (t.as_str().to_owned(), chain))
            .collect();
        let checkpoints = trust::tenant_newest_checkpoints(tx, &forms)?;
        let mut anchors = trust::tenant_newest_anchors(tx, &tenants)?;
        let mut settled = BTreeMap::new();
        let mut rows: Vec<(&TenantId, Link)> = Vec::new();
        for (tenant, head, handed) in asked {
            let Some(chain) = forms.get(tenant.as_str()) else {
                continue;
            };
            let trust = self.trust_of(tenant);
            // The newest checkpoint that counts. One in the imported section stands for no more
            // than that section's end, and one past the head for nothing.
            let floor = signed_floor(chain.meta());
            let last = match checkpoints.get(tenant.as_str()) {
                Some(cp) if cp.seq <= floor => floor,
                Some(cp) if cp.seq > *head || !trust.tenant_checkpoint(chain, cp) => continue,
                Some(cp) => cp.seq,
                None => floor,
            };
            let boundary = if every > 0 { head - head % every } else { 0 };
            let pruned = anchors.remove(tenant.as_str()).map(|a| Anchor {
                // Of its place in the stored form: one of the imported section names no tenant.
                tenant: chain
                    .tenant_at(a.anchor.through_seq)
                    .map(|t| t.as_str().to_owned()),
                ..a.anchor
            });
            if boundary > last
                || pruned.is_some_and(|a| a.prune_seq > last || !trust.tenant_anchor(chain, &a))
            {
                continue;
            }
            let above = handed.above(handed.trusted.min(last));
            rows.extend(above.into_iter().map(|link| (*tenant, link)));
            settled.insert((*tenant).clone(), *head);
        }
        let held = tenant_chain::hashes_at(tx, &rows)?;
        let changed: BTreeSet<&TenantId> = rows
            .iter()
            .filter(|(t, (seq, hash))| held.get(&((*t).clone(), *seq)) != Some(hash))
            .map(|(t, _)| *t)
            .collect();
        settled.retain(|t, _| !changed.contains(t));
        Ok(settled)
    }
}
