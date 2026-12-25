//! What each chain still owes the checkpoint sink ([`AuditChainsIn::chains_owed`] on Postgres):
//! its newest checkpoint while no delivery of it, or of a later one, is recorded, and its prune
//! anchors not known as shipped.
//!
//! [`AuditChainsIn::chains_owed`]: crate::AuditChainsIn::chains_owed

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::TenantId;

use super::{
    get, newest_of_each, newest_that_counts, settled, AuditError, ChainRef, Delivery, DeliveryKeys,
    DeliveryKind, OfChain, PostgresAudit, Search, Trust, Tx, CHAINS_PER_READ,
};
use crate::audit_store::AuditLog as _;
use crate::chains::ChainOwed;
use crate::checkpoint::Checkpoint;
use crate::postgres::tenant_chain::{chain_of_meta_row, stored_in};
use crate::postgres::trust::{self, AnchorList};

/// Whether `cp`, the newest checkpoint of a chain, is recorded as delivered by `newest`, the
/// chain's newest delivery that counts: a delivery of it, or of a later one, which covers it.
fn delivered(cp: &Checkpoint, newest: Option<&Delivery>) -> bool {
    newest.is_some_and(|d| d.seq > cp.seq || (d.seq == cp.seq && d.digest == cp.head_hash))
}

impl PostgresAudit {
    /// [`AuditChainsIn::chains_owed`](crate::AuditChainsIn::chains_owed): five statements in
    /// one snapshot for [`CHAINS_PER_READ`] chains (a sixth reads the drops when a newest
    /// delivery names a dropped key), under the platform scope and behind the fence, so a node
    /// that no longer leads is told nothing. A chain those rows do not settle
    /// is read on its own, and an error of that read is that chain's alone: one whose form
    /// cannot be read, whose newest checkpoint does not verify, whose newest delivery does not
    /// count or whose newest anchor is not marked as shipped, one named twice, and the default
    /// chain.
    pub(in crate::postgres) fn owed_each(
        &self,
        tenants: &[TenantId],
    ) -> Result<Vec<OfChain<ChainOwed>>, AuditError> {
        let mut out = Vec::with_capacity(tenants.len());
        for page in tenants.chunks(CHAINS_PER_READ) {
            let found = self
                .inner
                .store
                .platform_fenced_snapshot(|tx| self.owed_of_page(tx, page))?;
            for (t, owed) in page.iter().zip(found) {
                out.push(match owed {
                    Some(owed) => Ok(owed),
                    None if t.is_default() => self.owed_of_default(),
                    None => self.owed_of(t),
                });
            }
        }
        Ok(out)
    }

    /// What the chains of one page owe, read in `tx`, a platform snapshot; `None` for a chain
    /// the page's rows do not settle.
    fn owed_of_page(
        &self,
        tx: &mut Tx<'_>,
        page: &[TenantId],
    ) -> Result<Vec<Option<ChainOwed>>, AuditError> {
        let names: Vec<&str> = page.iter().map(TenantId::as_str).collect();
        let asked: BTreeMap<&str, &TenantId> = names.iter().copied().zip(page).collect();
        // Each chain in its stored form: the imported section of a tenant's chain is no
        // section of the tenant's own. One that is of no form is that chain's error alone.
        let (mut chains, mut unread) = (BTreeMap::new(), BTreeSet::new());
        for row in &tx.query(
            "SELECT genesis_version, base_seq, v2_from_seq, tenant FROM chain_meta \
             WHERE tenant = ANY($1)",
            &[&names],
        )? {
            let name: String = get(row, 3)?;
            if let Some(t) = asked.get(name.as_str()) {
                match chain_of_meta_row(t, row, 0) {
                    Ok(chain) => drop(chains.insert(name, chain)),
                    Err(_) => drop(unread.insert(name)),
                }
            }
        }
        let mut checkpoints = trust::tenant_newest_checkpoints(tx, &chains)?;
        let anchors = trust::tenant_newest_anchors(tx, &page.iter().collect::<Vec<_>>())?;
        let deliveries = match &self.inner.delivery_sink {
            Some(sink) => newest_of_each(tx, &names, sink, DeliveryKind::Checkpoint)?,
            None => BTreeMap::new(),
        };
        let mut keys = DeliveryKeys::new(&self.inner.trust, false);
        keys.read_drops_for(tx, deliveries.values())?;
        let mut named = BTreeMap::new();
        for name in &names {
            *named.entry(*name).or_insert(0_usize) += 1;
        }
        Ok(page
            .iter()
            .map(|t| {
                let name = t.as_str();
                if t.is_default() || named.get(name) != Some(&1) || unread.contains(name) {
                    return None;
                }
                let Some(chain) = chains.get(name) else {
                    // Nothing was ever written to it.
                    return Some(ChainOwed::default());
                };
                // An anchor of the imported section is not the tenant's to ship.
                if anchors.get(name).is_some_and(|a| {
                    a.shipped_at.is_none() && chain.tenant_at(a.anchor.through_seq).is_some()
                }) {
                    return None;
                }
                let checkpoint = match checkpoints.remove(name) {
                    // Of the imported section, so the tenant's own has none.
                    Some(cp) if cp.tenant.is_none() => None,
                    Some(cp) if !self.inner.trust_of(t).tenant_checkpoint(chain, &cp) => {
                        return None
                    }
                    cp => cp,
                };
                let newest = settled(&keys, chain, deliveries.get(name))?;
                Some(ChainOwed {
                    anchors: Vec::new(),
                    checkpoint: checkpoint.filter(|cp| !delivered(cp, newest)),
                    delivered: None,
                })
            })
            .collect())
    }

    /// What the chain of `tenant` owes, read on its own. A delivery that cannot be told counts
    /// as none: a second copy at the sink is harmless, and one that never went is a gap.
    fn owed_of(&self, tenant: &TenantId) -> Result<ChainOwed, AuditError> {
        let trust = self.inner.trust_of(tenant);
        self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let chain = stored_in(tx, tenant)?;
            let checkpoint = trust::tenant_signed_before(tx, &trust, &chain, u64::MAX, 1)?
                .pop()
                .filter(|cp| cp.tenant.is_some());
            let anchors = trust::tenant_listed_anchors(tx, &trust, &chain, AnchorList::Unshipped)?
                .into_iter()
                .filter(|a| a.anchor.tenant.is_some() && trust.tenant_anchor(&chain, &a.anchor));
            let mut owed = ChainOwed::default();
            for a in anchors {
                let only = Some((a.anchor.through_seq, a.anchor.through_hash.as_str()));
                if self
                    .newest_known(tx, &chain, DeliveryKind::Anchor, only)?
                    .is_none()
                {
                    owed.anchors.push(a);
                }
            }
            let newest = self.newest_known(tx, &chain, DeliveryKind::Checkpoint, None)?;
            owed.checkpoint = checkpoint.filter(|cp| !delivered(cp, newest.as_ref()));
            Ok(owed)
        })
    }

    /// What the default chain owes.
    fn owed_of_default(&self) -> Result<ChainOwed, AuditError> {
        let checkpoint = self.checkpoints_before(u64::MAX, 1)?.pop();
        let trust: &Trust = &self.inner.trust;
        let chain = ChainRef::default_chain();
        self.inner.store.fenced_snapshot(|tx| {
            let mut owed = ChainOwed::default();
            for a in trust::listed_anchors(tx, trust, AnchorList::Unshipped)? {
                let only = Some((a.anchor.through_seq, a.anchor.through_hash.as_str()));
                if trust.anchor(&a.anchor)
                    && self
                        .newest_known(tx, &chain, DeliveryKind::Anchor, only)?
                        .is_none()
                {
                    owed.anchors.push(a);
                }
            }
            let newest = self.newest_known(tx, &chain, DeliveryKind::Checkpoint, None)?;
            owed.checkpoint = checkpoint.filter(|cp| !delivered(cp, newest.as_ref()));
            Ok(owed)
        })
    }

    /// The newest delivery of `kind` of the chain `chain` that counts, with `only` one of that
    /// seq and digest; `None` too when the rows do not tell. Nothing is logged: the prune guard
    /// and the rollback check, which fail closed then, say it.
    fn newest_known(
        &self,
        tx: &mut Tx<'_>,
        chain: &ChainRef,
        kind: DeliveryKind,
        only: Option<(u64, &str)>,
    ) -> Result<Option<Delivery>, AuditError> {
        let Some(sink) = self.inner.delivery_sink.as_deref() else {
            return Ok(None);
        };
        let mut keys = DeliveryKeys::new(&self.inner.trust, chain.tenant().is_none());
        Ok(
            match newest_that_counts(tx, &mut keys, chain, sink, kind, only)? {
                Search::Found(d) => Some(d),
                Search::None(_) | Search::Full => None,
            },
        )
    }
}
