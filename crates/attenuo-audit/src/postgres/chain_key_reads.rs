//! What a change of many chains' keys reads of the store (design/tenancy-enable-and-import.md,
//! section 4.15, point 2): for each chain its stored form, the keys that signed its imported
//! section and the key ceilings stored for it, with whether the chain used the keys under them.
//!
//! [`AuditChainsIn::chains_give_keys`](crate::AuditChainsIn::chains_give_keys) reads them for
//! [`CHAINS_PER_READ`] chains in one snapshot, a few statements for them all. What such a read
//! does not settle is read for that chain alone, as a change of one chain's keys reads it: a
//! chain with more ceilings than [`CEILINGS_PER_CHAIN`], one with a form this build does not read,
//! a key whose newest row under its ceiling does not verify or does not decode, and every chain
//! of a page whose read failed. After `PAGES_FAILED` such pages the rest of the change is read
//! so too. So a planted row or a fault never changes what a chain trusts, only the time it
//! takes.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::TenantId;

use super::deliveries::CHAINS_PER_READ;
use super::log::PostgresAudit;
use super::{nodes, tenant_chain, trust};
use crate::chain::ChainRef;
use crate::checkpoint::CheckpointKeys;
use crate::KeyCeiling;

/// The most key ceilings the shared read takes of one chain.
pub(super) const CEILINGS_PER_CHAIN: i64 = 64;

/// How many pages of one change may fail before the rest of its chains are not asked for together
/// any more. A page that ran out of time can take 10 seconds, and a takeover has 60 in all.
const PAGES_FAILED: usize = 2;

/// A key ceiling of a chain: the chain, the `kid`, the key and the ceiling.
pub(super) type Asked<'a> = (&'a ChainRef, String, Vec<u8>, u64);

/// What was read of the chains of one change; a chain that is not in it is read alone.
#[derive(Debug, Default)]
pub(super) struct KeyReads(BTreeMap<TenantId, ChainKeyRead>);

/// What was read of one chain.
#[derive(Debug)]
struct ChainKeyRead {
    /// The keys that signed a row of its imported section.
    imported: BTreeSet<String>,
    /// The key ceilings stored for it, verified or not.
    ceilings: Vec<KeyCeiling>,
    /// Whether it used the key `kid` at or below a ceiling
    /// ([`trust::tenant_signed_at_or_below`]), for those the read settled.
    used: trust::Used,
}

/// A stored ceiling of a chain that verifies: the `kid`, the key, the ceiling, and whether the
/// chain used the key at or below it.
pub(super) type StoredCeiling = (String, Vec<u8>, u64, bool);

impl KeyReads {
    /// The keys that signed a row of the imported section of `tenant`'s chain, when it was read.
    pub(super) fn imported(&self, tenant: &TenantId) -> Option<&BTreeSet<String>> {
        self.0.get(tenant).map(|r| &r.imported)
    }

    /// The ceilings of `tenant`'s chain that verify under `signers`, when it was read and the
    /// read settled whether the chain used each key.
    pub(super) fn ceilings(
        &self,
        tenant: &TenantId,
        signers: &CheckpointKeys,
    ) -> Option<Vec<StoredCeiling>> {
        let read = self.0.get(tenant)?;
        nodes::lowest_verified(&read.ceilings, Some(tenant.as_str()), signers)
            .into_iter()
            .map(|(kid, (key, ceiling))| {
                let used = *read.used.get(&(kid.clone(), ceiling))?;
                Some((kid, key, ceiling, used))
            })
            .collect()
    }
}

impl PostgresAudit {
    /// What a change of the keys of the chains of `asked` reads, each with the keys its new
    /// trust holds for every row ([`CheckpointTrust::own_uncapped_keys`](crate::CheckpointTrust)).
    pub(super) fn key_reads(&self, asked: &[(TenantId, CheckpointKeys)]) -> KeyReads {
        let mut out = KeyReads::default();
        let mut failed = 0;
        for page in asked.chunks(CHAINS_PER_READ) {
            match self.key_reads_of(page) {
                Ok(read) => out.0.extend(read),
                Err(e) => {
                    failed += 1;
                    tracing::warn!(
                        error = %e,
                        chains = page.len(),
                        failed,
                        "what the chains' keys need could not be read for several chains at \
                         once: each chain is read on its own"
                    );
                    if failed == PAGES_FAILED {
                        break;
                    }
                }
            }
        }
        out
    }

    /// [`key_reads`](Self::key_reads) of one page, in one snapshot in the platform scope.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn key_reads_of(
        &self,
        page: &[(TenantId, CheckpointKeys)],
    ) -> Result<BTreeMap<TenantId, ChainKeyRead>, crate::AuditError> {
        let tenants: Vec<&TenantId> = page.iter().map(|(t, _)| t).collect();
        crate::chain_share::key_step(|| {
            self.load_fault()?;
            self.inner.store.platform_snapshot(|tx| {
                let mut forms = tenant_chain::stored_forms(tx, &tenants)?;
                let mut imported = trust::tenants_imported_kids(tx, &forms)?;
                let mut ceilings = nodes::ceilings_of_chains(tx, &tenants, CEILINGS_PER_CHAIN)?;
                // A chain left out by one of them is read alone.
                forms.retain(|t, _| ceilings.contains_key(t));
                let mut asked: Vec<Asked<'_>> = Vec::new();
                for (tenant, signers) in page {
                    let (Some(chain), Some(rows)) = (forms.get(tenant), ceilings.get(tenant))
                    else {
                        continue;
                    };
                    let stored = nodes::lowest_verified(rows, Some(tenant.as_str()), signers);
                    asked.extend(
                        stored
                            .into_iter()
                            .map(|(kid, (key, c))| (chain, kid, key, c)),
                    );
                }
                let mut used = trust::tenants_signed_at_or_below(tx, &asked)?;
                drop(asked);
                Ok(forms
                    .into_keys()
                    .map(|tenant| {
                        let read = ChainKeyRead {
                            imported: imported.remove(&tenant).unwrap_or_default(),
                            ceilings: ceilings.remove(&tenant).unwrap_or_default(),
                            used: used.remove(&tenant).unwrap_or_default(),
                        };
                        (tenant, read)
                    })
                    .collect())
            })
        })
    }
}
