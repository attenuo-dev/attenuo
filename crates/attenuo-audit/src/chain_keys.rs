//! The keys of the tenants' chains (ADR-0039 section 6, point 5; multi-tenancy plan PR 7): which
//! key signs the checkpoints and anchors of each tenant's chain, and which keys a checkpoint or
//! anchor of that chain must verify under to count. Both stores keep one, so the rules are the
//! same on SQLite and on Postgres.
//!
//! **Two modes.** Until the store is told to require them
//! ([`AuditChainsIn::chains_require_own_keys`](crate::AuditChainsIn::chains_require_own_keys)),
//! a chain that was never given keys is signed by the store's own signer and trusts the store's
//! keys, as in plan PR 5 (stores used without tenant keys: the store tests). A chain given keys
//! ([`AuditChainsIn::chain_set_signer`](crate::AuditChainsIn::chain_set_signer)) is signed by
//! its own key only, and only its own keys count for it. Once own keys are required (the server
//! requires them whenever it opens a store), a chain that was never given keys has no key: it
//! is signed by nothing, nothing of it counts as signed, and it fails closed at its bound. The
//! store's signer never signs a tenant's chain then, and the store's keys never count for one.
//!
//! **A chain with no key.** Given `None` (a tenant whose key cannot be read), a chain is signed
//! by nothing: its appends stop at its bound, the signer answers its waiters with
//! [`AuditError::NoCheckpointSigner`](crate::AuditError::NoCheckpointSigner), and the other
//! chains are not affected.
//!
//! **The default chain** is always the store's: its signer signs it and its keys count for it,
//! whatever this holds.
//!
//! **Ceilings.** On SQLite and in memory a chain's trust is the set of keys it was given,
//! exactly: a key left out counts for none of its checkpoints, old or new, and a key ceiling
//! (ADR-0037), a seq of the default chain, never applies to a tenant's chain. On Postgres
//! (schema 20) a chain's trust also holds the keys under a ceiling stored for that chain,
//! signed by one of its keys over bytes that name it, and used by that chain
//! (`PostgresAudit::chain_apply_trust`). Without such a row a tenant keeps its retired keys
//! among its verifying keys for as long as its old checkpoints must verify.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use attenuo_core::TenantId;
use attenuo_token::DetachedSigner;

use crate::checkpoint::CheckpointTrust;

/// What one tenant's chain was given.
pub(crate) struct ChainKey<T> {
    /// The key that signs it; `None`: nothing signs it. Only when [`set`](Self::set).
    pub(crate) signer: Option<DetachedSigner>,
    /// Whether a signer (or none) was given: a chain given a trust only is signed as a chain
    /// never given keys (the store's signer until own keys are required, then nothing).
    pub(crate) set: bool,
    /// The keys a checkpoint or anchor of it must verify under.
    pub(crate) trust: Arc<T>,
}

/// Who signs a tenant's chain.
pub(crate) enum ChainSigner {
    /// The store's own signer (a chain never given keys, own keys not required).
    Store,
    /// The chain's own key.
    Own(DetachedSigner),
    /// Nothing: the chain has no key.
    None,
}

/// The keys of every tenant's chain (see the module docs). `T` is the store's trust: what a
/// checkpoint is verified against.
pub(crate) struct ChainKeys<T> {
    own_only: AtomicBool,
    /// Held by every change of a chain's keys, the store's own chain's included, from its
    /// check that no other chain holds the key ([`check_kids`]) to its swap: two changes that
    /// give one key to two chains cannot both pass the check.
    changing: Mutex<()>,
    chains: RwLock<BTreeMap<TenantId, ChainKey<T>>>,
    /// The trust of a chain with no keys: nothing.
    nothing: Arc<T>,
}

impl<T: Default> Default for ChainKeys<T> {
    fn default() -> Self {
        Self {
            own_only: AtomicBool::new(false),
            changing: Mutex::new(()),
            chains: RwLock::new(BTreeMap::new()),
            nothing: Arc::new(T::default()),
        }
    }
}

impl<T> std::fmt::Debug for ChainKeys<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let chains = self.chains.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ChainKeys")
            .field("own_only", &self.own_only.load(Ordering::SeqCst))
            .field(
                "chains",
                &chains
                    .iter()
                    .map(|(t, k)| (t.as_str(), k.signer.as_ref().map(DetachedSigner::kid)))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl<T: Default> ChainKeys<T> {
    /// From now on, a chain never given keys has none.
    pub(crate) fn require_own(&self) {
        self.own_only.store(true, Ordering::SeqCst);
    }

    /// Whether own keys are required.
    pub(crate) fn own_required(&self) -> bool {
        self.own_only.load(Ordering::SeqCst)
    }

    /// Hold off every other change of a chain's keys (see the field `changing`). Taken before
    /// any other lock of the store, and never while one is held.
    pub(crate) fn changing(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every `kid` each chain given keys signs with or trusts, by tenant: its own signer and
    /// `trust_kids` of it (what the store reads as its trust).
    pub(crate) fn kids_by_chain(
        &self,
        trust_kids: impl Fn(&TenantId) -> Vec<String>,
    ) -> BTreeMap<TenantId, BTreeSet<String>> {
        self.given()
            .into_iter()
            .map(|t| {
                let mut kids: BTreeSet<String> = trust_kids(&t).into_iter().collect();
                kids.extend(self.own_kid(&t));
                (t, kids)
            })
            .collect()
    }

    /// Who signs the chain of `tenant` now.
    pub(crate) fn signer_for(&self, tenant: &TenantId) -> ChainSigner {
        if tenant.is_default() {
            return ChainSigner::Store;
        }
        let chains = self.chains.read().unwrap_or_else(PoisonError::into_inner);
        match chains.get(tenant).filter(|k| k.set) {
            Some(ChainKey {
                signer: Some(s), ..
            }) => ChainSigner::Own(s.clone()),
            Some(_) => ChainSigner::None,
            None if self.own_required() => ChainSigner::None,
            None => ChainSigner::Store,
        }
    }

    /// Whether the chain of `tenant` was given keys, or has none because own keys are
    /// required: either way the store's signer and keys are not its.
    pub(crate) fn is_own(&self, tenant: &TenantId) -> bool {
        !tenant.is_default()
            && (self.own_required()
                || self
                    .chains
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains_key(tenant))
    }

    /// What a checkpoint or anchor of the chain of `tenant` must verify under: its own trust,
    /// nothing for a chain with no keys while own keys are required, `store` otherwise.
    pub(crate) fn trust_of(&self, tenant: &TenantId, store: &Arc<T>) -> Arc<T> {
        if tenant.is_default() {
            return Arc::clone(store);
        }
        let chains = self.chains.read().unwrap_or_else(PoisonError::into_inner);
        match chains.get(tenant) {
            Some(k) => Arc::clone(&k.trust),
            None if self.own_required() => Arc::clone(&self.nothing),
            None => Arc::clone(store),
        }
    }

    /// Hold the keys as they are: a swap ([`set_signer`](Self::set_signer)) waits until the
    /// guard is dropped. A transaction that stores a checkpoint or anchor of a tenant's chain
    /// holds it from its `kid` check to its commit, as the store's own signer is held.
    pub(crate) fn hold(&self) -> RwLockReadGuard<'_, BTreeMap<TenantId, ChainKey<T>>> {
        self.chains.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `kid` that signs the chain of `tenant` in `held` (see [`hold`](Self::hold)):
    /// `Some(kid)` of its own key, `None` for a chain with no key; `store_kid` for a chain the
    /// store's signer signs.
    pub(crate) fn kid_in(
        &self,
        held: &BTreeMap<TenantId, ChainKey<T>>,
        tenant: &TenantId,
        store_kid: &str,
    ) -> Option<String> {
        if tenant.is_default() {
            return Some(store_kid.to_owned());
        }
        match held.get(tenant).filter(|k| k.set) {
            Some(k) => k.signer.as_ref().map(DetachedSigner::kid),
            None if self.own_required() => None,
            None => Some(store_kid.to_owned()),
        }
    }

    /// Sign the chain of `tenant` with `signer` from now on (`None`: with nothing). Waits for
    /// the transactions that hold the keys ([`hold`](Self::hold)). Returns the `kid` of the
    /// chain's own key it replaces, if it had one. A chain first given keys here trusts
    /// `trust` (made by the caller from the signer) until a trust is applied.
    pub(crate) fn set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<DetachedSigner>,
        trust: impl FnOnce() -> T,
    ) -> Option<String> {
        let mut chains = self.chains.write().unwrap_or_else(PoisonError::into_inner);
        match chains.get_mut(tenant) {
            Some(k) => {
                k.set = true;
                std::mem::replace(&mut k.signer, signer).map(|s| s.kid())
            }
            None => {
                chains.insert(
                    tenant.clone(),
                    ChainKey {
                        signer,
                        set: true,
                        trust: Arc::new(trust()),
                    },
                );
                None
            }
        }
    }

    /// The chain of `tenant`'s trust, made if it has none yet (a chain then has its own trust,
    /// and is signed as a chain never given keys until a signer is set).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn trust_entry(&self, tenant: &TenantId) -> Arc<T> {
        let mut chains = self.chains.write().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            &chains
                .entry(tenant.clone())
                .or_insert_with(|| ChainKey {
                    signer: None,
                    set: false,
                    trust: Arc::new(T::default()),
                })
                .trust,
        )
    }

    /// The trust the chain of `tenant` was given, if it was given keys.
    pub(crate) fn given_trust(&self, tenant: &TenantId) -> Option<Arc<T>> {
        self.chains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
            .map(|k| Arc::clone(&k.trust))
    }

    /// The keys of every chain that was given keys, as [`KeyHolders`]; `state` answers what a
    /// store's trust holds.
    pub(crate) fn holders(&self, state: impl Fn(&T) -> CheckpointTrust) -> KeyHolders {
        let mut holders = KeyHolders::default();
        for (t, k) in &*self.hold() {
            let signer = k.signer.as_ref().map(DetachedSigner::kid);
            holders.renew(t, &state(&k.trust), signer);
        }
        holders
    }

    /// The tenants whose chain was given keys (a signer, none, or a trust).
    pub(crate) fn given(&self) -> Vec<TenantId> {
        self.chains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// The `kid` of the chain's own key, `None` when it has none (or was never given keys).
    pub(crate) fn own_kid(&self, tenant: &TenantId) -> Option<String> {
        self.chains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
            .and_then(|k| k.signer.as_ref().map(DetachedSigner::kid))
    }

    /// The chain's own signer's `kid` and raw public key, when it has one.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn own_signer_key(&self, tenant: &TenantId) -> Option<(String, Vec<u8>)> {
        self.chains
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
            .and_then(|k| k.signer.as_ref().map(|s| (s.kid(), s.public_key())))
    }
}

/// How a chain holds a key: see [`KeyHolders`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Held {
    /// The chain signs with it.
    pub(crate) signs: bool,
    /// The chain trusts it with no ceiling, for its own rows or as a source store's key.
    pub(crate) listed: bool,
    /// The chain trusts it under a ceiling (Postgres).
    pub(crate) capped: bool,
}

/// Which chains hold each key: made from the keys in force at the beginning of one change
/// ([`ChainKeys::changing`] held), and renewed for each chain that takes or loses a key in it
/// ([`renew`](Self::renew)). It lives no longer than the change, so it is never older than the
/// keys in force. A change of many chains looks a key up here, not in the keys of every chain.
#[derive(Debug, Default)]
pub(crate) struct KeyHolders {
    by_kid: BTreeMap<String, BTreeMap<TenantId, Held>>,
    of: BTreeMap<TenantId, Vec<String>>,
}

impl KeyHolders {
    /// Put `trust` and `signer`, what the chain of `tenant` has now, in place of what it had.
    pub(crate) fn renew(
        &mut self,
        tenant: &TenantId,
        trust: &CheckpointTrust,
        signer: Option<String>,
    ) {
        for kid in self.of.remove(tenant).unwrap_or_default() {
            if let Some(holders) = self.by_kid.get_mut(&kid) {
                holders.remove(tenant);
                if holders.is_empty() {
                    self.by_kid.remove(&kid);
                }
            }
        }
        let mut now: BTreeMap<String, Held> = BTreeMap::new();
        for kid in trust.kids() {
            let held = now.entry(kid.to_owned()).or_default();
            held.capped = trust.ceiling(kid).is_some();
            held.listed = !held.capped;
        }
        if let Some(kid) = signer {
            now.entry(kid).or_default().signs = true;
        }
        self.of
            .insert(tenant.clone(), now.keys().cloned().collect());
        for (kid, held) in now {
            self.by_kid
                .entry(kid)
                .or_default()
                .insert(tenant.clone(), held);
        }
    }

    /// The chains other than `tenant`'s that hold `kid`, in the order of their names.
    pub(crate) fn others<'a>(
        &'a self,
        tenant: &'a TenantId,
        kid: &str,
    ) -> impl Iterator<Item = (&'a TenantId, Held)> + 'a {
        self.by_kid
            .get(kid)
            .into_iter()
            .flatten()
            .filter(move |(t, _)| *t != tenant)
            .map(|(t, held)| (t, *held))
    }

    /// Refuse `kids` for the chain of `tenant` when one is a key of `store`, the keys of the
    /// store's own chain, or of another chain, as [`check_kids`] does. A key another chain holds
    /// under a ceiling counts only when `capped` is set.
    ///
    /// # Errors
    ///
    /// [`AuditError::KeyOfAnotherChain`](crate::AuditError::KeyOfAnotherChain).
    pub(crate) fn check_kids(
        &self,
        tenant: &TenantId,
        kids: &[String],
        store: &BTreeSet<String>,
        capped: bool,
    ) -> Result<(), crate::AuditError> {
        check_kids(tenant, kids, store, |kid| {
            self.others(tenant, kid)
                .find(|(_, h)| h.signs || h.listed || (capped && h.capped))
                .map(|(t, _)| t)
        })
    }
}

/// Refuse `kids` for the chain of `tenant` when another chain signs with or trusts one of
/// them ([`AuditError::KeyOfAnotherChain`]): for a tenant's chain, the store's own chain
/// (`store`, its signer and the keys it trusts) and every other tenant's chain (`holder` answers
/// the first one that holds a key); for the default chain, every tenant's chain. The caller
/// checks that own keys are required.
fn check_kids<'a>(
    tenant: &TenantId,
    kids: &[String],
    store: &BTreeSet<String>,
    holder: impl Fn(&str) -> Option<&'a TenantId>,
) -> Result<(), crate::AuditError> {
    for kid in kids {
        if !tenant.is_default() && store.contains(kid) {
            return Err(crate::AuditError::KeyOfAnotherChain(format!(
                "the key `{kid}` given to the chain of tenant `{tenant}` is a key of the store's \
                 own chain"
            )));
        }
        if let Some(other) = holder(kid) {
            let whose = if tenant.is_default() {
                "the store's own chain".to_owned()
            } else {
                format!("the chain of tenant `{tenant}`")
            };
            return Err(crate::AuditError::KeyOfAnotherChain(format!(
                "the key `{kid}` given to {whose} is a key of the chain of tenant `{other}`"
            )));
        }
    }
    Ok(())
}

impl ChainKeys<CheckpointTrust> {
    /// [`ChainKeys::set_signer`] for a store whose trust is a plain [`CheckpointTrust`] (SQLite,
    /// memory): the chain's trust gains the new signer's key.
    pub(crate) fn set_signer_plain(
        &self,
        tenant: &TenantId,
        signer: Option<DetachedSigner>,
    ) -> Option<String> {
        let own = signer.as_ref().map(|s| (s.kid(), s.public_key()));
        let old = self.set_signer(tenant, signer, CheckpointTrust::default);
        if let Some((kid, key)) = own {
            let mut chains = self.chains.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(k) = chains.get_mut(tenant) {
                k.trust = Arc::new((*k.trust).clone().with_key(kid, key));
            }
        }
        old
    }

    /// Put `plan` in force for the chain of `tenant`, its own signer's key added.
    pub(crate) fn put_trust(&self, tenant: &TenantId, plan: CheckpointTrust) {
        let plan = plan.without_ceilings();
        let mut chains = self.chains.write().unwrap_or_else(PoisonError::into_inner);
        let k = chains.entry(tenant.clone()).or_insert_with(|| ChainKey {
            signer: None,
            set: false,
            trust: Arc::new(CheckpointTrust::default()),
        });
        let plan = match &k.signer {
            Some(s) => plan.with_key(s.kid(), s.public_key()),
            None => plan,
        };
        k.trust = Arc::new(plan);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_key() -> (String, Vec<u8>) {
        let s = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer();
        (s.kid(), s.public_key())
    }

    /// A plan put in force for a tenant's chain loses every key under a ceiling: a ceiling is
    /// a seq of the default chain and says nothing of the tenant's seqs.
    #[test]
    fn a_chain_trust_put_in_force_has_no_key_under_a_ceiling() {
        let keys = ChainKeys::<CheckpointTrust>::default();
        let t = TenantId::parse("acme").unwrap();
        let ((capped, a), (free, b)) = (raw_key(), raw_key());
        let mut plan = CheckpointTrust::default()
            .with_key(capped.clone(), a)
            .with_key(free.clone(), b);
        plan.ceilings.insert(capped, 7);
        keys.put_trust(&t, plan);
        let trust = keys.trust_of(&t, &Arc::new(CheckpointTrust::default()));
        assert_eq!(trust.kids().collect::<Vec<_>>(), vec![free.as_str()]);
        assert_eq!(trust.ceilings().count(), 0);
    }
}
