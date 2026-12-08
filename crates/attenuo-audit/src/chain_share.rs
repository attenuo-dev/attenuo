//! Each tenant's share of the audit writer (ADR-0039 section 8, "Audit writer queue"; plan
//! PR 11).
//!
//! The writer is one for the whole store: on SQLite one thread with one bounded queue
//! (`[audit] append_queue_max`), on Postgres the store's connection pool. Without a share, one
//! tenant that appends faster than the writer can write fills the queue (SQLite) or holds
//! every connection while it waits for its own chain's head (Postgres), and every other
//! tenant's append is refused or waits behind it.
//!
//! [`ChainShares`] holds a cap for each chain of a tenant other than the default: at most that
//! many of the chain's appends may be waiting for the writer or being written at once. It also
//! holds one cap for all those chains together ([`ChainShares::set_tenants_total`]), below the
//! writer's whole, so that the tenants together always leave room for the default chain, even
//! when several of them are at their shares. One more append past either cap is refused at once
//! with [`AuditError::Overloaded`] ([`SHARE_FULL`]), before it takes a place in the queue or a
//! connection, and its caller fails closed. The platform sets the caps (the server sets one for
//! each tenant it serves, from `[tenancy] audit_queue_max` and the tenant's own `[limits]`). A
//! chain with no cap (the default chain, a tenant the server never set one for) is not limited
//! by a share, only by the writer's own bounds.
//!
//! A revocation is never refused for its share: an append that may use the slack at the
//! chain's bound ([`ChainOptions::slack`](crate::ChainOptions)) is let through, as the bound
//! lets it through, so that a tenant's flood cannot hold off a revocation of its leases. Such
//! appends are not counted either, and on Postgres take no place among the tenant's
//! connections. They are the records of an operator's action that changed something (a lease
//! revocation, a keys reload, a reload that only removes or narrows entries, a budget refund),
//! sent by an admin of the platform or of that tenant; nothing an agent or an unauthenticated
//! caller can cause uses them. Only the writer's own bounds and the in-flight caps of the admin
//! routes that send them hold them back.
//!
//! On Postgres an append also takes a place among the tenant's connections
//! (`postgres::TenantConns`), before it asks the pool for one: a chain whose appends wait on
//! its head row hold at most that bound of the pool. A wait on the head row is bounded by the
//! store's lock and statement timeouts.
//!
//! The share is counted by a guard ([`ShareHold`]), taken before the append and given back when
//! the append returns, panics or is abandoned: a count is never left held, and never goes
//! below zero. A tenant the platform no longer serves keeps its share, with its count, for as
//! long as appends hold it ([`ChainShares::retain`]), so that serving it again at once gives it
//! the same share, never a second one beside the places still held.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_core::TenantId;

use crate::chain::ChainRef;
use crate::error::AuditError;

/// The answer of an append refused for its chain's share, or for the share of all tenants.
pub const SHARE_FULL: &str = "the tenant's share of the audit writer is full";

/// The answer of a call of a tenant refused because the tenant, or all tenants together, hold
/// their bound of the store's connections (Postgres).
pub const CONNECTIONS_FULL: &str = "the tenant's share of the store's connections is full";

/// Whether an [`AuditError::Overloaded`] reason is a tenant's share refusing it
/// ([`SHARE_FULL`] or [`CONNECTIONS_FULL`]): an overload of one tenant, not a fault of the
/// store.
pub fn is_tenant_share(reason: &str) -> bool {
    reason == SHARE_FULL || reason == CONNECTIONS_FULL
}

/// The shares of the chains of the tenants other than the default (see the module docs).
#[derive(Debug)]
pub struct ChainShares {
    by_tenant: Mutex<BTreeMap<TenantId, Arc<ChainShare>>>,
    /// The places of all tenants' chains together.
    total: Arc<Places>,
}

impl Default for ChainShares {
    fn default() -> Self {
        Self {
            by_tenant: Mutex::new(BTreeMap::new()),
            total: Arc::new(Places::new(usize::MAX)),
        }
    }
}

/// A count of places held and its cap.
#[derive(Debug)]
struct Places {
    cap: AtomicUsize,
    held: AtomicUsize,
}

impl Places {
    fn new(cap: usize) -> Self {
        Self {
            cap: AtomicUsize::new(cap.max(1)),
            held: AtomicUsize::new(0),
        }
    }

    /// Take one place if the count is below the cap.
    fn try_take(&self) -> bool {
        let cap = self.cap.load(Ordering::Acquire);
        let mut held = self.held.load(Ordering::Acquire);
        loop {
            if held >= cap {
                return false;
            }
            match self.held.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(now) => held = now,
            }
        }
    }

    /// Give back one place taken by [`Places::try_take`].
    fn give_back(&self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The share of one tenant's chain.
#[derive(Debug)]
pub struct ChainShare {
    places: Places,
    /// Whether the platform serves the tenant now.
    served: AtomicBool,
    /// Appends refused for the share so far.
    refused: AtomicU64,
}

impl ChainShare {
    fn new(cap: usize) -> Self {
        Self {
            places: Places::new(cap),
            served: AtomicBool::new(true),
            refused: AtomicU64::new(0),
        }
    }

    /// The cap.
    pub fn cap(&self) -> usize {
        self.places.cap.load(Ordering::Acquire)
    }

    /// Appends holding the share now.
    pub fn held(&self) -> usize {
        self.places.held.load(Ordering::Acquire)
    }

    /// Appends refused for the share so far.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// One place of a chain's share and of the tenants' total, given back when dropped.
#[derive(Debug)]
pub struct ShareHold {
    share: Arc<ChainShare>,
    total: Arc<Places>,
}

impl ShareHold {
    /// The share this place is of.
    pub fn share(&self) -> &ChainShare {
        &self.share
    }
}

impl Drop for ShareHold {
    fn drop(&mut self) {
        // Each hold took one place of each once, so neither goes below zero.
        self.total.give_back();
        self.share.places.give_back();
    }
}

impl ChainShares {
    /// Set the cap of `tenant`'s chain (at least 1) and mark it served, keeping its count;
    /// the default tenant has no share and is ignored.
    pub fn set(&self, tenant: &TenantId, cap: usize) {
        if tenant.is_default() {
            return;
        }
        let mut map = self.lock();
        match map.get(tenant) {
            Some(s) => {
                s.places.cap.store(cap.max(1), Ordering::Release);
                s.served.store(true, Ordering::Release);
            }
            None => {
                map.insert(tenant.clone(), Arc::new(ChainShare::new(cap)));
            }
        }
    }

    /// Set the cap of all tenants' chains together (at least 1). Places held past a lower cap
    /// stay held; no new one is given until the count is below it.
    pub fn set_tenants_total(&self, cap: usize) {
        self.total.cap.store(cap.max(1), Ordering::Release);
    }

    /// The cap of all tenants' chains together.
    pub fn tenants_total(&self) -> usize {
        self.total.cap.load(Ordering::Acquire)
    }

    /// The places all tenants' chains hold now.
    pub fn tenants_held(&self) -> usize {
        self.total.held.load(Ordering::Acquire)
    }

    /// Stop serving the share of every tenant `keep` refuses: one that no append holds is
    /// dropped, one still held is kept, with its cap and count, until it is not held at a
    /// later call (or the tenant is served again with [`ChainShares::set`]).
    pub fn retain(&self, keep: &dyn Fn(&TenantId) -> bool) {
        self.lock().retain(|t, s| {
            if keep(t) {
                return true;
            }
            s.served.store(false, Ordering::Release);
            s.held() > 0
        });
    }

    /// The share of `tenant`'s chain, when it has one (served or still held).
    pub fn get(&self, tenant: &TenantId) -> Option<Arc<ChainShare>> {
        self.lock().get(tenant).cloned()
    }

    /// The tenants served now that have a share.
    pub fn tenants(&self) -> Vec<TenantId> {
        self.lock()
            .iter()
            .filter(|(_, s)| s.served.load(Ordering::Acquire))
            .map(|(t, _)| t.clone())
            .collect()
    }

    /// A place of the share of `chain` for one append, or `None` when the append is not
    /// limited by a share (the default chain, a chain with no share, an append that may use
    /// the slack).
    ///
    /// # Errors
    ///
    /// [`AuditError::Overloaded`] ([`SHARE_FULL`]) when the chain's cap of appends, or the
    /// tenants' total, hold it already.
    pub fn hold(&self, chain: &ChainRef, slack: bool) -> Result<Option<ShareHold>, AuditError> {
        if slack {
            return Ok(None);
        }
        let Some(tenant) = chain.tenant() else {
            return Ok(None);
        };
        let Some(share) = self.get(tenant) else {
            return Ok(None);
        };
        // The tenant's own place first, so that a tenant at its share takes nothing of the
        // total; then the total, giving the own place back when that is full.
        if !share.places.try_take() {
            share.refused.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded(SHARE_FULL));
        }
        if !self.total.try_take() {
            share.places.give_back();
            share.refused.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded(SHARE_FULL));
        }
        Ok(Some(ShareHold {
            share,
            total: Arc::clone(&self.total),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, Arc<ChainShare>>> {
        self.by_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    #[test]
    fn a_share_refuses_past_its_cap_and_gives_back_on_drop() {
        let shares = ChainShares::default();
        let (a, b) = (t("alpha"), t("beta"));
        shares.set(&a, 2);
        let chain_a = ChainRef::of(&a);
        let one = shares.hold(&chain_a, false).unwrap().unwrap();
        let two = shares.hold(&chain_a, false).unwrap().unwrap();
        assert!(matches!(
            shares.hold(&chain_a, false),
            Err(AuditError::Overloaded(SHARE_FULL))
        ));
        assert_eq!(shares.get(&a).unwrap().refused(), 1);
        // Another chain, a chain with no share, the default chain and a revocation pass.
        assert!(shares.hold(&ChainRef::of(&b), false).unwrap().is_none());
        assert!(shares
            .hold(&ChainRef::default_chain(), false)
            .unwrap()
            .is_none());
        assert!(shares.hold(&chain_a, true).unwrap().is_none());
        drop(one);
        let three = shares.hold(&chain_a, false).unwrap().unwrap();
        drop((two, three));
        assert_eq!(shares.get(&a).unwrap().held(), 0);
        assert_eq!(shares.tenants_held(), 0);
    }

    /// Two tenants each below their own share are held to the total together, and a place
    /// refused for the total takes nothing of the tenant's own share.
    #[test]
    fn the_tenants_together_are_held_to_their_total() {
        let shares = ChainShares::default();
        let (a, b) = (t("alpha"), t("beta"));
        shares.set(&a, 4);
        shares.set(&b, 4);
        shares.set_tenants_total(6);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(shares.hold(&ChainRef::of(&a), false).unwrap().unwrap());
        }
        for _ in 0..2 {
            held.push(shares.hold(&ChainRef::of(&b), false).unwrap().unwrap());
        }
        assert!(matches!(
            shares.hold(&ChainRef::of(&b), false),
            Err(AuditError::Overloaded(SHARE_FULL))
        ));
        assert_eq!(
            shares.get(&b).unwrap().held(),
            2,
            "the refused place was given back"
        );
        assert_eq!(shares.tenants_held(), 6);
        // The default chain and a revocation are not counted.
        assert!(shares
            .hold(&ChainRef::default_chain(), false)
            .unwrap()
            .is_none());
        assert!(shares.hold(&ChainRef::of(&b), true).unwrap().is_none());
        held.pop();
        assert!(shares.hold(&ChainRef::of(&b), false).unwrap().is_some());
        drop(held);
        assert_eq!(shares.tenants_held(), 0);
    }

    /// A tenant no longer served keeps its share while it is held, so serving it again gives
    /// the same share with its count, never a second one; once not held it is dropped.
    #[test]
    fn a_share_held_when_its_tenant_goes_is_kept_until_given_back() {
        let shares = ChainShares::default();
        let a = t("alpha");
        shares.set(&a, 1);
        let held = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        shares.retain(&|_| false);
        assert!(shares.tenants().is_empty());
        let kept = shares.get(&a).expect("kept while held");
        // Its requests still in flight are held to it.
        assert!(shares.hold(&ChainRef::of(&a), false).is_err());
        shares.set(&a, 1);
        assert!(Arc::ptr_eq(&kept, &shares.get(&a).unwrap()));
        assert!(
            shares.hold(&ChainRef::of(&a), false).is_err(),
            "the old place still counts"
        );
        drop(held);
        assert_eq!(kept.held(), 0);
        shares.retain(&|_| false);
        assert!(shares.get(&a).is_none(), "dropped once not held");
    }

    #[test]
    fn a_panic_while_holding_gives_the_place_back() {
        let shares = Arc::new(ChainShares::default());
        let a = t("alpha");
        shares.set(&a, 1);
        let s = Arc::clone(&shares);
        let a2 = a.clone();
        let r = std::thread::spawn(move || {
            let _held = s.hold(&ChainRef::of(&a2), false).unwrap();
            panic!("an append that panics");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(shares.get(&a).unwrap().held(), 0);
        assert_eq!(shares.tenants_held(), 0);
        assert!(shares.hold(&ChainRef::of(&a), false).unwrap().is_some());
    }

    #[test]
    fn the_default_tenant_has_no_share() {
        let shares = ChainShares::default();
        shares.set(&TenantId::default_tenant(), 1);
        assert!(shares.tenants().is_empty());
    }
}
