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
//! many of the chain's appends may be waiting for the writer or being written at once. One more
//! is refused at once with [`AuditError::Overloaded`], before it takes a place in the queue or
//! a connection, and its caller fails closed as for a full queue. The platform sets the caps
//! (the server sets one for each tenant it serves, from `[tenancy] audit_queue_max` and the
//! tenant's own `[limits]`, and drops the caps of a tenant it no longer serves). A chain with no
//! cap (the default chain, a tenant the server did not set one for) is not limited by a share,
//! only by the writer's own bounds.
//!
//! A revocation is never refused for its share: an append that may use the slack at the
//! chain's bound ([`ChainOptions::slack`](crate::ChainOptions)) is let through, as the bound
//! lets it through, so that a tenant's flood cannot hold off a revocation of its leases.
//!
//! The share is counted by a guard ([`ShareHold`]), taken before the append and given back when
//! the append returns, panics or is abandoned: a count is never left held, and never goes
//! below zero.
//!
//! Each share also has a turn ([`ChainShare::turn`]): on Postgres only one append of a chain at
//! a time takes a connection and the chain's head; the others wait in the process, holding no
//! connection, so that the pool stays open to the other chains. The appends of one chain are
//! written one at a time anyway, on the lock of the chain's head row.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_core::TenantId;

use crate::chain::ChainRef;
use crate::error::AuditError;

/// The answer of an append refused for its chain's share.
pub const SHARE_FULL: &str = "the tenant's share of the audit writer is full";

/// The shares of the chains of the tenants other than the default (see the module docs).
#[derive(Debug, Default)]
pub struct ChainShares {
    by_tenant: Mutex<BTreeMap<TenantId, Arc<ChainShare>>>,
}

/// The share of one tenant's chain.
#[derive(Debug)]
pub struct ChainShare {
    /// Appends that may wait for the writer or be written at once.
    cap: AtomicUsize,
    /// Appends holding the share now.
    held: AtomicUsize,
    /// Appends refused for the share so far.
    refused: AtomicU64,
    /// The chain's turn at a connection (Postgres).
    turn: Mutex<()>,
}

impl ChainShare {
    fn new(cap: usize) -> Self {
        Self {
            cap: AtomicUsize::new(cap.max(1)),
            held: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            turn: Mutex::new(()),
        }
    }

    /// The cap.
    pub fn cap(&self) -> usize {
        self.cap.load(Ordering::Acquire)
    }

    /// Appends holding the share now.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// Appends refused for the share so far.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Take one place of the share, if one is free.
    ///
    /// # Errors
    ///
    /// [`AuditError::Overloaded`] ([`SHARE_FULL`]) when `cap` appends hold it already.
    pub fn try_hold(self: &Arc<Self>) -> Result<ShareHold, AuditError> {
        let cap = self.cap();
        let mut held = self.held.load(Ordering::Acquire);
        loop {
            if held >= cap {
                self.refused.fetch_add(1, Ordering::Relaxed);
                return Err(AuditError::Overloaded(SHARE_FULL));
            }
            match self.held.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(ShareHold(Arc::clone(self))),
                Err(now) => held = now,
            }
        }
    }

    /// Wait for the chain's turn at a connection (see the module docs). A turn whose holder
    /// panicked is free: it guards no data.
    pub fn turn(&self) -> std::sync::MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One place of a chain's share, given back when dropped.
#[derive(Debug)]
pub struct ShareHold(Arc<ChainShare>);

impl ShareHold {
    /// The share this place is of.
    pub fn share(&self) -> &ChainShare {
        &self.0
    }
}

impl Drop for ShareHold {
    fn drop(&mut self) {
        // Each hold was counted once by `try_hold`, so this never goes below zero.
        self.0.held.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ChainShares {
    /// Set the cap of `tenant`'s chain (at least 1), keeping its count; the default tenant has
    /// no share and is ignored.
    pub fn set(&self, tenant: &TenantId, cap: usize) {
        if tenant.is_default() {
            return;
        }
        let mut map = self.lock();
        match map.get(tenant) {
            Some(s) => s.cap.store(cap.max(1), Ordering::Release),
            None => {
                map.insert(tenant.clone(), Arc::new(ChainShare::new(cap)));
            }
        }
    }

    /// Drop the share of every tenant `keep` refuses. An append that holds a place of a
    /// dropped share gives it back to that share, never to a later one.
    pub fn retain(&self, keep: &dyn Fn(&TenantId) -> bool) {
        self.lock().retain(|t, _| keep(t));
    }

    /// The share of `tenant`'s chain, when it has one.
    pub fn get(&self, tenant: &TenantId) -> Option<Arc<ChainShare>> {
        self.lock().get(tenant).cloned()
    }

    /// The tenants that have a share.
    pub fn tenants(&self) -> Vec<TenantId> {
        self.lock().keys().cloned().collect()
    }

    /// A place of the share of `chain` for one append, or `None` when the append is not
    /// limited by a share (the default chain, a chain with no share, an append that may use
    /// the slack).
    ///
    /// # Errors
    ///
    /// As [`ChainShare::try_hold`].
    pub fn hold(&self, chain: &ChainRef, slack: bool) -> Result<Option<ShareHold>, AuditError> {
        if slack {
            return Ok(None);
        }
        let Some(tenant) = chain.tenant() else {
            return Ok(None);
        };
        match self.get(tenant) {
            Some(share) => share.try_hold().map(Some),
            None => Ok(None),
        }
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
    }

    #[test]
    fn a_hold_of_a_dropped_share_never_counts_in_a_new_one() {
        let shares = ChainShares::default();
        let a = t("alpha");
        shares.set(&a, 1);
        let held = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        shares.retain(&|_| false);
        assert!(shares.get(&a).is_none());
        shares.set(&a, 1);
        // The new share is free, and the old hold gives back to the old share only.
        let fresh = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        drop(held);
        assert_eq!(shares.get(&a).unwrap().held(), 1);
        drop(fresh);
        assert_eq!(shares.get(&a).unwrap().held(), 0);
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
        assert!(shares.hold(&ChainRef::of(&a), false).unwrap().is_some());
    }

    #[test]
    fn the_default_tenant_has_no_share() {
        let shares = ChainShares::default();
        shares.set(&TenantId::default_tenant(), 1);
        assert!(shares.tenants().is_empty());
    }
}
