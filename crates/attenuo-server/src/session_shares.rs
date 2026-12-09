//! Each tenant's share of `[proxy] max_sessions` (ADR-0039 section 8): the MCP session
//! bindings the proxies of the default tenant and of the other tenants may hold.
//!
//! With tenancy on, every proxy counts its bindings in pools of `attenuo_proxy::SessionPool`:
//!
//! - the **whole**, `[proxy] max_sessions`, which the default tenant's proxy counts in, and
//!   so does every other tenant's;
//! - the **tenants' total**, inside the whole: what all tenants other than the default may hold
//!   together, the whole less a reserve of one eighth ([`crate::config::tenants_total`]), so
//!   any number of tenants at their shares leave that reserve to the default tenant;
//! - one **share** per tenant, inside the tenants' total: `[tenancy] max_sessions`, its
//!   `[tenancy.overrides.<tenant>]`, or by default an even part of the tenants' total.
//!
//! A binding takes a place in every pool of its chain or in none, and a refusal is the answer
//! a full registry gives (`503 session_registry_full`). The places are held by the binding and
//! given back when it is removed, expires, or its proxy is dropped (a guard, so also on a
//! panic). The share is kept by tenant name, not by proxy: the proxy of a state that was
//! rebuilt still counts in the same share until it is dropped, so a tenant never holds two
//! shares at once. A changed share is set in place: a lower one ends no live binding and
//! admits no new one until the tenant holds fewer than it.
//!
//! A binding that expires gives its places back when its own proxy next binds or checks a
//! session, or at the next run of the lease maintenance timer (`[leases]
//! maintenance_interval_seconds`), which sweeps every proxy counted here
//! ([`SessionShares::sweep`]), whichever comes first.
//!
//! With tenancy off nothing here is used: the default tenant's proxy has no pool and is
//! bounded by `[proxy] max_sessions` alone, as before.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use attenuo_proxy::SessionPool;

/// The session pools of one server ([`crate::session_shares`]).
pub(crate) struct SessionShares {
    /// `[proxy] max_sessions`.
    whole: Arc<SessionPool>,
    /// What all tenants other than the default may hold together, inside `whole`.
    tenants: Arc<SessionPool>,
    /// Each tenant's share, inside `tenants`, by name. A share is kept while a proxy holds it
    /// (so a rebuilt tenant's old proxy and new one count in one share) or while the tenant
    /// is served.
    shares: Mutex<BTreeMap<String, Arc<SessionPool>>>,
    /// The size of the share a tenant gets when its proxy is built before its share is set
    /// ([`SessionShares::set_default_share`]); 1 until the platform sets it.
    default_share: AtomicUsize,
}

impl std::fmt::Debug for SessionShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionShares")
            .field("whole", &self.whole.most())
            .field("tenants", &self.tenants.most())
            .finish_non_exhaustive()
    }
}

impl SessionShares {
    /// The pools of a server whose `[proxy] max_sessions` is `max_sessions`.
    pub(crate) fn new(max_sessions: usize) -> Self {
        let whole = SessionPool::named("whole", None, max_sessions);
        let total = usize::try_from(crate::config::tenants_total(
            u64::try_from(max_sessions).unwrap_or(u64::MAX),
        ))
        .unwrap_or(usize::MAX);
        let tenants = SessionPool::named("tenants_total", Some(&whole), total);
        Self {
            whole,
            tenants,
            shares: Mutex::new(BTreeMap::new()),
            default_share: AtomicUsize::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<SessionPool>>> {
        self.shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The whole: the pool the default tenant's proxy counts in with tenancy on.
    pub(crate) fn whole(&self) -> Arc<SessionPool> {
        Arc::clone(&self.whole)
    }

    /// What all tenants other than the default may hold together.
    pub(crate) fn tenants_total(&self) -> usize {
        self.tenants.most()
    }

    /// The share of the tenant `name` (never the default tenant), for its proxy: the one it
    /// has, or, for a tenant whose share is not set yet (its proxy built between a tenants
    /// reload's swap and its call to set the shares), one of the default size or of `cap`,
    /// the tenant's own upper bound (its override or its `[limits] max_sessions`), whichever
    /// is smaller; never none. The next setting of the shares sets its size in place.
    ///
    /// Before the platform first sets the default size the share is 1, never an even part
    /// or the whole tenants' total. No proxy is built then: the shares are first set by
    /// `AppState::install_tenancy`, while the state is not yet shared, before any request.
    pub(crate) fn share_of(&self, name: &str, cap: u64) -> Arc<SessionPool> {
        let mut shares = self.lock();
        if let Some(s) = shares.get(name) {
            return Arc::clone(s);
        }
        let cap = usize::try_from(cap).unwrap_or(usize::MAX);
        let size = self.default_share.load(Ordering::Acquire).min(cap).max(1);
        let made = self.share(size);
        shares.insert(name.to_owned(), Arc::clone(&made));
        made
    }

    /// Put in force the shares of `served`, the tenants served now other than the default,
    /// each with its size: a share is set in place (a lower one ends no binding), a tenant new
    /// here gets one, and the share of a tenant not served is dropped once no proxy holds it.
    pub(crate) fn serve_shares(&self, served: &[(String, u64)]) {
        let mut shares = self.lock();
        // Only this map and the proxies hold a share: one held by the map alone has no
        // binding and no proxy left.
        shares.retain(|name, s| served.iter().any(|(n, _)| n == name) || Arc::strong_count(s) > 1);
        for (name, size) in served {
            let size = usize::try_from(*size).unwrap_or(usize::MAX);
            match shares.get(name) {
                Some(s) => s.set_most(size),
                None => {
                    shares.insert(name.clone(), self.share(size));
                }
            }
        }
    }

    /// A tenant's share of `size` places, inside the tenants' total.
    fn share(&self, size: usize) -> Arc<SessionPool> {
        SessionPool::named("tenant_share", Some(&self.tenants), size)
    }

    /// Drop the expired bindings of every proxy counted here: the default tenant's (in the
    /// whole) and each tenant's (in its share), so each gives its places back within one run
    /// of the lease maintenance timer, however quiet its proxy is.
    pub(crate) fn sweep(&self, now: std::time::Instant) {
        self.whole.sweep(now);
        let shares: Vec<Arc<SessionPool>> = self.lock().values().cloned().collect();
        for s in shares {
            s.sweep(now);
        }
    }

    /// The share of the tenant `name` when it has one, for its gauges; never makes one.
    pub(crate) fn pool_of(&self, name: &str) -> Option<Arc<SessionPool>> {
        self.lock().get(name).cloned()
    }

    /// Set the size of the share a tenant whose proxy is built before its share is set gets:
    /// the default share for one more tenant than those served now.
    pub(crate) fn set_default_share(&self, size: u64) {
        self.default_share.store(
            usize::try_from(size).unwrap_or(usize::MAX).max(1),
            Ordering::Release,
        );
    }

    /// Tests: the size of the share a tenant whose proxy is built before its share is set gets.
    #[cfg(test)]
    pub(crate) fn default_share(&self) -> usize {
        self.default_share.load(Ordering::Acquire)
    }

    /// Tests: the tenants with a share, by name.
    #[cfg(test)]
    pub(crate) fn tenants_with_shares(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    /// Tests: the most and the places held of `name`'s share.
    #[cfg(test)]
    pub(crate) fn share_size(&self, name: &str) -> Option<(usize, usize)> {
        self.lock().get(name).map(|s| (s.most(), s.held()))
    }

    /// Tests: the places held in the tenants' total and in the whole.
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) {
        (self.tenants.held(), self.whole.held())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A share is kept while a proxy holds it, and dropped once neither a proxy nor the
    /// tenants served do; a tenant served again while its old proxy lives gets the same share,
    /// with its places, never a second one.
    #[test]
    fn a_share_lives_while_a_proxy_holds_it_or_its_tenant_is_served() {
        let shares = SessionShares::new(800);
        assert_eq!(shares.tenants_total(), 700);
        shares.serve_shares(&[("alpha".into(), 300), ("beta".into(), 300)]);
        let held = shares.share_of("alpha", 300);
        let place = held.try_take().unwrap();
        assert_eq!(shares.held(), (1, 1));
        // alpha no longer served: kept, since a proxy holds it.
        shares.serve_shares(&[("beta".into(), 300)]);
        assert_eq!(shares.tenants_with_shares(), ["alpha", "beta"]);
        // Served again: the same share, its place counted, its new size set in place.
        shares.serve_shares(&[("alpha".into(), 100), ("beta".into(), 300)]);
        assert!(Arc::ptr_eq(&held, &shares.share_of("alpha", 300)));
        assert_eq!(shares.share_size("alpha"), Some((100, 1)));
        // Neither served nor held: dropped.
        drop(place);
        drop(held);
        shares.serve_shares(&[("beta".into(), 300)]);
        assert_eq!(shares.tenants_with_shares(), ["beta"]);
        assert_eq!(shares.held(), (0, 0));
    }

    /// A tenant whose proxy is built before its share is set gets one of the default size,
    /// or of its own cap when that is lower; before any default is set, a share of 1, never
    /// the tenants' total.
    #[test]
    fn a_proxy_built_before_its_share_gets_a_default_one() {
        let shares = SessionShares::new(80);
        let first = shares.share_of("alpha", 1000);
        assert_eq!(
            first.most(),
            1,
            "no default set yet: 1, not the total of 70"
        );
        shares.set_default_share(9);
        assert_eq!(shares.share_of("gamma", 1000).most(), 9);
        assert_eq!(shares.share_of("delta", 9).most(), 9);
        // Its own cap, lower than the default: the cap.
        assert_eq!(shares.share_of("beta", 1).most(), 1);
        assert_eq!(shares.share_of("epsilon", 4).most(), 4);
        // A share that exists is returned as it is.
        assert!(Arc::ptr_eq(&first, &shares.share_of("alpha", 1000)));
        // A default of 0 is never set: at least 1.
        shares.set_default_share(0);
        assert_eq!(shares.default_share(), 1);
        assert_eq!(shares.share_of("zeta", 1000).most(), 1);
    }
}
