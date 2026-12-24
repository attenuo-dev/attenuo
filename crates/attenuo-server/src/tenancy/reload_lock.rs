//! The lock of the reloads of tenants ([`super::Tenancy`]'s `reload`).
//!
//! **Taken whole** ([`ReloadLock::whole`]) by what may change any tenant, or what every tenant is
//! checked with: a tenants reload, a guard reload, an operators reload and a retire, each also
//! when a takeover runs it. Each runs alone.
//!
//! **Shared** ([`ReloadLock::of_tenant`]) by the policy reloads of tenants. Those of two tenants
//! run at once: each changes the entry of its own tenant alone, in one step under
//! [`change_memory`](crate::cluster::Leadership::change_memory) that reads the tenants in force
//! and puts them back with that one entry new, so neither is lost. Those of one tenant run one
//! after another, by a lock of the tenant's own.
//!
//! **Order.** The tenant's own lock is taken first and the shared one after it. A reload that
//! waits for another one of its tenant then holds nothing that a tenants reload waits for. What
//! takes the lock whole takes no tenant's own lock, so the two cannot wait for each other. The
//! locks taken after this one are listed in [`crate::tenant::TenantRegistry`].
//!
//! **Who waits for whom.** [`tokio::sync::RwLock`] is fair: those that wait stand in one line, and
//! "a read lock will not be given out until all write lock requests that were queued before it
//! have been acquired and released" (the docs of that type, on its priority policy). So once a
//! tenants reload waits, no policy reload of any tenant gets in before it, however many are sent.
//! It waits for those under way, which run at the same time: for the longest one of them and not
//! for their sum. Their reads have
//! [`POLICY_READS_LIMIT`](super::reads::POLICY_READS_LIMIT) together.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use attenuo_core::TenantId;
use tokio::sync::{OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard};

/// See the module docs. Every lock is taken owned, so that a task on the blocking pool can keep
/// it once its request is gone.
#[derive(Debug, Default)]
pub(crate) struct ReloadLock {
    all: Arc<tokio::sync::RwLock<()>>,
    /// The own lock of each tenant whose policy reload runs or waits now.
    own: std::sync::Mutex<BTreeMap<TenantId, Arc<tokio::sync::Mutex<()>>>>,
}

/// The lock, held for one tenant's policy reload.
#[derive(Debug)]
pub(crate) struct OfTenant {
    _shared: OwnedRwLockReadGuard<()>,
    _own: OwnedMutexGuard<()>,
}

impl ReloadLock {
    /// The lock whole: nothing else holds any of it until this is dropped.
    pub(crate) async fn whole(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.all).write_owned().await
    }

    /// The lock for a policy reload of the tenant `id`: shared with those of other tenants.
    pub(crate) async fn of_tenant(&self, id: &TenantId) -> OfTenant {
        let own = self.own_of(id).lock_owned().await;
        let shared = Arc::clone(&self.all).read_owned().await;
        OfTenant {
            _shared: shared,
            _own: own,
        }
    }

    /// The own lock of `id`. Those that nobody holds or waits for are dropped here: each is
    /// cloned under this mutex only.
    fn own_of(&self, id: &TenantId) -> Arc<tokio::sync::Mutex<()>> {
        let mut own = self.own.lock().unwrap_or_else(PoisonError::into_inner);
        own.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(own.entry(id.clone()).or_default())
    }

    /// Tests: whether nothing holds any of the lock now.
    #[cfg(test)]
    pub(crate) fn is_free(&self) -> bool {
        self.all.try_write().is_ok()
    }

    /// Tests: how many hold the lock, whole or shared, or wait for it. One that waits for its
    /// tenant's own lock is not among them.
    #[cfg(test)]
    pub(crate) fn users(&self) -> usize {
        Arc::strong_count(&self.all) - 1
    }

    /// Tests: how many policy reloads of `id` run or wait.
    #[cfg(test)]
    pub(crate) fn users_of(&self, id: &str) -> usize {
        let own = self.own.lock().unwrap_or_else(PoisonError::into_inner);
        let of = own.iter().find(|(name, _)| name.as_str() == id);
        of.map_or(0, |(_, lock)| Arc::strong_count(lock) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    fn id(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    /// Wait until `done`, for 20 seconds at most.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), wait)
            .await
            .unwrap_or_else(|_| panic!("not reached in time: {what}"));
    }

    /// Those of two tenants hold it at once, those of one tenant do not, and nobody with one who
    /// holds it whole.
    #[tokio::test]
    async fn two_tenants_share_the_lock_and_one_tenant_does_not() {
        let lock = Arc::new(ReloadLock::default());
        let alpha = lock.of_tenant(&id("alpha")).await;
        let beta = id("beta");
        let beta = tokio::time::timeout(Duration::from_secs(20), lock.of_tenant(&beta))
            .await
            .expect("beta waits for alpha");
        let again = tokio::spawn({
            let lock = Arc::clone(&lock);
            async move { lock.of_tenant(&id("alpha")).await }
        });
        until("the second of alpha is in line", || {
            lock.users_of("alpha") == 2
        })
        .await;
        assert_eq!(
            lock.users(),
            2,
            "it holds none of the shared lock meanwhile"
        );
        assert!(!lock.is_free());
        drop(beta);
        assert!(!again.is_finished());
        drop(alpha);
        drop(again.await.unwrap());
        assert!(lock.is_free());
        // The own locks that nobody uses are not kept.
        drop(lock.of_tenant(&id("gamma")).await);
        assert_eq!(lock.own.lock().unwrap().len(), 1);
    }

    /// One who waits for the lock whole gets it when those before it are done: before every
    /// policy reload that came later, and before the ones in line behind another of their
    /// tenant, also those that came earlier.
    #[tokio::test]
    async fn who_waits_for_the_lock_whole_waits_for_those_under_way_only() {
        let lock = Arc::new(ReloadLock::default());
        let got = Arc::new(Mutex::new(Vec::new()));
        let of = |name: &'static str| {
            let (lock, got) = (Arc::clone(&lock), Arc::clone(&got));
            tokio::spawn(async move {
                let _held = lock.of_tenant(&id(name)).await;
                got.lock().unwrap().push(name);
                tokio::task::yield_now().await;
            })
        };
        let under_way = lock.of_tenant(&id("alpha")).await;
        let mut all: Vec<_> = (0..5).map(|_| of("alpha")).collect();
        until("alpha's are in line", || lock.users_of("alpha") == 6).await;
        all.push(tokio::spawn({
            let (lock, got) = (Arc::clone(&lock), Arc::clone(&got));
            async move {
                let _held = lock.whole().await;
                got.lock().unwrap().push("whole");
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                got.lock().unwrap().push("done");
            }
        }));
        until("the whole one waits", || lock.users() == 2).await;
        all.push(of("beta"));
        until("beta waits", || lock.users() == 3).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(got.lock().unwrap().is_empty());
        drop(under_way);
        for one in all {
            one.await.unwrap();
        }
        let got = got.lock().unwrap();
        assert_eq!(got[..2], ["whole", "done"], "{got:?}");
        assert_eq!(got.len(), 8);
    }
}
