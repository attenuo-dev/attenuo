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
//! **Places.** At most [`at_once`] policy reloads of tenants are under way at a time: each keeps
//! the files of a tenant in memory and builds its policies on the blocking threads that every
//! call of the store uses too. A tenant has one place at most, however many reloads it sends:
//! those in line behind another of their tenant have none. What takes the lock whole takes no
//! place.
//!
//! **Order.** The tenant's own lock, then a place, then the shared lock. So a reload that waits
//! for another of its tenant, or for a place, holds nothing that a tenants reload waits for. No
//! two can wait for each other: what takes the lock whole holds neither an own lock nor a place;
//! one with a place waits only for the lock, that is for reloads that have all they need; and
//! one with an own lock waits for a place, whose holders wait for no own lock. The locks taken
//! after this one are listed in [`crate::tenant::TenantRegistry`].
//!
//! **Who waits for whom.** [`tokio::sync::RwLock`] is fair: those that wait stand in one line, and
//! "a read lock will not be given out until all write lock requests that were queued before it
//! have been acquired and released" (the docs of that type, on its priority policy). So once a
//! tenants reload waits, no policy reload of any tenant gets in before it, however many are sent.
//! It waits for those under way, which run at the same time: for the longest one of them and not
//! for their sum. Their reads have
//! [`POLICY_READS_LIMIT`](super::reads::POLICY_READS_LIMIT) together.
//!
//! The places are given in the order they were asked for too: [`tokio::sync::Semaphore`] "is
//! fair, which means that permits are given out in the order they were requested" (its docs). One
//! that waits for a place has at most one reload of each other tenant before it.
//!
//! **A request that goes away.** The shared lock goes with it. Its check, which nobody can stop,
//! goes on on the blocking pool and keeps the tenant's own lock and the place until it ends
//! ([`OfTenant::place`]). So a tenant that sends reloads and drops them has one check under way,
//! not one for each. A read that is late, or whose request went away, keeps neither: it may never
//! end, and the place would be gone with it. Such reads have bounds of their own
//! ([`crate::reload_reads`]).

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use attenuo_core::TenantId;
use tokio::sync::{
    OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, OwnedSemaphorePermit, Semaphore,
};

use super::policy_checks::at_once;

/// See the module docs. Every lock is taken owned, so that a task on the blocking pool can keep
/// it once its request is gone.
#[derive(Debug)]
pub(crate) struct ReloadLock {
    all: Arc<tokio::sync::RwLock<()>>,
    /// A place for each policy reload of a tenant that may be under way.
    places: Arc<Semaphore>,
    /// The own lock of each tenant whose policy reload runs or waits now.
    own: std::sync::Mutex<BTreeMap<TenantId, Arc<tokio::sync::Mutex<()>>>>,
}

/// As many places as the passes over all the tenants build at a time ([`at_once`]). It is the
/// same number on purpose: a policy reload is the same work for a core as a build of a pass.
impl Default for ReloadLock {
    fn default() -> Self {
        Self::with_places(at_once())
    }
}

/// The lock, held for one tenant's policy reload.
#[derive(Debug)]
pub(crate) struct OfTenant {
    // Given back in this order: a tenants reload that waits goes on first.
    _shared: OwnedRwLockReadGuard<()>,
    place: Place,
}

/// The place of a tenant's policy reload, with its tenant's own lock: both are given back when
/// the last clone is dropped.
#[derive(Debug, Clone)]
pub(crate) struct Place(#[allow(dead_code)] Arc<Held>);

#[derive(Debug)]
struct Held {
    // The place first, so that no other reload of the tenant asks for one while this has it.
    _place: OwnedSemaphorePermit,
    _own: OwnedMutexGuard<()>,
}

impl OfTenant {
    /// The place, for work that goes on when the request is gone: it is taken until that ends.
    pub(crate) fn place(&self) -> Place {
        self.place.clone()
    }
}

impl ReloadLock {
    /// The lock, with places for `places` policy reloads of tenants at a time.
    fn with_places(places: usize) -> Self {
        Self {
            all: Arc::default(),
            places: Arc::new(Semaphore::new(places)),
            own: std::sync::Mutex::default(),
        }
    }

    /// The lock whole: nothing else holds any of it until this is dropped.
    pub(crate) async fn whole(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.all).write_owned().await
    }

    /// The lock for a policy reload of the tenant `id`: shared with those of other tenants, with
    /// one of the places.
    pub(crate) async fn of_tenant(&self, id: &TenantId) -> OfTenant {
        let own = self.own_of(id).lock_owned().await;
        let place = Arc::clone(&self.places).acquire_owned().await;
        let place = Place(Arc::new(Held {
            _place: place.expect("nothing closes the places"),
            _own: own,
        }));
        let shared = Arc::clone(&self.all).read_owned().await;
        OfTenant {
            _shared: shared,
            place,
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
    /// tenant's own lock or for a place is not among them.
    #[cfg(test)]
    pub(crate) fn users(&self) -> usize {
        Arc::strong_count(&self.all) - 1
    }

    /// Tests: how many places nobody has.
    #[cfg(test)]
    pub(crate) fn free_places(&self) -> usize {
        self.places.available_permits()
    }

    /// Tests: how many have a place or wait for one.
    #[cfg(test)]
    pub(crate) fn asked_for_places(&self) -> usize {
        Arc::strong_count(&self.places) - 1
    }

    /// Tests: places for `reloads` policy reloads at least, on a machine with fewer cores too,
    /// for a test in which as many have to meet.
    #[cfg(test)]
    pub(crate) fn make_room_for(&self, reloads: usize) {
        let more = reloads.saturating_sub(self.places.available_permits());
        self.places.add_permits(more);
    }

    /// Tests: how many policy reloads of `id` run or wait, a check left behind among them.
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
        let lock = Arc::new(ReloadLock::with_places(3));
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
        let lock = Arc::new(ReloadLock::with_places(3));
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

    /// A task that takes the lock for `name`, notes that it did, and gives it back.
    fn in_line(
        lock: &Arc<ReloadLock>,
        got: &Arc<Mutex<Vec<String>>>,
        name: &str,
    ) -> tokio::task::JoinHandle<()> {
        let (lock, got, name) = (Arc::clone(lock), Arc::clone(got), name.to_owned());
        tokio::spawn(async move {
            let _held = lock.of_tenant(&id(&name)).await;
            got.lock().unwrap().push(name);
        })
    }

    /// Hold the lock for `n` tenants, `t0` and up.
    async fn hold(lock: &ReloadLock, n: usize) -> Vec<OfTenant> {
        let mut held = Vec::new();
        for i in 0..n {
            held.push(lock.of_tenant(&id(&format!("t{i}"))).await);
        }
        held
    }

    /// There are as many places as a pass over all the tenants builds of them at a time.
    #[test]
    fn there_are_as_many_places_as_a_pass_builds_tenants_at_a_time() {
        assert_eq!(ReloadLock::default().free_places(), at_once());
    }

    /// As many policy reloads as there are places have the lock, and one more waits for a place.
    /// It has no part of the lock then: one who comes later and wants the
    /// lock whole waits for those under way alone, and gets it first.
    #[tokio::test]
    async fn one_more_tenant_waits_for_a_place_and_holds_nothing_of_the_shared_lock() {
        let lock = Arc::new(ReloadLock::with_places(3));
        let got = Arc::new(Mutex::new(Vec::new()));
        let mut held = hold(&lock, 3).await;
        assert_eq!(lock.free_places(), 0);
        let more = in_line(&lock, &got, "more");
        until("one more waits for a place", || {
            lock.asked_for_places() == 4
        })
        .await;
        assert_eq!(lock.users(), 3, "it has a part of the lock");
        let whole = tokio::spawn({
            let (lock, got) = (Arc::clone(&lock), Arc::clone(&got));
            async move {
                let _held = lock.whole().await;
                got.lock().unwrap().push("whole".to_owned());
            }
        });
        until("the whole one waits", || lock.users() == 4).await;
        // The first place that is free is for the one that waits for it: now it stands behind
        // the whole one.
        drop(held.remove(0));
        until("the place is given", || lock.users() == 4).await;
        assert_eq!(lock.free_places(), 0);
        assert!(got.lock().unwrap().is_empty());
        drop(held);
        whole.await.unwrap();
        more.await.unwrap();
        assert_eq!(*got.lock().unwrap(), ["whole", "more"]);
        assert!(lock.is_free());
        assert_eq!(lock.free_places(), 3);
    }

    /// The reloads of one tenant in line have one place together, so the other places are for
    /// the other tenants.
    #[tokio::test]
    async fn a_tenant_with_reloads_in_line_has_one_place() {
        let lock = Arc::new(ReloadLock::with_places(2));
        let got = Arc::new(Mutex::new(Vec::new()));
        let alpha = lock.of_tenant(&id("alpha")).await;
        let line: Vec<_> = (0..5).map(|_| in_line(&lock, &got, "alpha")).collect();
        until("alpha's are in line", || lock.users_of("alpha") == 6).await;
        assert_eq!((lock.asked_for_places(), lock.free_places()), (1, 1));
        let beta = id("beta");
        let beta = tokio::time::timeout(Duration::from_secs(20), lock.of_tenant(&beta));
        drop(beta.await.expect("alpha has every place"));
        drop(alpha);
        for one in line {
            one.await.unwrap();
        }
        assert_eq!(lock.free_places(), 2);
    }

    /// The places are given in the order they were asked for.
    #[tokio::test]
    async fn places_are_given_in_the_order_they_were_asked_for() {
        let lock = Arc::new(ReloadLock::with_places(1));
        let got = Arc::new(Mutex::new(Vec::new()));
        let held = hold(&lock, 1).await;
        // Not the order of the names.
        let names = ["hotel", "alpha", "golf", "beta", "foxtrot", "charlie"];
        let mut line = Vec::new();
        for (before, name) in names.into_iter().enumerate() {
            line.push(in_line(&lock, &got, name));
            until("it waits for a place", || {
                lock.asked_for_places() == before + 2
            })
            .await;
        }
        drop(held);
        for one in line {
            one.await.unwrap();
        }
        assert_eq!(*got.lock().unwrap(), names);
    }

    /// Work that outlives the request keeps the place and the tenant's own lock until it ends,
    /// and nothing that a tenants reload waits for.
    #[tokio::test]
    async fn work_left_behind_keeps_the_place_and_not_the_shared_lock() {
        let lock = Arc::new(ReloadLock::with_places(2));
        let got = Arc::new(Mutex::new(Vec::new()));
        let reload = lock.of_tenant(&id("alpha")).await;
        let left = reload.place();
        drop(reload);
        assert!(lock.is_free());
        assert_eq!(lock.free_places(), 1);
        let again = in_line(&lock, &got, "alpha");
        until("the next of alpha is in line", || {
            lock.users_of("alpha") == 2
        })
        .await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(got.lock().unwrap().is_empty());
        assert_eq!(lock.asked_for_places(), 1, "alpha asks for a second place");
        drop(left);
        again.await.unwrap();
        assert_eq!(lock.free_places(), 2);
    }

    /// A reload whose request goes away while it waits, for the tenant's own lock, for a place
    /// or for the shared lock, gives back all it had, every time.
    #[tokio::test]
    async fn a_dropped_wait_gives_back_what_it_held() {
        let lock = Arc::new(ReloadLock::with_places(2));
        let got = Arc::new(Mutex::new(Vec::new()));
        for _ in 0..50 {
            // For the own lock: of `t0`, which is held.
            let held = hold(&lock, 1).await;
            let waits = in_line(&lock, &got, "t0");
            until("it waits for the own lock", || lock.users_of("t0") == 2).await;
            waits.abort();
            assert!(waits.await.unwrap_err().is_cancelled());
            assert_eq!(lock.users_of("t0"), 1);
            drop(held);

            // For a place: both are held.
            let held = hold(&lock, 2).await;
            let waits = in_line(&lock, &got, "alpha");
            until("it waits for a place", || lock.asked_for_places() == 3).await;
            waits.abort();
            assert!(waits.await.unwrap_err().is_cancelled());
            assert_eq!((lock.asked_for_places(), lock.users_of("alpha")), (2, 0));
            drop(held);

            // For the shared lock: it is held whole.
            let whole = lock.whole().await;
            let waits = in_line(&lock, &got, "alpha");
            until("it waits for the shared lock", || lock.users() == 2).await;
            assert_eq!(lock.free_places(), 1);
            waits.abort();
            assert!(waits.await.unwrap_err().is_cancelled());
            assert_eq!((lock.users(), lock.users_of("alpha")), (1, 0));
            drop(whole);

            assert!(lock.is_free());
            assert_eq!((lock.free_places(), lock.asked_for_places()), (2, 0));
        }
        assert!(got.lock().unwrap().is_empty());
    }
}
