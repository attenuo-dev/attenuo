//! The threads lost to a module: how many there are, whatever pool they are from.
//!
//! A call that hangs cannot be stopped from outside, so its thread is given up and counted
//! until it comes back. While [`MAX_LOST`] are, no new thread is started. What counts as lost:
//!
//! - a signature that did not answer in its time, from when it was given up;
//! - a test signature, the opening of a session or the closing of one that takes longer than
//!   it may. Nobody waits for these, so each has an end written down when it begins and counts
//!   from then on, whoever looks;
//! - the threads of a dropped pool, which close its sessions: once none of them has closed one
//!   for the time a call has. A module may close one session after the other, and that is no
//!   hang.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

/// No new thread is started while so many are lost to a module.
pub(super) const MAX_LOST: usize = 8;

/// The threads lost to one module, in every pool.
#[derive(Default)]
pub(super) struct Lost {
    /// Those whose signature was given up and is not back.
    given_up: AtomicUsize,
    /// When each piece of work that nobody waits for counts as a hang, by its pool and its
    /// number there.
    chores: Mutex<HashMap<(usize, u64), Instant>>,
    /// The pools that were dropped and whose threads close their sessions, by [`Lost::join`].
    closing: Mutex<HashMap<usize, Closing>>,
    /// The pools, which are told when a thread is lost or comes back: that decides which calls
    /// they can make.
    pools: Mutex<Vec<Weak<dyn Recount>>>,
    next_pool: AtomicUsize,
}

/// The threads of a dropped pool that close their sessions.
struct Closing {
    threads: usize,
    /// They count as lost from then on. It moves on with each session that is closed.
    late: Instant,
}

/// What a pool does when something changed that concerns every pool of the module.
pub(super) trait Recount: Send + Sync {
    /// The count of lost threads changed.
    fn recount(self: Arc<Self>);
    /// A pool found that the login is gone, or that nothing works.
    fn login_may_be_gone(self: Arc<Self>);
}

fn locked<T>(it: &Mutex<T>) -> MutexGuard<'_, T> {
    it.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Lost {
    pub(super) fn count(&self) -> usize {
        let now = Instant::now();
        let chores = locked(&self.chores).values().filter(|t| **t <= now).count();
        let closing = locked(&self.closing);
        let late = closing.values().filter(|pool| pool.late <= now);
        let closing: usize = late.map(|pool| pool.threads).sum();
        self.given_up.load(Ordering::SeqCst) + chores + closing
    }

    /// Whether a new thread may be started.
    pub(super) fn room(&self) -> bool {
        self.count() < MAX_LOST
    }

    /// The number of a new pool, which no other has.
    pub(super) fn next_pool(&self) -> usize {
        self.next_pool.fetch_add(1, Ordering::SeqCst)
    }

    /// `pool` is told from now on. Those that are gone are forgotten.
    pub(super) fn join(&self, pool: Weak<dyn Recount>) {
        let mut pools = locked(&self.pools);
        pools.retain(|pool| pool.strong_count() > 0);
        pools.push(pool);
    }

    /// Have every pool look again at the calls that wait. Never with the state of one locked.
    pub(super) fn tell(&self) {
        for pool in self.pools() {
            pool.recount();
        }
    }

    /// Have every pool see whether its own sessions still work, the one that says so included.
    /// Never with the state of one locked.
    pub(super) fn login_may_be_gone(&self) {
        for pool in self.pools() {
            pool.login_may_be_gone();
        }
    }

    fn pools(&self) -> Vec<Arc<dyn Recount>> {
        let pools = locked(&self.pools);
        pools.iter().filter_map(Weak::upgrade).collect()
    }

    /// A thread did not come back with its signature.
    pub(super) fn gave_up(&self) {
        self.given_up.fetch_add(1, Ordering::SeqCst);
    }

    /// It did.
    pub(super) fn came_back(&self) {
        self.given_up.fetch_sub(1, Ordering::SeqCst);
    }

    /// The pool `pool` begins the work `id`, which counts as a hang from `late` on.
    pub(super) fn begins(&self, pool: usize, id: u64, late: Instant) {
        locked(&self.chores).insert((pool, id), late);
    }

    /// That work ended.
    pub(super) fn ends(&self, pool: usize, id: u64) {
        locked(&self.chores).remove(&(pool, id));
    }

    /// Run `close`, which ends a session of the dropped pool `pool`. `limit` is how long that
    /// pool may take for its next one.
    pub(super) fn while_closing(&self, pool: usize, limit: Duration, close: impl FnOnce()) {
        let late = Instant::now() + limit;
        let first = Closing { threads: 0, late };
        locked(&self.closing).entry(pool).or_insert(first).threads += 1;
        let _ = catch_unwind(AssertUnwindSafe(close));
        let mut closing = locked(&self.closing);
        if let Some(one) = closing.get_mut(&pool) {
            one.threads -= 1;
            one.late = Instant::now() + limit;
            if one.threads == 0 {
                closing.remove(&pool);
            }
        }
        drop(closing);
        self.tell();
    }
}

#[cfg(test)]
impl Lost {
    /// As if none of the threads that close now had got there for their time.
    pub(super) fn closing_took_too_long(&self) {
        for pool in locked(&self.closing).values_mut() {
            pool.late = Instant::now();
        }
    }

    /// `threads` of another pool are lost, and nobody says so.
    pub(super) fn are_lost(&self, threads: usize) {
        let late = Instant::now();
        locked(&self.closing).insert(usize::MAX, Closing { threads, late });
    }

    /// Those are back, and nobody says so.
    pub(super) fn are_back(&self) {
        locked(&self.closing).remove(&usize::MAX);
    }

    /// How many pools are told.
    pub(super) fn told(&self) -> usize {
        locked(&self.pools).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct Told(AtomicUsize);

    impl Recount for Told {
        fn recount(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn login_may_be_gone(self: Arc<Self>) {}
    }

    /// Threads that close their sessions after their pool was dropped are lost once none of them
    /// got there for the time of a call; each one that does gives the others that time again.
    /// The other pools are told of each.
    #[test]
    fn closing_is_no_hang_while_it_goes_on() {
        let lost = Lost::default();
        let told = Arc::new(Told::default());
        lost.join(Arc::downgrade(&told) as Weak<dyn Recount>);
        // Kept and looked at in the end: a panic while a session is closed goes no further.
        let counts = Mutex::new(Vec::new());
        let count = || locked(&counts).push(lost.count());
        lost.while_closing(1, LONG, || {
            count();
            lost.closing_took_too_long();
            count();
            // Another pool's are counted apart.
            lost.while_closing(2, LONG, count);
            count();
            // One more of the same pool, which gets there.
            lost.while_closing(1, LONG, count);
            count();
        });
        assert_eq!(*locked(&counts), [0, 1, 1, 1, 2, 0]);
        assert!(locked(&lost.closing).is_empty());
        assert_eq!(told.0.load(Ordering::SeqCst), 3);
    }

    /// Without anybody who looks at the pool, its threads count as lost when the time it was
    /// given is over, and not much later.
    #[test]
    fn closing_that_takes_its_time_is_a_hang() {
        let lost = Lost::default();
        let limit = Duration::from_millis(20);
        let counts = Mutex::new((0, Duration::ZERO));
        lost.while_closing(1, limit, || {
            let began = Instant::now();
            while lost.count() == 0 && began.elapsed() < LONG {
                std::thread::sleep(Duration::from_millis(1));
            }
            *locked(&counts) = (lost.count(), began.elapsed());
        });
        let (count, after) = *locked(&counts);
        assert!(count == 1 && after < LONG, "{after:?}");
        // The first one of a pool gives the time, and so does each that is closed.
        lost.while_closing(1, LONG, || {
            lost.while_closing(1, limit, || ());
            std::thread::sleep(limit * 2);
            locked(&counts).0 = lost.count();
        });
        assert_eq!(locked(&counts).0, 1);
        assert_eq!(lost.count(), 0);
    }

    /// Work that nobody waits for counts from its time on, for each pool and piece apart.
    #[test]
    fn work_that_takes_too_long_counts_by_itself() {
        let lost = Lost::default();
        let now = Instant::now();
        lost.begins(1, 7, now + LONG);
        lost.begins(2, 7, now);
        lost.begins(1, 8, now);
        assert_eq!(lost.count(), 2);
        // It goes on with something else, which has a time of its own.
        lost.begins(1, 8, now + LONG);
        assert_eq!(lost.count(), 1);
        lost.ends(1, 7);
        assert_eq!(lost.count(), 1);
        lost.ends(2, 7);
        lost.gave_up();
        assert_eq!(lost.count(), 1);
        lost.came_back();
        assert_eq!(lost.count(), 0);
        for id in 0..MAX_LOST as u64 {
            assert!(lost.room());
            lost.begins(3, id, now);
        }
        assert!(!lost.room());
    }

    /// Each pool has a number of its own, and one that is gone is not kept.
    #[test]
    fn pools_come_and_go() {
        let lost = Lost::default();
        assert_ne!(lost.next_pool(), lost.next_pool());
        let stays = Arc::new(Told::default());
        lost.join(Arc::downgrade(&stays) as Weak<dyn Recount>);
        for _ in 0..100 {
            lost.join(Arc::downgrade(&Arc::new(Told::default())) as Weak<dyn Recount>);
            assert!(lost.told() <= 2);
        }
        lost.tell();
        assert_eq!(stays.0.load(Ordering::SeqCst), 1);
    }
}
