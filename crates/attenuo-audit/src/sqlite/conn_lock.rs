//! The lock of a store's connection, which a holder can hand to a caller that waits for it.
//!
//! `std::sync::Mutex` is not fair: a thread that releases it and takes it again at once gets it
//! before a waiting thread has woken up, time after time, and neither a yield nor a short sleep
//! in between makes that sure on a busy machine. A walk that holds the connection slice by slice
//! would so keep every other caller out until its end. This lock counts the callers that wait and
//! the times it was taken, so that such a walk can wait between two holds, with the lock
//! released, until as many callers have had it as waited for it ([`ConnLock::let_waiters_in`]).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{LockResult, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::Connection;

/// A store's connection under its lock.
#[derive(Debug)]
pub(super) struct ConnLock {
    conn: Mutex<Connection>,
    /// The callers inside [`Self::lock`] that do not have the lock yet, or have only just got it
    /// and are counted in `taken` already.
    waiting: AtomicUsize,
    /// How often the lock was taken. Changed only with the lock held.
    taken: AtomicU64,
}

impl ConnLock {
    pub(super) fn new(conn: Connection) -> Self {
        Self {
            conn: Mutex::new(conn),
            waiting: AtomicUsize::new(0),
            taken: AtomicU64::new(0),
        }
    }

    /// As [`Mutex::lock`], a poisoned lock included.
    pub(super) fn lock(&self) -> LockResult<MutexGuard<'_, Connection>> {
        self.waiting.fetch_add(1, SeqCst);
        let guard = self.conn.lock();
        // With the lock held, poisoned or not, and before this caller counts as waiting no more:
        // who reads both sees a caller that waits or a lock that was taken, never neither.
        self.taken.fetch_add(1, SeqCst);
        self.waiting.fetch_sub(1, SeqCst);
        guard
    }

    /// How often the lock was taken: for a holder to read while it holds the lock, and to give
    /// to [`Self::let_waiters_in`] once it has released it.
    pub(super) fn taken(&self) -> u64 {
        self.taken.load(SeqCst)
    }

    /// Tests: how many callers wait for the lock.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(SeqCst)
    }

    /// For a caller that held the lock, read `seen` ([`Self::taken`]) under it and has released
    /// it: wait until the lock was taken as often as callers waited for it when the hold ended,
    /// or until nobody waits. Returns at once when nobody waits.
    ///
    /// So this caller does not take the lock again before others have had it as often as there
    /// were callers waiting. The lock is still not fair among those others: one that comes
    /// during the wait can take the turn of one that waited, as on any use of the lock. A
    /// caller that comes after the wait is over waits for the next hold to end.
    ///
    /// It ends: a caller that waits takes the free lock as soon as it runs, and this caller
    /// holds nothing meanwhile. There is no clock in the rule, only in how this thread waits.
    pub(super) fn let_waiters_in(&self, seen: u64) {
        // The waiters first, then the takes: a caller that gets the lock between the two reads
        // is then counted twice, which waits for one take more, and never once too few.
        let waited = u64::try_from(self.waiting.load(SeqCst)).unwrap_or(u64::MAX);
        let enough = self.taken.load(SeqCst).max(seen).saturating_add(waited);
        let mut rounds = 0_u32;
        while self.waiting.load(SeqCst) > 0 && self.taken.load(SeqCst) < enough {
            // The waiters are woken as the lock is released: give them the processor first, and
            // stop spinning when the machine does not run them soon.
            if rounds < 64 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_micros(50));
            }
            rounds = rounds.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    fn lock() -> ConnLock {
        ConnLock::new(Connection::open_in_memory().unwrap())
    }

    /// Wait, with the lock held, until `callers` others wait for it.
    fn until_they_wait(lock: &ConnLock, callers: usize) {
        let by = Instant::now() + Duration::from_secs(30);
        while lock.waiting() < callers {
            assert!(Instant::now() < by, "too few callers came for the lock");
            std::thread::yield_now();
        }
    }

    /// The callers that wait when a hold ends have the lock, as often as there are of them,
    /// before the holder takes it again: each time, however often the holder comes back, with
    /// one caller and with three.
    #[test]
    fn callers_that_wait_have_the_lock_before_the_holder_takes_it_again() {
        for callers in [1, 3] {
            let (lock, over, got) = (lock(), AtomicBool::new(false), AtomicUsize::new(0));
            std::thread::scope(|s| {
                for _ in 0..callers {
                    s.spawn(|| {
                        while !over.load(SeqCst) {
                            {
                                let _conn = lock.lock().unwrap();
                                got.fetch_add(1, SeqCst);
                            }
                            std::thread::yield_now();
                        }
                    });
                }
                for _ in 0..300 {
                    let conn = lock.lock().unwrap();
                    until_they_wait(&lock, callers);
                    let (before, seen) = (got.load(SeqCst), lock.taken());
                    drop(conn);
                    lock.let_waiters_in(seen);
                    let _conn = lock.lock().unwrap();
                    let served = got.load(SeqCst) - before;
                    assert!(served >= callers, "{served} of {callers} before the holder");
                }
                over.store(true, SeqCst);
            });
        }
    }

    /// With nobody waiting there is nothing to wait for, and a poisoned lock counts like any.
    #[test]
    fn nobody_waiting_is_not_waited_for() {
        let lock = lock();
        let seen = {
            let _conn = lock.lock().unwrap();
            lock.taken()
        };
        assert_eq!((seen, lock.waiting()), (1, 0));
        lock.let_waiters_in(seen);
        let poisoned = std::thread::scope(|s| {
            s.spawn(|| {
                let _conn = lock.lock().unwrap();
                panic!("poison the lock");
            })
            .join()
        });
        assert!(poisoned.is_err());
        assert!(lock.lock().is_err());
        assert_eq!((lock.taken(), lock.waiting()), (3, 0));
    }
}
