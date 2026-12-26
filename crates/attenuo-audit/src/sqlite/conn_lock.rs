//! The lock of a store's connection, which a holder can hand to a caller that waits for it.
//!
//! `std::sync::Mutex` is not fair: a thread that releases it and takes it again at once gets it
//! before a waiting thread has woken up, time after time, and neither a yield nor a short sleep
//! in between makes that sure on a busy machine. A walk that holds the connection slice by slice
//! would so keep every other caller out until its end. This lock counts the callers that wait and
//! the times it was taken, so that such a walk can wait between two holds, with the lock
//! released, until a waiting caller has it ([`ConnLock::let_a_waiter_in`]).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{LockResult, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::Connection;

/// A store's connection under its lock.
#[derive(Debug)]
pub(super) struct ConnLock {
    conn: Mutex<Connection>,
    /// The callers inside [`Self::lock`] that do not have the lock yet.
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
    /// to [`Self::let_a_waiter_in`] once it has released it.
    pub(super) fn taken(&self) -> u64 {
        self.taken.load(SeqCst)
    }

    /// Tests: how many callers wait for the lock.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(SeqCst)
    }

    /// For a caller that held the lock, read `seen` ([`Self::taken`]) under it and has released
    /// it: while a caller waits for the lock, wait until one has taken it. Returns at once when
    /// nobody waits. So a caller that waited when the hold ended has the connection before this
    /// one takes it again; one that comes later waits for the next hold to end.
    ///
    /// It ends: a caller that waits takes the free lock as soon as it runs, and this caller
    /// holds nothing meanwhile. There is no clock in the rule, only in how this thread waits.
    pub(super) fn let_a_waiter_in(&self, seen: u64) {
        let mut rounds = 0_u32;
        while self.waiting.load(SeqCst) > 0 && self.taken.load(SeqCst) == seen {
            // The waiter was woken when the lock was released: give it the processor first, and
            // stop spinning when the machine does not run it soon.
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

    /// Wait, with the lock held, until another caller waits for it.
    fn until_one_waits(lock: &ConnLock) {
        let by = Instant::now() + Duration::from_secs(30);
        while lock.waiting() == 0 {
            assert!(Instant::now() < by, "no caller came for the lock");
            std::thread::yield_now();
        }
    }

    /// A caller that waits when a hold ends has the lock before the holder takes it again, each
    /// time, however often the holder comes back.
    #[test]
    fn a_caller_that_waits_has_the_lock_before_the_holder_takes_it_again() {
        let (lock, over, got) = (lock(), AtomicBool::new(false), AtomicUsize::new(0));
        std::thread::scope(|s| {
            s.spawn(|| {
                while !over.load(SeqCst) {
                    {
                        let _conn = lock.lock().unwrap();
                        got.fetch_add(1, SeqCst);
                    }
                    std::thread::yield_now();
                }
            });
            for _ in 0..500 {
                let conn = lock.lock().unwrap();
                until_one_waits(&lock);
                let (before, seen) = (got.load(SeqCst), lock.taken());
                drop(conn);
                lock.let_a_waiter_in(seen);
                let _conn = lock.lock().unwrap();
                assert!(got.load(SeqCst) > before, "the holder came back first");
            }
            over.store(true, SeqCst);
        });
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
        lock.let_a_waiter_in(seen);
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
