//! Turns for work that only computes and holds much memory while it does: no more of it runs at
//! once than the machine has cores. More threads would finish none of it sooner, and each would
//! hold what it works on meanwhile. With tenancy on the turns of the tenants
//! (`crate::authz::turns`) are for this too, and these are not asked for.

use std::sync::{Condvar, Mutex, OnceLock, PoisonError};

/// How much of the work may run at once, and how much does.
pub(crate) struct CpuTurns {
    most: usize,
    running: Mutex<usize>,
    one_ended: Condvar,
}

/// A turn, until it is dropped.
pub(crate) struct CpuTurn<'a>(&'a CpuTurns);

impl CpuTurns {
    fn new(most: usize) -> Self {
        Self {
            most: most.max(1),
            running: Mutex::new(0),
            one_ended: Condvar::new(),
        }
    }

    /// How many there are.
    #[cfg(test)]
    pub(crate) fn most(&self) -> usize {
        self.most
    }

    /// Wait for a turn, on a thread that may block. Whoever has one only computes, so it comes
    /// back without waiting for anything.
    pub(crate) fn take(&self) -> CpuTurn<'_> {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let mut running = self
            .one_ended
            .wait_while(running, |n| *n >= self.most)
            .unwrap_or_else(PoisonError::into_inner);
        *running += 1;
        CpuTurn(self)
    }
}

impl Drop for CpuTurn<'_> {
    fn drop(&mut self) {
        *self
            .0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner) -= 1;
        self.0.one_ended.notify_one();
    }
}

/// The turns of this process: one for each core.
pub(crate) fn turns() -> &'static CpuTurns {
    static TURNS: OnceLock<CpuTurns> = OnceLock::new();
    TURNS.get_or_init(|| CpuTurns::new(std::thread::available_parallelism().map_or(2, usize::from)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// No more than the turns run at once, each waiter gets one, and one comes back when its work
    /// panics.
    #[test]
    fn no_more_than_the_turns_run_at_once() {
        let turns = CpuTurns::new(2);
        let (now, peak, done) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        std::thread::scope(|s| {
            for i in 0..12 {
                let (turns, now, peak, done) = (&turns, &now, &peak, &done);
                s.spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _turn = turns.take();
                        peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        now.fetch_sub(1, Ordering::SeqCst);
                        done.fetch_add(1, Ordering::SeqCst);
                        assert!(i % 3 > 0, "one that panics");
                    }));
                });
            }
        });
        assert_eq!(done.into_inner(), 12);
        assert_eq!(peak.into_inner(), 2);
        assert_eq!(*turns.running.lock().unwrap(), 0);
        assert!(super::turns().most >= 1);
    }
}
