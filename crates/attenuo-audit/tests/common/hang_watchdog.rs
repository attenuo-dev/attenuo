//! No run of a test binary hangs forever, a deadlock in the code under test included: a lock
//! that never comes back cannot be timed out from inside the test.
//!
//! What counts is the time since a test last started a node or a schema or opened a store, and not the time of the
//! whole run: that one grows with each test and with the load of the machine. A run that is stuck
//! starts nothing any more once its other tests have ended.

use std::io::Write as _;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Longer than any one test takes after its last start, also on a loaded machine.
const LIMIT: Duration = Duration::from_secs(15 * 60);

/// Called where a test starts a node or a schema, and for every store that opens: the process aborts when it is still there
/// 15 minutes after the last call.
pub fn hang_watchdog() {
    abort_after(LIMIT);
}

/// [`hang_watchdog`] with a `limit`. The first call starts the thread, and its limit holds.
pub fn abort_after(limit: Duration) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let last = || LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if last().replace(Instant::now()).is_some() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("hang-watchdog".into())
        .spawn(move || {
            loop {
                // The lock is let go of before the sleep.
                let started = *last();
                match started.and_then(|at| limit.checked_sub(at.elapsed())) {
                    Some(left) if !left.is_zero() => std::thread::sleep(left),
                    _ => break,
                }
            }
            // Not `eprintln!`: this thread has the output of the test that started it, which the
            // harness keeps to itself, and nobody would see why the run ended.
            let _ = writeln!(
                std::io::stderr(),
                "\nhang-watchdog: no test started a node or a schema or opened a store for {limit:?}, and the run \
                 did not end: aborting. A test that has no result above hangs."
            );
            std::process::abort();
        });
}
