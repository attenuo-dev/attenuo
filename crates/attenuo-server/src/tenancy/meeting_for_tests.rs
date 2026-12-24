//! Tests: where two reloads meet.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

/// Two reloads each wait here until the other has come too, for [`Meeting::LIMIT`] at most. A
/// `std::sync::Barrier` has no limit: a test whose two reloads run one after the other would
/// hang there and never say why.
#[derive(Default)]
pub(crate) struct Meeting {
    here: Mutex<usize>,
    came: Condvar,
}

impl Meeting {
    /// How long the first one waits for the second.
    const LIMIT: Duration = Duration::from_secs(20);

    /// How long a test waits for the answer of a reload that comes here: longer than one waits
    /// for the other, so the failure of [`wait`](Self::wait) is the one that is shown.
    pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(60);

    /// Wait for the other one.
    ///
    /// # Panics
    ///
    /// When it did not come in time: the caller's reload then fails, and the test with it.
    pub(crate) fn wait(&self) {
        let mut here = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        *here += 1;
        self.came.notify_all();
        let (here, _) = self
            .came
            .wait_timeout_while(here, Self::LIMIT, |here| *here < 2)
            .unwrap_or_else(PoisonError::into_inner);
        let alone = *here < 2;
        drop(here);
        assert!(
            !alone,
            "the other reload did not come while this one waited"
        );
    }
}
