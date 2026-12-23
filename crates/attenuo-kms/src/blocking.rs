//! Waiting on a thread that may belong to an async runtime.

use tokio::runtime::{Handle, RuntimeFlavor};

/// Run `wait`, which blocks this thread. On a worker of a multi-thread tokio runtime the
/// runtime moves its other tasks away first; elsewhere (a blocking thread, a program's start)
/// it just runs.
pub(crate) fn blocking<T>(wait: impl FnOnce() -> T) -> T {
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}
