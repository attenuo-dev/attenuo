//! Warnings written at a pace another party sets: an unauthenticated caller, an upstream, or
//! a client's batch. Each such line is written at warn level for the first event of its key in
//! a window of [`LOG_WINDOW`], with the number of events left out since the last line
//! (`suppressed`); the others of that window are written at debug level
//! ([`attenuo_core::log_limit::LogLimit`], shared with the server). Metrics and records count
//! every event as before: only the warn lines are bounded.
//!
//! A key is a fixed text, with at most a server name the operator configured and a label from
//! a fixed set: never text the other party chose. The table of keys is bounded; when it is full
//! of keys inside their window, a new key writes at debug level until one ends.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::log_limit::LogLimit;
use attenuo_core::Clock;

/// How long one warn line stands for the later events of its key.
pub(crate) const LOG_WINDOW: Duration = Duration::from_secs(60);

/// The bounded warnings of one proxy router, on its clock.
#[derive(Debug)]
pub(crate) struct LogWindow {
    limit: LogLimit,
    clock: Arc<dyn Clock>,
}

impl LogWindow {
    /// A window of [`LOG_WINDOW`] read from `clock`.
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            limit: LogLimit::new(LOG_WINDOW),
            clock,
        }
    }

    /// `Some(suppressed)` when the line of `key` is written at warn level now, with the number
    /// of its events left out since the last one; `None` when it goes to debug level.
    pub(crate) fn admit(&self, key: &str) -> Option<u64> {
        self.limit.allow_at(key, self.clock.now())
    }
}

/// The window of the lines written where no router's clock is at hand (a stream's events
/// rewritten or dropped as they pass), on the system clock and shared by every router of the
/// process.
pub(crate) static STREAM_LOG: LogLimit = LogLimit::new(LOG_WINDOW);

/// Write a line at warn level when `$window` admits `$key` (with `suppressed`, the events left
/// out since the last), and at debug level otherwise. The rest is as `tracing::warn!` takes it:
/// fields, then the message.
macro_rules! bounded_warn {
    ($admitted:expr, $($rest:tt)+) => {
        match $admitted {
            Some(suppressed) => tracing::warn!(suppressed, $($rest)+),
            None => tracing::debug!($($rest)+),
        }
    };
}

/// [`bounded_warn!`] for an error line: error level when admitted, debug level otherwise.
macro_rules! bounded_error {
    ($admitted:expr, $($rest:tt)+) => {
        match $admitted {
            Some(suppressed) => tracing::error!(suppressed, $($rest)+),
            None => tracing::debug!($($rest)+),
        }
    };
}

pub(crate) use {bounded_error, bounded_warn};

#[cfg(test)]
mod tests {
    use super::*;

    /// The window follows the router's clock: one warn line per key and minute, the count of
    /// the events left out on the next one, keys apart.
    #[test]
    fn the_window_reads_the_routers_clock() {
        let clock = attenuo_core::ManualClock::new();
        let w = LogWindow::new(clock.clone());
        assert_eq!(w.admit("a"), Some(0));
        assert_eq!(w.admit("a"), None);
        assert_eq!(w.admit("b"), Some(0));
        clock.advance(LOG_WINDOW - Duration::from_secs(1));
        assert_eq!(w.admit("a"), None);
        clock.advance(Duration::from_secs(1));
        assert_eq!(w.admit("a"), Some(2));
    }
}
