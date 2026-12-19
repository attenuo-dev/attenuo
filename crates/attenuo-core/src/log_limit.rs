//! A bound on how often one kind of log line is written per key, so that a party whose pace
//! the server or the proxy does not set (a tenant, an upstream, an unauthenticated caller)
//! cannot write the log at its own rate.
//!
//! The first line of a key in a window is written; the rest of that window are left out and
//! counted, and the next line written for the key carries that count. Callers write the left
//! out lines at debug level, so nothing is lost to a log read at that level.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The most keys one [`LogLimit`] tracks. A key that finds it full, every key inside its
/// window, logs nothing: the memory stays bounded.
pub const MAX_KEYS: usize = 4096;

/// At most one line per key and `every`.
#[derive(Debug)]
pub struct LogLimit {
    every: Duration,
    /// Each key's last line and the lines left out since.
    seen: Mutex<BTreeMap<String, (Instant, u64)>>,
}

impl LogLimit {
    /// A limit of one line per key and `every`.
    pub const fn new(every: Duration) -> Self {
        Self {
            every,
            seen: Mutex::new(BTreeMap::new()),
        }
    }

    /// `Some(left_out)` when a line for `key` may be written now, with the number of lines
    /// left out for it since the last one; `None` when it is to be left out.
    pub fn allow(&self, key: &str) -> Option<u64> {
        self.allow_at(key, Instant::now())
    }

    /// [`allow`](Self::allow) at `now`, for a caller with a clock of its own.
    pub fn allow_at(&self, key: &str, now: Instant) -> Option<u64> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((last, left_out)) = seen.get_mut(key) {
            if now.saturating_duration_since(*last) < self.every {
                *left_out = left_out.saturating_add(1);
                return None;
            }
            let n = *left_out;
            *last = now;
            *left_out = 0;
            return Some(n);
        }
        if seen.len() >= MAX_KEYS {
            let every = self.every;
            seen.retain(|_, (last, _)| now.saturating_duration_since(*last) < every);
            if seen.len() >= MAX_KEYS {
                return None;
            }
        }
        seen.insert(key.to_owned(), (now, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line per key and window, with the count of the lines left out; another key has a
    /// window of its own; the table stays within its bound.
    #[test]
    fn one_line_per_key_and_window() {
        let l = LogLimit::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert_eq!(l.allow_at("a", t0), Some(0));
        assert_eq!(l.allow_at("a", t0 + Duration::from_secs(1)), None);
        assert_eq!(l.allow_at("a", t0 + Duration::from_secs(59)), None);
        assert_eq!(l.allow_at("b", t0 + Duration::from_secs(2)), Some(0));
        assert_eq!(l.allow_at("a", t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(l.allow_at("a", t0 + Duration::from_secs(61)), None);
        for i in 0..MAX_KEYS {
            l.allow_at(&format!("k{i}"), t0 + Duration::from_secs(70));
        }
        assert!(l.seen.lock().unwrap().len() <= MAX_KEYS);
        assert_eq!(l.allow_at("new", t0 + Duration::from_secs(70)), None);
        assert_eq!(l.allow_at("new", t0 + Duration::from_secs(200)), Some(0));
    }
}
