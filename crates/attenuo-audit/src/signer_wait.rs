//! How long a caller waits for the checkpoint signer and for the writer when nothing says
//! otherwise, and what the signer was doing when such a wait ended.
//!
//! In a build without the feature `testing` the waits are the two constants, [`SIGNING_BUDGET`]
//! and [`DEFAULT_APPEND_TIMEOUT`], and nothing can change them. A test process can take both
//! bounds off ([`without_bounds_for_tests`]): a machine or a disk that stops for longer than a
//! bound says nothing about the code under test. It must hand over what ends a run that hangs,
//! and that is told of every store that opens. A test about a bound sets its own.

use std::time::Duration;

use crate::chain_engine::SIGNING_BUDGET;
use crate::sqlite::DEFAULT_APPEND_TIMEOUT;

/// A wait without an end. Not `Duration::MAX`, which no `Instant` can be moved by.
#[cfg(any(test, feature = "testing"))]
pub(crate) const NO_END: Duration = Duration::from_secs(365 * 24 * 3600);

/// What is told of every store that opens, in a process whose waits have no bound.
#[cfg(any(test, feature = "testing"))]
static WITHOUT_BOUNDS: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Tests: from now on, no caller of this process waits by default for a shorter time than it
/// takes, for the checkpoint signer or for the writer. `opened` is called for every store that
/// opens: it ends a run that hangs. Opt-in, and not a part of the feature: the feature is also on
/// in the binaries that a test starts, and those keep their bounds.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn without_bounds_for_tests(opened: fn()) {
    let _ = WITHOUT_BOUNDS.set(opened);
}

/// What to tell of a store that opens, when the waits of this process have no bound.
#[cfg(any(test, feature = "testing"))]
fn without_bounds() -> Option<fn()> {
    // This crate's own unit tests never have one.
    #[cfg(test)]
    let own: Option<fn()> = Some(crate::hang_watchdog::hang_watchdog);
    #[cfg(not(test))]
    let own = None;
    WITHOUT_BOUNDS.get().copied().or(own)
}

/// A store opens.
pub(crate) fn store_opens() {
    #[cfg(any(test, feature = "testing"))]
    if let Some(opened) = without_bounds() {
        opened();
    }
}

/// How long a caller waits for a pass of the signer: [`SIGNING_BUDGET`].
pub(crate) fn default_signer_wait() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if without_bounds().is_some() {
        return NO_END;
    }
    SIGNING_BUDGET
}

/// How long an append waits for the writer: [`DEFAULT_APPEND_TIMEOUT`]. The server asks for it
/// when its config does not say otherwise.
#[doc(hidden)]
#[must_use]
pub fn default_append_timeout() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if without_bounds().is_some() {
        return NO_END;
    }
    DEFAULT_APPEND_TIMEOUT
}

/// What a pass of the signer does now. A caller whose wait ends says it, so that a slow store is
/// not taken for a slow key backend.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// No pass runs.
    #[default]
    Idle,
    /// It reads what is owed, or waits for the store to read it.
    Read,
    /// It opens sealed entries.
    Open,
    /// It waits for a signature.
    Sign,
    /// It stores what is signed.
    Store,
    /// It hands stored checkpoints on.
    HandOn,
}

impl Step {
    /// The detail of the error of a caller whose wait ended. `waits_for_keys`: a chain it asked
    /// for is left out of the passes until its keys come.
    pub(crate) fn wait_ended(self, waits_for_keys: bool) -> &'static str {
        if waits_for_keys {
            return "no checkpoint was stored in time: the keys of the sealed entries it covers \
                    had not come";
        }
        match self {
            Self::Idle => "no checkpoint was stored in time: the signer had not begun a pass",
            Self::Read => {
                "no checkpoint was stored in time: the signer was reading the audit store"
            }
            Self::Open => "no checkpoint was stored in time: the signer was opening sealed entries",
            Self::Sign => {
                "no checkpoint was stored in time: the signer was waiting for a signature"
            }
            Self::Store => {
                "no checkpoint was stored in time: the signer was writing to the audit store"
            }
            Self::HandOn => {
                "no checkpoint was stored in time: the signer was handing on what it had stored"
            }
        }
    }
}

/// The detail when the pass a caller waited for ended, and the head has no checkpoint.
pub(crate) const HEAD_NOT_COVERED: &str =
    "the pass of the signer ended without a checkpoint of the head";
