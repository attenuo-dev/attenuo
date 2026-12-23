//! Delegated token keys in the server (ADR-0041 section 2): the short-lived Ed25519 keys that
//! sign the tokens in place of an issuer key held by a key service. This module makes them, has
//! the issuer key (the **authority**) certify them, records, stores and publishes them, and
//! replaces each in time. What a key and its certificate are is in
//! [`attenuo_token::delegation`]; the table of the certificates is
//! [`attenuo_audit::DelegatedKeys`].
//!
//! **No setting turns this on.** `token_signing = "delegated"` is refused by every section
//! ([`crate::config::TokenSigningKeys`]), so a running server has no [`Keeper`]. The tests build
//! one through [`AppState::from_config_with_delegated_keys_for_tests`](crate::state::AppState::from_config_with_delegated_keys_for_tests).
//! It is refused there on a store with a leader lease (Postgres) and with tenancy on.
//!
//! # The order of a new key
//!
//! | Step | A crash after it leaves |
//! |---|---|
//! | 1. The key is made, in memory only | nothing |
//! | 2. The authority certifies it | a line in the key service's own log |
//! | 3. The audit record `admin.keys.delegate`, or nothing more is done | a record whose key has no row: it was never published and signed nothing |
//! | 4. The row of the certificate | a row in force: the next start lists the key until its `verify_until`, and nobody can sign with it |
//! | 5. The key is in the JWKS and verifies | the same |
//! | 6. At its first use, it signs | the same, and its tokens verify until they expire |
//!
//! So whatever a token was signed with has a record and a row. The private half is in this
//! process alone and ends with it: a start makes a key of its own, and never waits for one.
//! Steps 3 to 6 hold the lock of the keys reload, and are left out when the authority changed
//! since step 2.
//!
//! # When there is no key
//!
//! A key that cannot be made leaves the one in use as it is. It is tried again after 2 s, then
//! after twice as long each time, up to 60 s. The old key never signs past its `not_after`: from
//! then on a request for a token is answered `503` `signer_unavailable`, until a key is made,
//! which then signs at once.
//!
//! # What a start does with the rows
//!
//! Every row in force is read, and each certificate is checked again (`admit`): one that the
//! authority did not sign, nor a retired key the config still lists, is left out with a log
//! line, and its tokens are refused. When the rows cannot be read at all, because one of them is
//! damaged, the server starts, trusts none of them, makes no key and signs no token, and reads
//! them again until it can. It fails closed for signing and trusting, and it is not kept from
//! starting, since the way out of such a table is a withdrawal, which a running server makes.
//! A retired key of the config that has a row, a withdrawn one too, refuses the start: it would
//! be trusted with no end to it ([`Manager::check_retired_keys`]), and the config is what has
//! to change.
//!
//! # What is not built yet
//!
//! A takeover, and with it Postgres; a keys reload, which is refused while delegated keys sign;
//! a withdrawal of all keys; a change back to direct signing. A [`Manager`] is for one tenant
//! and takes its handles on the stores from outside, so that each of them, and the key history
//! of the authority ([`Manager::changed_at`]), has its place here.

mod manager;
mod schedule;

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub(crate) use manager::{Manager, Parts};

/// What the certificates call a node that is the only one of its store. They are public, so it is
/// not the name of the host.
pub(crate) const ONLY_NODE: &str = "single";

/// How often the clock is looked at: a clock that was set, and a time that has come, are noticed
/// within this.
const TICK: Duration = Duration::from_secs(1);

/// What `/readyz` says of the delegated keys as `checks.delegated_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyStatus {
    /// A key signs, and the last try to make one went well.
    Ok,
    /// A key signs, and the next one could not be made so far.
    Failing,
    /// No key signs: no token is issued.
    None,
}

impl KeyStatus {
    /// `ok`, `failing` or `none`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failing => "failing",
            Self::None => "none",
        }
    }
}

/// Ends the thread, and holds the end off while a new key is recorded, stored and published.
#[derive(Default)]
pub(crate) struct Gate {
    closed: Mutex<bool>,
    end: Condvar,
}

impl Gate {
    /// Nothing is recorded, stored or published once this returns.
    fn close(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.end.notify_all();
    }

    /// Wait for `timeout`. Whether the gate is closed.
    fn wait(&self, timeout: Duration) -> bool {
        let closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        *self
            .end
            .wait_timeout_while(closed, timeout, |closed| !*closed)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// Hold the gate open; `None` when it is closed.
    fn enter(&self) -> Option<std::sync::MutexGuard<'_, bool>> {
        let closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        (!*closed).then_some(closed)
    }
}

/// The delegated keys of a running server, and the thread that keeps them: asking the authority
/// waits for a key service, which no request may do and no timer of the runtime should.
///
/// Dropping it ends the thread. It does not wait for a signature that is being asked for, and
/// that signature is not used.
pub(crate) struct Keeper {
    manager: Arc<Manager>,
}

impl Keeper {
    /// Read the rows, make the first key and have it sign, then start the thread.
    ///
    /// # Errors
    ///
    /// As [`Manager::start`]; when the thread cannot be started.
    pub(crate) fn start(manager: Manager) -> anyhow::Result<Self> {
        manager.start()?;
        let manager = Arc::new(manager);
        let kept = Arc::clone(&manager);
        let started = Instant::now();
        std::thread::Builder::new()
            .name("attenuo-token-keys".into())
            .spawn(move || {
                while !kept.gate().wait(TICK) {
                    // A panic here would end the keys an hour later, with no word of why.
                    let step = std::panic::AssertUnwindSafe(|| kept.step(started.elapsed()));
                    if std::panic::catch_unwind(step).is_err() {
                        kept.panicked(started.elapsed());
                    }
                }
            })
            .map_err(|e| anyhow::anyhow!("the thread of the delegated token keys: {e}"))?;
        Ok(Self { manager })
    }

    /// What `/readyz` says.
    pub(crate) fn status(&self) -> KeyStatus {
        self.manager.status()
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.manager.gate().close();
    }
}

#[cfg(test)]
mod manager_tests;
