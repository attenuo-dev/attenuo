//! Delegated token keys in the server (ADR-0041 section 2): the short-lived Ed25519 keys that
//! sign the tokens in place of an issuer key held by a key service. This module makes them, has
//! the issuer key (the **authority**) certify them, records, stores and publishes them, and
//! replaces each in time. What a key and its certificate are is in
//! [`attenuo_token::delegation`]; the table of the certificates is
//! [`attenuo_audit::DelegatedKeys`].
//!
//! **No setting turns this on.** `token_signing = "delegated"` is refused by every section
//! ([`crate::config::TokenSigningKeys`]), so on a running server the issuer key signs the
//! tokens. The tests turn it on through `AppState::from_config_with_delegated_keys_for_tests` and
//! its twin for Postgres, which are in no build without the feature `testing`. It is refused
//! there with tenancy on.
//!
//! Every server has a [`Keeper`] for its default tenant all the same. Where the issuer key signs
//! the tokens it makes no key and has no thread, unless something is left to do: it trusts the
//! keys that are still in force after a change back to direct signing, until their time, and it
//! can withdraw them.
//!
//! # The order of a new key
//!
//! | Step | A crash after it leaves |
//! |---|---|
//! | 1. The key is made, in memory only | nothing |
//! | 2. The authority certifies it | a line in the key service's own log |
//! | 3. The audit record `admin.keys.delegate`, or nothing more is done | a record whose key has no row: it was never published and signed nothing |
//! | 4. The row of the certificate | a row in force: the next start, or the next leader, lists the key until its `verify_until`, and nobody can sign with it |
//! | 5. The key is in the JWKS and verifies | the same |
//! | 6. At its first use, it signs | the same, and its tokens verify until they expire |
//!
//! So whatever a token was signed with has a record and a row. The private half is in this
//! process alone and ends with it: a start makes a key of its own, and never waits for one.
//! Steps 3 to 6 hold the lock of the [`Manager`], and are left out when the authority changed,
//! the keys were withdrawn or the term ended since step 2.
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
//! With `[encryption]` (ADR-0040) the record of step 3 is sealed under the customer's key. While
//! that key cannot be used no delegated key is made, a server starts without one, and the
//! private key of each try is dropped. The rows are certificates of public keys, stored in the
//! clear, so the keys of before are read and trusted all the same, and a withdrawal is made: it
//! stands without its record.
//!
//! A start makes a key and the keys before stay listed, so a server that starts over and over
//! lists more and more of them. Once there are many the key of a start waits
//! ([`schedule::Schedule::wait_for_room`]), and `/readyz` says `waiting`.
//!
//! # With a leader lease
//!
//! Only the leader makes keys and lists them: a standby answers its public documents with
//! `503 not_leader`, as every other route. So there is one list, and it is the one of whoever
//! signs. A takeover reads the rows, the old leader's too, and makes a key of its own, after its
//! promotion and before the node serves ([`Keeper::take_over`]). Every write is fenced by the
//! epoch, so a node that was replaced stores and records no key.
//!
//! A step and a withdrawal act in the term they were admitted in. One that waited while that
//! term ended changes nothing, also when the node leads again by then.
//!
//! A node that was replaced signs nothing more. The requests it still answers are refused when
//! its lease runs out, by its own clock. Then its thread drops the keys from memory: within a
//! second, or once the signature it waits for has come or failed ([`Manager::turn`]). That holds
//! for the keys of before a change back to direct signing too. What bounds the keys for everybody
//! else is the certificate: no token of them outlives `verify_until`, and a withdrawal on the new
//! leader takes them at once.
//!
//! A node that leads again trusts no delegated key of before until it has read the rows: its
//! takeover drops them before anything else ([`Keeper::begin_term`]). So one that another leader
//! withdrew does not come back, also when the thread had no time to drop it or the rows cannot be
//! read. Until they are read the node refuses the tokens of all of them, and `/readyz` says so.
//!
//! # A keys reload and a withdrawal
//!
//! A keys reload keeps the delegated keys that the new set of issuer keys still vouches for, and
//! has the next one made under the new authority at once ([`Adopting`]). A withdrawal takes every
//! key out of memory and out of the store ([`Manager::withdraw`]).
//!
//! # What is not built yet
//!
//! Tenants with delegated keys of their own. A [`Manager`] is for one tenant and takes its
//! handles on the stores from outside, so another tenant is one more of them. The key history of
//! the authority will take the place of [`Manager::changed_at`].

mod known;
mod manager;
mod schedule;

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

pub(crate) use manager::{
    AdoptError, Adopting, Manager, Parts, Withdrawal, NOT_WITHDRAWN, WITHDRAW_TOOL,
};

/// What the certificates call a node that is the only one of its store. They are public, so it is
/// not the name of the host. A leader is `leader-<epoch>`.
pub(crate) const ONLY_NODE: &str = "single";

/// How often the clock is looked at: a clock that was set, and a time that has come, are noticed
/// within this.
const TICK: Duration = Duration::from_secs(1);

/// What `/readyz` says of the delegated keys as `checks.delegated_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyStatus {
    /// A key signs, and the last try to make one went well.
    Ok,
    /// A key signs, and the next one could not be made so far. Where the issuer key signs the
    /// tokens: the rows of the time before are not read, or not withdrawn.
    Failing,
    /// No key signs, because so many are in force that the next one has to wait: no token is
    /// issued for up to about a minute.
    Waiting,
    /// No key signs: no token is issued.
    None,
}

impl KeyStatus {
    /// `ok`, `failing`, `waiting` or `none`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failing => "failing",
            Self::Waiting => "waiting",
            Self::None => "none",
        }
    }
}

/// Whether this thread does the work of a takeover, before the node serves.
pub(crate) fn in_takeover() -> bool {
    let scope = crate::cluster::Scope::current();
    matches!(scope, Some(crate::cluster::Scope::Takeover { .. }))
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
    /// Whether the thread runs. The thread holds it to look whether it may end.
    runs: Arc<Mutex<bool>>,
}

impl Keeper {
    /// Read the rows, make the first key and have it sign, then start the thread, as
    /// [`Manager::start`] says for each kind of node.
    ///
    /// # Errors
    ///
    /// As [`Manager::start`]; when the thread cannot be started.
    pub(crate) fn start(manager: Manager) -> anyhow::Result<Self> {
        manager.start()?;
        let keeper = Self {
            manager: Arc::new(manager),
            runs: Arc::default(),
        };
        keeper.keep()?;
        Ok(keeper)
    }

    /// Have the thread run while there is something for it to do.
    fn keep(&self) -> anyhow::Result<()> {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        if *runs || !self.manager.has_work() {
            return Ok(());
        }
        let (kept, running) = (Arc::clone(&self.manager), Arc::clone(&self.runs));
        std::thread::Builder::new()
            .name("attenuo-token-keys".into())
            .spawn(move || {
                while !kept.gate().wait(TICK) {
                    // A panic here would end the keys an hour later, with no word of why.
                    let turn = std::panic::AssertUnwindSafe(|| kept.turn());
                    if std::panic::catch_unwind(turn).is_err() {
                        kept.panicked(kept.since());
                    }
                    let mut runs = running.lock().unwrap_or_else(PoisonError::into_inner);
                    if !kept.has_work() {
                        *runs = false;
                        break;
                    }
                }
            })
            .map_err(|e| anyhow::anyhow!("the thread of the delegated token keys: {e}"))?;
        *runs = true;
        Ok(())
    }

    /// As [`keep`](Self::keep), for a server that runs: a thread that cannot be started is
    /// logged.
    fn keep_on(&self) {
        if let Err(error) = self.keep() {
            tracing::error!(%error, "what is left to do for the delegated token keys is not done");
        }
    }

    /// What `/readyz` says; `None` when it has nothing to say of delegated keys.
    pub(crate) fn status(&self) -> Option<KeyStatus> {
        self.manager.status()
    }

    /// Whether delegated keys sign the tokens.
    pub(crate) fn delegates(&self) -> bool {
        self.manager.delegates()
    }

    /// The times of the delegated keys in force; `None` when the issuer key signs the tokens.
    pub(crate) fn times(&self) -> Option<crate::config::DelegatedKeyTimes> {
        self.manager.times()
    }

    /// [`Manager::begin_term`]: what a takeover does first with the keys.
    ///
    /// # Errors
    ///
    /// As there.
    pub(crate) fn begin_term(&self) -> anyhow::Result<()> {
        self.manager.begin_term()
    }

    /// In the takeover of a term, once its promotion is recorded: trust the rows in force and
    /// make this node's first key, which signs at once. What fails is tried again by the thread,
    /// and until then no token is signed. Blocking: it asks the authority.
    pub(crate) fn take_over(&self) {
        self.manager.step_now();
        self.keep_on();
    }

    /// Make the key that is missing after a keys reload or a withdrawal, and answer the `kid` of
    /// the one that signs, `None` when there is none. Blocking: it asks the authority.
    pub(crate) fn sign_again(&self) -> Option<String> {
        if self.manager.signs().is_none() {
            self.manager.step_now();
        }
        self.manager.signs()
    }

    /// [`Manager::withdraw`], tried again by the thread when the store did not take it.
    ///
    /// # Errors
    ///
    /// As there.
    pub(crate) fn withdraw(
        &self,
        who: &crate::operators::AdminIdentity,
        record_first: bool,
    ) -> Result<Withdrawal, crate::error::ApiError> {
        let withdrawn = self.manager.withdraw(who, record_first);
        self.keep_on();
        withdrawn
    }

    /// The first of the retired keys in `keys` that was a delegated key, whatever became of it.
    /// Blocking: it asks the store.
    ///
    /// # Errors
    ///
    /// The store cannot say.
    #[cfg(feature = "postgres")]
    pub(crate) fn among_retired(
        &self,
        keys: &crate::issuer_keys::IssuerKeys,
    ) -> anyhow::Result<Option<String>> {
        self.manager.delegated_among(keys)
    }

    /// [`Manager::adopting`].
    pub(crate) fn adopting(&self) -> Adopting<'_> {
        self.manager.adopting()
    }

    /// The keys that `adopting` made are in force ([`Adopting::done`]). The reload may have
    /// brought keys of before back, by naming the retired key that certified them.
    pub(crate) fn adopted(&self, adopting: Adopting<'_>) {
        adopting.done();
        self.keep_on();
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.manager.gate().close();
    }
}

#[cfg(test)]
mod manager_tests;
