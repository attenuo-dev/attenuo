//! Console sign-in state (`[admin_ui.oidc]`, ADR-0039 section 9): the sign-ins in progress
//! (`console_logins`) and the console sessions (`console_sessions`), schema version 12.
//!
//! **Platform rows.** Console operators are platform operators today (a role mapping's scope is
//! `platform` or absent), so these tables have no `tenant` column and the trait takes no
//! tenant: [`ConsoleSessionStore`] is implemented by the unscoped stores only, like
//! [`ReplayStore`](crate::ReplayStore).
//!
//! **No secret is stored.** Every key is a SHA-256: of the session id (the 32 random bytes of
//! the session cookie), of the session's CSRF token, of the `state` sent to the provider and
//! of the login cookie's value. The PKCE verifier and the `nonce` of a sign-in are not stored
//! at all: the server derives them from the login cookie's value, which only the browser
//! keeps (`attenuo-server`'s `console_oidc`). So the database alone cannot finish a sign-in or
//! act as a session: a copy of it (a stolen backup) holds no value a browser could send.
//! What it does hold in clear: who signed in (issuer, subject, the name shown, the claims the
//! role mappings read, `acr`), when, and the address key of each sign-in in progress.
//!
//! **Bounds, in the statement that writes.** Each call is one transaction, and every bound is
//! checked in it, with the server's clock passed in ([`ConsoleLimits`]):
//!
//! - [`console_put_login`](ConsoleSessionStore::console_put_login) deletes the sign-ins that
//!   ended, then makes room: a client address at
//!   [`max_pending_logins_per_client`](ConsoleLimits::max_pending_logins_per_client) loses its
//!   own oldest sign-in, and a full table loses the oldest sign-in of the address that holds
//!   the most. A sign-in is never refused for room, and one address can never hold more than
//!   its share.
//! - [`console_take_login`](ConsoleSessionStore::console_take_login) deletes the sign-in and
//!   returns it in one statement, so of two callbacks with one `state` exactly one has it.
//! - [`console_create_session`](ConsoleSessionStore::console_create_session) ends the
//!   sessions that ended, then the account's least recently used ones beyond
//!   [`max_sessions_per_subject`](ConsoleLimits::max_sessions_per_subject), then refuses at
//!   [`max_sessions`](ConsoleLimits::max_sessions) (and then changes nothing).
//! - [`console_touch_session`](ConsoleSessionStore::console_touch_session) deletes a session
//!   that ended and answers `None`.
//! - [`console_step_up_session`](ConsoleSessionStore::console_step_up_session) raises the
//!   `auth_time` of one live session, and only when the issuer and subject given are the
//!   session's own: the account check and the write are one transaction, so a step-up can
//!   never raise another account's session.
//! - [`console_revoke_subject`](ConsoleSessionStore::console_revoke_subject) deletes every
//!   session of one account in one statement. Every node reads sessions from the store on each
//!   request (there is no cache), so a revoked session is refused everywhere from the next
//!   request on.
//!
//! **The clock.** A session has ended at `now` when `now` is at or past its absolute end, when
//! it was last seen [`idle_seconds`](ConsoleLimits::idle_seconds) ago or more, or when it was
//! last seen more than [`clock_step_seconds`](ConsoleLimits::clock_step_seconds) after `now`:
//! the clock went back (or a node whose clock is ahead wrote it), and a session must not live
//! longer because of that. A sign-in is live while `now` is before its end and it was not
//! made more than `clock_step_seconds` after `now`. A clock that jumps forward ends sessions
//! early, which fails closed.
//!
//! **Postgres.** Every write goes through the leader fence, like the other writes of the
//! store, and every read is a fenced read: a node that does not lead neither reads nor changes
//! a session. A create and a put take one advisory lock each (`console_sessions`,
//! `console_logins`), so the caps hold under concurrent sign-ins on every connection.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::error::AuditError;

/// The most rows one [`ConsoleSessionStore::console_prune`] call deletes from each table, by
/// default (the server passes its `[leases] maintenance_batch_rows`).
pub const CONSOLE_PRUNE_BATCH: usize = 256;

/// A sign-in in progress: made by `GET /admin/ui/login`, taken once by the callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLogin {
    /// SHA-256 of the `state` sent to the provider: the key.
    pub state_sha256: [u8; 32],
    /// SHA-256 of the login cookie's value, which binds the browser that started the sign-in.
    pub binding_sha256: [u8; 32],
    /// The address key of the client that started it (`attenuo-server`'s `peer_key`: the
    /// IPv4 address, or the IPv6 /64), for the per-address bound.
    pub client: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; the sign-in cannot be completed from then on.
    pub expires_at: i64,
}

/// A console session.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsoleSession {
    /// SHA-256 of the session id (the session cookie's 32 bytes): the key.
    pub id_sha256: [u8; 32],
    /// The provider's issuer.
    pub issuer: String,
    /// The ID token's `sub`.
    pub subject: String,
    /// The name shown.
    pub display: String,
    /// The claims the role mappings read, as the ID token had them, so that the role can be
    /// worked out again from the mappings in force.
    pub claims: Map<String, Value>,
    /// The role the mappings gave at sign-in (`viewer`, `operator` or `admin`).
    pub role: String,
    /// SHA-256 of the session's CSRF token.
    pub csrf_sha256: [u8; 32],
    /// The ID token's `auth_time`, when it had one.
    pub auth_time: Option<i64>,
    /// The ID token's `acr`, when it had one.
    pub acr: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds of the last request, written at most once per
    /// [`ConsoleLimits::touch_every_seconds`].
    pub last_seen: i64,
    /// Unix seconds; the session ends then however it is used.
    pub expires_at: i64,
}

/// The bounds a call enforces, given by the caller on each call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleLimits {
    /// A session whose `last_seen` is this old has ended.
    pub idle_seconds: i64,
    /// `last_seen` is written when it is at least this old.
    pub touch_every_seconds: i64,
    /// A row stamped more than this many seconds after `now` was written by a clock ahead of
    /// this one: a session ends, a sign-in cannot be completed.
    pub clock_step_seconds: i64,
    /// Most live sessions in all.
    pub max_sessions: usize,
    /// Most live sessions of one account (issuer and `sub`).
    pub max_sessions_per_subject: usize,
    /// Most sign-ins in progress in all.
    pub max_pending_logins: usize,
    /// Most sign-ins in progress started from one client address key.
    pub max_pending_logins_per_client: usize,
}

impl ConsoleLimits {
    /// Whether `s` has ended at `now` (see the [module docs](self)).
    pub fn session_ended(&self, s: &ConsoleSession, now: i64) -> bool {
        now >= s.expires_at
            || now.saturating_sub(s.last_seen) >= self.idle_seconds
            || s.last_seen > now.saturating_add(self.clock_step_seconds)
    }

    /// Whether `l` can still be completed at `now`.
    pub fn login_live(&self, l: &ConsoleLogin, now: i64) -> bool {
        now < l.expires_at && l.created_at <= now.saturating_add(self.clock_step_seconds)
    }

    /// The bounds as the SQL statements take them: the idle cut-off (`now - idle`) and the
    /// clock-step cut-off (`now + step`).
    pub(crate) fn cutoffs(&self, now: i64) -> (i64, i64) {
        (
            now.saturating_sub(self.idle_seconds),
            now.saturating_add(self.clock_step_seconds),
        )
    }
}

/// What [`ConsoleSessionStore::console_create_session`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPut {
    /// The session is kept; `ended` sessions of the same account were ended to make room.
    Created {
        /// How many of the account's least recently used sessions were ended.
        ended: usize,
    },
    /// [`ConsoleLimits::max_sessions`] sessions are live: nothing was changed.
    Full,
}

/// What [`ConsoleSessionStore::console_step_up_session`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUp {
    /// The session's `auth_time` is now the step-up's (or was already later), its `acr` the
    /// step-up's, and it was touched.
    Raised,
    /// The session is live but belongs to another account (issuer or subject differ): nothing
    /// was changed.
    OtherAccount,
    /// No live session has that key (unknown, revoked, logged out or ended; an ended one is
    /// deleted).
    Gone,
}

/// What [`ConsoleSessionStore::console_prune`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConsolePrune {
    /// Sign-ins that ended.
    pub logins: usize,
    /// Sessions that ended.
    pub sessions: usize,
}

/// Console sign-ins in progress and console sessions (see the [module docs](self)).
///
/// # Errors
///
/// Every method fails on a store fault: [`AuditError::Poisoned`] when a writer panicked
/// holding the store's lock, [`AuditError::Database`] when a query or the commit fails,
/// [`AuditError::Serde`] when the stored claims cannot be read back, and on Postgres
/// [`AuditError::LeaderFenced`] or [`AuditError::NotLeader`] on a node that does not lead. A
/// fault changes nothing, and the caller must treat it as a refusal.
pub trait ConsoleSessionStore: Send + Sync {
    /// Keep `login` until it is taken or ends, making room as the [module docs](self) say.
    /// Returns how many other sign-ins gave way.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]); a `state_sha256` already stored.
    fn console_put_login(
        &self,
        login: &ConsoleLogin,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError>;

    /// Delete the sign-in keyed by `state_sha256` and return it when it was live at `now`.
    /// A second call for the same key returns `None`: a `state` is used once, also by two
    /// callbacks at the same moment.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_take_login(
        &self,
        state_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError>;

    /// Keep a new session, ending the account's least recently used ones beyond
    /// [`ConsoleLimits::max_sessions_per_subject`]; refused, with nothing changed, at
    /// [`ConsoleLimits::max_sessions`].
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]); an `id_sha256` already stored.
    fn console_create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError>;

    /// The live session keyed by `id_sha256`, with `last_seen` moved to `now` when it is
    /// [`ConsoleLimits::touch_every_seconds`] old. A session that ended is deleted and `None`
    /// returned.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError>;

    /// Delete the session keyed by `id_sha256`; whether there was one.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError>;

    /// A step-up of the live session keyed by `id_sha256`: when its issuer and subject are
    /// `issuer` and `subject`, set its `auth_time` to `auth_time` (or keep a later one), its
    /// `acr` to `acr`, and its `last_seen` to `now`. A session of another account is left as
    /// it was ([`StepUp::OtherAccount`]); a session that ended is deleted ([`StepUp::Gone`]).
    /// The check and the write are one transaction.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    #[allow(clippy::too_many_arguments)]
    fn console_step_up_session(
        &self,
        id_sha256: &[u8; 32],
        issuer: &str,
        subject: &str,
        auth_time: i64,
        acr: Option<&str>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError>;

    /// Delete every session of the account `issuer` and `subject`, ended or not; how many of
    /// them were live at `now`.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError>;

    /// How many sessions are live at `now`.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_live_sessions(&self, limits: &ConsoleLimits, now: i64) -> Result<usize, AuditError>;

    /// Delete up to `max_rows` sign-ins and up to `max_rows` sessions that ended at `now`:
    /// the maintenance pass, so rows nobody comes back for do not stay.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError>;
}

/// The in-memory sign-ins and sessions of [`MemoryLeaseStore`](crate::MemoryLeaseStore): lost
/// with the process, the same answers as the SQL stores.
#[derive(Debug, Default)]
pub(crate) struct MemoryConsole {
    inner: Mutex<MemoryConsoleInner>,
}

#[derive(Debug, Default)]
struct MemoryConsoleInner {
    logins: HashMap<[u8; 32], ConsoleLogin>,
    sessions: HashMap<[u8; 32], ConsoleSession>,
}

/// The least recently used first: by `last_seen`, then `created_at`, then the key, as the SQL
/// stores order them.
fn lru_key(s: &ConsoleSession) -> (i64, i64, [u8; 32]) {
    (s.last_seen, s.created_at, s.id_sha256)
}

impl MemoryConsole {
    pub(crate) fn put_login(
        &self,
        login: &ConsoleLogin,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        let mut inner = self.inner.lock()?;
        if inner.logins.contains_key(&login.state_sha256) {
            return Err(AuditError::Storage(
                "a console sign-in with this state is already stored".into(),
            ));
        }
        inner.logins.retain(|_, l| limits.login_live(l, now));
        let mut displaced = 0;
        // The client's own oldest first, down to one less than its share.
        loop {
            let mut mine: Vec<(i64, [u8; 32])> = inner
                .logins
                .values()
                .filter(|l| l.client == login.client)
                .map(|l| (l.created_at, l.state_sha256))
                .collect();
            if mine.len() < limits.max_pending_logins_per_client.max(1) {
                break;
            }
            mine.sort_unstable();
            inner.logins.remove(&mine[0].1);
            displaced += 1;
        }
        // Then, when full, the oldest of the client that holds the most.
        while inner.logins.len() >= limits.max_pending_logins.max(1) {
            let mut per: HashMap<&str, (usize, i64)> = HashMap::new();
            for l in inner.logins.values() {
                let e = per.entry(l.client.as_str()).or_insert((0, i64::MAX));
                e.0 += 1;
                e.1 = e.1.min(l.created_at);
            }
            let heaviest = per
                .iter()
                .min_by(|a, b| {
                    b.1 .0
                        .cmp(&a.1 .0)
                        .then(a.1 .1.cmp(&b.1 .1))
                        .then(a.0.cmp(b.0))
                })
                .map(|(c, _)| (*c).to_owned())
                .expect("a full table has a client");
            let oldest = inner
                .logins
                .values()
                .filter(|l| l.client == heaviest)
                .map(|l| (l.created_at, l.state_sha256))
                .min()
                .expect("the client holds a sign-in")
                .1;
            inner.logins.remove(&oldest);
            displaced += 1;
        }
        inner.logins.insert(login.state_sha256, login.clone());
        Ok(displaced)
    }

    pub(crate) fn take_login(
        &self,
        state_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError> {
        Ok(self
            .inner
            .lock()?
            .logins
            .remove(state_sha256)
            .filter(|l| limits.login_live(l, now)))
    }

    pub(crate) fn create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let mut inner = self.inner.lock()?;
        if inner.sessions.contains_key(&session.id_sha256) {
            return Err(AuditError::Storage(
                "a console session with this id is already stored".into(),
            ));
        }
        // Worked out on the live sessions first, so a refusal changes nothing.
        let live: Vec<&ConsoleSession> = inner
            .sessions
            .values()
            .filter(|s| !limits.session_ended(s, now))
            .collect();
        let mut mine: Vec<&ConsoleSession> = live
            .iter()
            .copied()
            .filter(|s| s.issuer == session.issuer && s.subject == session.subject)
            .collect();
        mine.sort_unstable_by_key(|s| lru_key(s));
        let ending = (mine.len() + 1).saturating_sub(limits.max_sessions_per_subject.max(1));
        if live.len() - ending >= limits.max_sessions {
            return Ok(SessionPut::Full);
        }
        let ended: Vec<[u8; 32]> = mine[..ending].iter().map(|s| s.id_sha256).collect();
        inner.sessions.retain(|_, s| !limits.session_ended(s, now));
        for id in &ended {
            inner.sessions.remove(id);
        }
        inner.sessions.insert(session.id_sha256, session.clone());
        Ok(SessionPut::Created { ended: ended.len() })
    }

    pub(crate) fn touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        let mut inner = self.inner.lock()?;
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(None);
        };
        if limits.session_ended(s, now) {
            inner.sessions.remove(id_sha256);
            return Ok(None);
        }
        if now.saturating_sub(s.last_seen) >= limits.touch_every_seconds {
            s.last_seen = now;
        }
        Ok(Some(s.clone()))
    }

    pub(crate) fn delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        Ok(self.inner.lock()?.sessions.remove(id_sha256).is_some())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step_up_session(
        &self,
        id_sha256: &[u8; 32],
        issuer: &str,
        subject: &str,
        auth_time: i64,
        acr: Option<&str>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let mut inner = self.inner.lock()?;
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(StepUp::Gone);
        };
        if limits.session_ended(s, now) {
            inner.sessions.remove(id_sha256);
            return Ok(StepUp::Gone);
        }
        if s.issuer != issuer || s.subject != subject {
            return Ok(StepUp::OtherAccount);
        }
        s.auth_time = Some(s.auth_time.map_or(auth_time, |t| t.max(auth_time)));
        s.acr = acr.map(str::to_owned);
        s.last_seen = now;
        Ok(StepUp::Raised)
    }

    pub(crate) fn revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        let mut inner = self.inner.lock()?;
        let mut live = 0;
        inner.sessions.retain(|_, s| {
            let mine = s.issuer == issuer && s.subject == subject;
            if mine && !limits.session_ended(s, now) {
                live += 1;
            }
            !mine
        });
        Ok(live)
    }

    pub(crate) fn live_sessions(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        Ok(self
            .inner
            .lock()?
            .sessions
            .values()
            .filter(|s| !limits.session_ended(s, now))
            .count())
    }

    pub(crate) fn prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError> {
        let mut inner = self.inner.lock()?;
        let mut logins: Vec<(i64, [u8; 32])> = inner
            .logins
            .values()
            .filter(|l| !limits.login_live(l, now))
            .map(|l| (l.expires_at, l.state_sha256))
            .collect();
        logins.sort_unstable();
        logins.truncate(max_rows);
        for (_, k) in &logins {
            inner.logins.remove(k);
        }
        let mut sessions: Vec<(i64, [u8; 32])> = inner
            .sessions
            .values()
            .filter(|s| limits.session_ended(s, now))
            .map(|s| (s.last_seen, s.id_sha256))
            .collect();
        sessions.sort_unstable();
        sessions.truncate(max_rows);
        for (_, k) in &sessions {
            inner.sessions.remove(k);
        }
        Ok(ConsolePrune {
            logins: logins.len(),
            sessions: sessions.len(),
        })
    }
}

/// The stored form of the claims: canonical JSON text.
pub(crate) fn claims_text(claims: &Map<String, Value>) -> Result<String, AuditError> {
    Ok(serde_json::to_string(claims)?)
}

/// The claims read back.
pub(crate) fn claims_from_text(text: &str) -> Result<Map<String, Value>, AuditError> {
    Ok(serde_json::from_str(text)?)
}

/// A stored 32-byte digest read back.
pub(crate) fn digest32(v: &[u8], what: &str) -> Result<[u8; 32], AuditError> {
    v.try_into()
        .map_err(|_| AuditError::Storage(format!("a stored {what} is not 32 bytes")))
}
