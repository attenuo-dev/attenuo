//! Where console sign-ins and sessions are kept: the [`ConsoleSessions`] trait, and
//! [`MemorySessions`], the in-memory store of this release.
//!
//! The trait is shaped for a database-backed store (the next release): every key is a SHA-256,
//! so the store never holds a session id or a CSRF token; every time is unix seconds from the
//! server clock, given by the caller; each call is one short statement or transaction (put,
//! take-and-delete, read-and-maybe-update, delete); every call may fail with
//! [`SessionStoreError::Store`]. The caps and the idle timeout are the store's
//! ([`SessionLimits`]), so a database store enforces them in the same statement that writes.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::operators::AdminRole;

/// A sign-in in progress: made by `GET /admin/ui/login`, taken (once) by the callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLogin {
    /// SHA-256 of the `state` sent to the provider: the key.
    pub state_sha256: [u8; 32],
    /// SHA-256 of the `__Host-attenuo-login` cookie's value, which binds the browser that
    /// started the sign-in to it.
    pub binding_sha256: [u8; 32],
    /// The `nonce` the ID token must carry.
    pub nonce: String,
    /// The PKCE `code_verifier`.
    pub verifier: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; the sign-in cannot be completed from then on.
    pub expires_at: i64,
}

/// A console session.
#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    /// SHA-256 of the session id (the `__Host-attenuo-session` cookie's 32 bytes): the key.
    pub id_sha256: [u8; 32],
    /// The provider's issuer.
    pub issuer: String,
    /// The ID token's `sub`.
    pub subject: String,
    /// The name shown ([`crate::operators::SsoOperator::display`]).
    pub display: String,
    /// The claims the role mappings read, as the ID token had them, so that new mappings can
    /// be applied to a live session.
    pub claims: Map<String, Value>,
    /// The role the mappings gave at sign-in.
    pub role: AdminRole,
    /// SHA-256 of the session's CSRF token.
    pub csrf_sha256: [u8; 32],
    /// The ID token's `auth_time`, when it had one (step-up, a later release).
    pub auth_time: Option<i64>,
    /// The ID token's `acr`, when it had one.
    pub acr: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds of the last request, written at most once per
    /// [`SessionLimits::touch_every_seconds`].
    pub last_seen: i64,
    /// Unix seconds; the session ends then however it is used (the absolute lifetime).
    pub expires_at: i64,
}

/// The bounds a store enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// A session whose `last_seen` is this old has ended.
    pub idle_seconds: i64,
    /// `last_seen` is written when it is at least this old: at most once a minute.
    pub touch_every_seconds: i64,
    /// Most live sessions in all; a sign-in beyond it is refused.
    pub max_sessions: usize,
    /// Most live sessions of one account (issuer and `sub`); a sign-in beyond it ends that
    /// account's least recently used session.
    pub max_sessions_per_subject: usize,
    /// Most sign-ins in progress; one more is refused until some complete or expire.
    pub max_pending_logins: usize,
}

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionStoreError {
    /// [`SessionLimits::max_pending_logins`] sign-ins are in progress.
    #[error("too many sign-ins are in progress")]
    LoginsFull,
    /// [`SessionLimits::max_sessions`] sessions are live.
    #[error("too many console sessions are live")]
    SessionsFull,
    /// The store failed (a database store).
    #[error("the session store failed: {0}")]
    Store(String),
}

/// Console sign-ins in progress and console sessions.
pub trait ConsoleSessions: Send + Sync {
    /// Keep `login` until it is taken or expires.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::LoginsFull`] at the cap; [`SessionStoreError::Store`].
    fn put_login(&self, login: PendingLogin, now: i64) -> Result<(), SessionStoreError>;

    /// Remove and return the sign-in whose `state` hashes to `state_sha256`, if it has not
    /// expired. A second call for the same key returns `None`: a `state` is used once.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    fn take_login(
        &self,
        state_sha256: &[u8; 32],
        now: i64,
    ) -> Result<Option<PendingLogin>, SessionStoreError>;

    /// Keep a new session, ending the account's least recently used one when it is at
    /// [`SessionLimits::max_sessions_per_subject`].
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::SessionsFull`] at the total cap; [`SessionStoreError::Store`].
    fn create(&self, session: Session, now: i64) -> Result<(), SessionStoreError>;

    /// The live session whose id hashes to `id_sha256`, with `last_seen` moved to `now` when
    /// it is [`SessionLimits::touch_every_seconds`] old. A session past its idle timeout or its
    /// absolute lifetime is deleted and `None` is returned.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    fn touch(&self, id_sha256: &[u8; 32], now: i64) -> Result<Option<Session>, SessionStoreError>;

    /// Delete the session whose id hashes to `id_sha256`; whether there was one.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    fn delete(&self, id_sha256: &[u8; 32]) -> Result<bool, SessionStoreError>;

    /// How many sessions are live at `now`.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    fn live(&self, now: i64) -> Result<usize, SessionStoreError>;
}

/// The in-memory [`ConsoleSessions`]: lost on restart, and not shared between the nodes of a
/// cluster. Which is why `[admin_ui.oidc]` is refused at start in this release.
pub struct MemorySessions {
    limits: SessionLimits,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    logins: HashMap<[u8; 32], PendingLogin>,
    sessions: HashMap<[u8; 32], Session>,
}

impl MemorySessions {
    /// An empty store with these bounds.
    pub fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves only whole entries behind.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ended(&self, s: &Session, now: i64) -> bool {
        now >= s.expires_at || now.saturating_sub(s.last_seen) >= self.limits.idle_seconds
    }
}

impl ConsoleSessions for MemorySessions {
    fn put_login(&self, login: PendingLogin, now: i64) -> Result<(), SessionStoreError> {
        let mut inner = self.lock();
        inner.logins.retain(|_, l| now < l.expires_at);
        if inner.logins.len() >= self.limits.max_pending_logins {
            return Err(SessionStoreError::LoginsFull);
        }
        inner.logins.insert(login.state_sha256, login);
        Ok(())
    }

    fn take_login(
        &self,
        state_sha256: &[u8; 32],
        now: i64,
    ) -> Result<Option<PendingLogin>, SessionStoreError> {
        Ok(self
            .lock()
            .logins
            .remove(state_sha256)
            .filter(|l| now < l.expires_at))
    }

    fn create(&self, session: Session, now: i64) -> Result<(), SessionStoreError> {
        let mut inner = self.lock();
        inner.sessions.retain(|_, s| !self.ended(s, now));
        loop {
            let mine: Vec<(&[u8; 32], i64)> = inner
                .sessions
                .iter()
                .filter(|(_, s)| s.issuer == session.issuer && s.subject == session.subject)
                .map(|(k, s)| (k, s.last_seen))
                .collect();
            if mine.len() < self.limits.max_sessions_per_subject {
                break;
            }
            let oldest = *mine
                .iter()
                .min_by_key(|(_, seen)| *seen)
                .map(|(k, _)| *k)
                .expect("at least one session at the cap");
            inner.sessions.remove(&oldest);
        }
        if inner.sessions.len() >= self.limits.max_sessions {
            return Err(SessionStoreError::SessionsFull);
        }
        inner.sessions.insert(session.id_sha256, session);
        Ok(())
    }

    fn touch(&self, id_sha256: &[u8; 32], now: i64) -> Result<Option<Session>, SessionStoreError> {
        let mut inner = self.lock();
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(None);
        };
        if self.ended(s, now) {
            inner.sessions.remove(id_sha256);
            return Ok(None);
        }
        if now.saturating_sub(s.last_seen) >= self.limits.touch_every_seconds {
            s.last_seen = now;
        }
        Ok(Some(s.clone()))
    }

    fn delete(&self, id_sha256: &[u8; 32]) -> Result<bool, SessionStoreError> {
        Ok(self.lock().sessions.remove(id_sha256).is_some())
    }

    fn live(&self, now: i64) -> Result<usize, SessionStoreError> {
        Ok(self
            .lock()
            .sessions
            .values()
            .filter(|s| !self.ended(s, now))
            .count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: SessionLimits = SessionLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        max_sessions: 3,
        max_sessions_per_subject: 2,
        max_pending_logins: 2,
    };

    fn session(id: u8, sub: &str, now: i64) -> Session {
        Session {
            id_sha256: [id; 32],
            issuer: "https://idp.example".into(),
            subject: sub.into(),
            display: sub.into(),
            claims: Map::new(),
            role: AdminRole::Viewer,
            csrf_sha256: [0; 32],
            auth_time: None,
            acr: None,
            created_at: now,
            last_seen: now,
            expires_at: now + 3600,
        }
    }

    fn login(id: u8, now: i64) -> PendingLogin {
        PendingLogin {
            state_sha256: [id; 32],
            binding_sha256: [id; 32],
            nonce: "n".into(),
            verifier: "v".into(),
            created_at: now,
            expires_at: now + 600,
        }
    }

    #[test]
    fn a_login_is_taken_once_and_not_after_it_expires() {
        let s = MemorySessions::new(LIMITS);
        s.put_login(login(1, 0), 0).unwrap();
        s.put_login(login(2, 0), 0).unwrap();
        assert_eq!(
            s.put_login(login(3, 0), 0),
            Err(SessionStoreError::LoginsFull)
        );
        assert!(s.take_login(&[1; 32], 10).unwrap().is_some());
        assert!(s.take_login(&[1; 32], 10).unwrap().is_none());
        assert!(s.take_login(&[2; 32], 600).unwrap().is_none());
        // Expired logins free their place.
        s.put_login(login(4, 0), 0).unwrap();
        s.put_login(login(5, 700), 700).unwrap();
        s.put_login(login(6, 700), 700).unwrap();
    }

    #[test]
    fn idle_and_absolute_ends_and_the_minute_touch() {
        let s = MemorySessions::new(LIMITS);
        s.create(session(1, "a", 0), 0).unwrap();
        // Within a minute last_seen is not written.
        assert_eq!(s.touch(&[1; 32], 59).unwrap().unwrap().last_seen, 0);
        assert_eq!(s.touch(&[1; 32], 60).unwrap().unwrap().last_seen, 60);
        // Idle: 900 s after the last written last_seen.
        assert!(s.touch(&[1; 32], 959).unwrap().is_some());
        assert!(s.touch(&[1; 32], 959 + 900).unwrap().is_none());
        assert!(
            s.touch(&[1; 32], 0).unwrap().is_none(),
            "an ended session is deleted"
        );
        // Absolute: at expires_at, however recently used.
        s.create(session(2, "a", 0), 0).unwrap();
        for t in (0..3600).step_by(300) {
            assert!(s.touch(&[2; 32], t).unwrap().is_some(), "{t}");
        }
        assert!(s.touch(&[2; 32], 3600).unwrap().is_none());
    }

    #[test]
    fn caps_per_subject_and_in_total() {
        let s = MemorySessions::new(LIMITS);
        s.create(session(1, "a", 0), 0).unwrap();
        s.create(session(2, "a", 10), 10).unwrap();
        // A third session of `a` ends its least recently used one.
        s.create(session(3, "a", 20), 20).unwrap();
        assert!(s.touch(&[1; 32], 20).unwrap().is_none());
        assert!(s.touch(&[2; 32], 20).unwrap().is_some());
        s.create(session(4, "b", 20), 20).unwrap();
        assert_eq!(s.live(20).unwrap(), 3);
        assert_eq!(
            s.create(session(5, "c", 20), 20),
            Err(SessionStoreError::SessionsFull)
        );
        assert!(s.delete(&[4; 32]).unwrap());
        assert!(!s.delete(&[4; 32]).unwrap());
        s.create(session(5, "c", 20), 20).unwrap();
    }
}
