//! Where console sign-ins and sessions are kept: the server's store
//! ([`attenuo_audit::ConsoleSessionStore`], tables `console_logins` and `console_sessions` of
//! schema 12), on SQLite, Postgres or in memory, whichever the server runs on. So a session
//! survives a restart (SQLite, Postgres) and a failover (Postgres), and on Postgres only the
//! leader reads or changes one (the store's leader fence).
//!
//! [`Sessions`] is the handle the routes use: the store, the bounds of this server
//! ([`attenuo_audit::ConsoleLimits`]), and each call run on the blocking pool, as every store
//! call of the server is. What the store keeps, and why no value in it lets anyone act as an
//! operator, is in [`attenuo_audit::console`].

use std::sync::Arc;

use attenuo_audit::{
    AuditError, ConsoleLimits, ConsoleLogin, ConsolePrune, ConsoleSession, ConsoleSessionStore,
    SessionPut, StepUp,
};

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionStoreError {
    /// [`ConsoleLimits::max_sessions`] sessions are live.
    #[error("too many console sessions are live")]
    SessionsFull,
    /// The store failed, or this node does not lead (Postgres).
    #[error("the session store failed: {0}")]
    Store(String),
}

impl From<AuditError> for SessionStoreError {
    fn from(e: AuditError) -> Self {
        SessionStoreError::Store(e.to_string())
    }
}

/// The console's sign-ins and sessions in the server's store, with this server's bounds.
#[derive(Clone)]
pub struct Sessions {
    store: Arc<dyn ConsoleSessionStore>,
    limits: ConsoleLimits,
}

impl Sessions {
    /// The handle on `store` with `limits`.
    pub fn new(store: Arc<dyn ConsoleSessionStore>, limits: ConsoleLimits) -> Self {
        Self { store, limits }
    }

    /// The bounds in force.
    pub fn limits(&self) -> &ConsoleLimits {
        &self.limits
    }

    async fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn ConsoleSessionStore, &ConsoleLimits) -> Result<R, AuditError>
            + Send
            + 'static,
    ) -> Result<R, SessionStoreError> {
        let store = self.store.clone();
        let limits = self.limits;
        let done = tokio::task::spawn_blocking(move || {
            crate::state::on_blocking_thread(|| f(&*store, &limits))
        })
        .await;
        match done {
            Ok(r) => r.map_err(SessionStoreError::from),
            Err(e) => Err(SessionStoreError::Store(format!(
                "the session store call did not finish: {e}"
            ))),
        }
    }

    /// Keep `login`; how many other sign-ins gave way.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn put_login(
        &self,
        login: ConsoleLogin,
        now: i64,
    ) -> Result<usize, SessionStoreError> {
        self.run(move |s, l| s.console_put_login(&login, l, now))
            .await
    }

    /// Take the sign-in keyed by `state_sha256` (once).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn take_login(
        &self,
        state_sha256: [u8; 32],
        now: i64,
    ) -> Result<Option<ConsoleLogin>, SessionStoreError> {
        self.run(move |s, l| s.console_take_login(&state_sha256, l, now))
            .await
    }

    /// Keep a new session; how many of the account's sessions it ended.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::SessionsFull`] at the total cap; [`SessionStoreError::Store`].
    pub async fn create(
        &self,
        session: ConsoleSession,
        now: i64,
    ) -> Result<usize, SessionStoreError> {
        match self
            .run(move |s, l| s.console_create_session(&session, l, now))
            .await?
        {
            SessionPut::Created { ended } => Ok(ended),
            SessionPut::Full => Err(SessionStoreError::SessionsFull),
        }
    }

    /// The live session keyed by `id_sha256`, touched.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn touch(
        &self,
        id_sha256: [u8; 32],
        now: i64,
    ) -> Result<Option<ConsoleSession>, SessionStoreError> {
        self.run(move |s, l| s.console_touch_session(&id_sha256, l, now))
            .await
    }

    /// Delete the session keyed by `id_sha256`; whether there was one.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn delete(&self, id_sha256: [u8; 32]) -> Result<bool, SessionStoreError> {
        self.run(move |s, _| s.console_delete_session(&id_sha256))
            .await
    }

    /// A step-up of the session keyed by `id_sha256`, only when it is the account `issuer` and
    /// `subject` ([`ConsoleSessionStore::console_step_up_session`]).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn step_up(
        &self,
        id_sha256: [u8; 32],
        issuer: String,
        subject: String,
        auth_time: i64,
        acr: Option<String>,
        now: i64,
    ) -> Result<StepUp, SessionStoreError> {
        self.run(move |s, l| {
            s.console_step_up_session(
                &id_sha256,
                &issuer,
                &subject,
                auth_time,
                acr.as_deref(),
                l,
                now,
            )
        })
        .await
    }

    /// Delete every session of the account `issuer` and `subject`; how many were live.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn revoke_subject(
        &self,
        issuer: String,
        subject: String,
        now: i64,
    ) -> Result<usize, SessionStoreError> {
        self.run(move |s, l| s.console_revoke_subject(&issuer, &subject, l, now))
            .await
    }

    /// How many sessions are live at `now`.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn live(&self, now: i64) -> Result<usize, SessionStoreError> {
        self.run(move |s, l| s.console_live_sessions(l, now)).await
    }

    /// The maintenance pass: delete up to `max_rows` sign-ins and sessions that ended.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn prune(
        &self,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, SessionStoreError> {
        self.run(move |s, l| s.console_prune(l, now, max_rows))
            .await
    }
}
