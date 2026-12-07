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
    AuditError, ConsoleLimits, ConsoleLogin, ConsolePrune, ConsoleRevoke, ConsoleSession,
    ConsoleSessionStore, LoginPut, SessionPut, StepUp, StepUpRequest, StepUpUndo,
};
use serde_json::{Map, Value};

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionStoreError {
    /// [`ConsoleLimits::max_sessions`] sessions are live.
    #[error("too many console sessions are live")]
    SessionsFull,
    /// [`ConsoleLimits::max_pending_logins`] sign-ins are in progress, every one taken by a
    /// callback that is redeeming its code.
    #[error("too many console sign-ins are in progress")]
    SignInsFull,
    /// The callback's taken sign-in is gone: a revocation cancelled every sign-in in progress.
    #[error("the sign-in was cancelled")]
    SignInGone,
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
    /// Tests: the call (`"finish"` or `"step_up"`) whose next success is answered as a store
    /// fault, as a commit whose outcome Postgres could not report would be.
    #[cfg(test)]
    fail_after_commit: Arc<std::sync::Mutex<Option<&'static str>>>,
}

impl Sessions {
    /// The handle on `store` with `limits`.
    pub fn new(store: Arc<dyn ConsoleSessionStore>, limits: ConsoleLimits) -> Self {
        Self {
            store,
            limits,
            #[cfg(test)]
            fail_after_commit: Arc::default(),
        }
    }

    /// Tests: answer the next success of `call` (`"finish"` or `"step_up"`) as a store fault,
    /// with the change made: a commit whose outcome is unknown.
    #[cfg(test)]
    pub(crate) fn fail_after_commit(&self, call: &'static str) {
        *self
            .fail_after_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(call);
    }

    /// Tests: whether `call` is the one [`Sessions::fail_after_commit`] named (once).
    #[cfg(test)]
    fn fault(&self, call: &'static str) -> Result<(), SessionStoreError> {
        let mut slot = self
            .fail_after_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *slot == Some(call) {
            *slot = None;
            return Err(SessionStoreError::Store(format!(
                "a test fault after the commit of {call}"
            )));
        }
        Ok(())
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

    /// Keep `login`; how many sign-ins not yet taken gave way.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::SignInsFull`] when only taken sign-ins are left at the cap;
    /// [`SessionStoreError::Store`].
    pub async fn put_login(
        &self,
        login: ConsoleLogin,
        now: i64,
    ) -> Result<usize, SessionStoreError> {
        match self
            .run(move |s, l| s.console_put_login(&login, l, now))
            .await?
        {
            LoginPut::Kept { displaced } => Ok(displaced),
            LoginPut::Full => Err(SessionStoreError::SignInsFull),
        }
    }

    /// Take the sign-in keyed by `state_sha256` (once): it is kept under its taken key until
    /// [`Sessions::finish`] or [`Sessions::step_up`] uses it.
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

    /// A callback's new session, with the sign-in it took from `login_state` used up in the
    /// same transaction ([`ConsoleSessionStore::console_finish_sign_in`]); how many of the
    /// account's sessions it ended.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::SignInGone`] when a revocation cancelled the sign-in;
    /// [`SessionStoreError::SessionsFull`] at the total cap; [`SessionStoreError::Store`].
    pub async fn finish(
        &self,
        login_state: [u8; 32],
        session: ConsoleSession,
        now: i64,
    ) -> Result<usize, SessionStoreError> {
        let put = self
            .run(move |s, l| s.console_finish_sign_in(&login_state, &session, l, now))
            .await?;
        #[cfg(test)]
        self.fault("finish")?;
        match put {
            SessionPut::Created { ended } => Ok(ended),
            SessionPut::Full => Err(SessionStoreError::SessionsFull),
            SessionPut::SignInGone => Err(SessionStoreError::SignInGone),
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

    /// A step-up of the session keyed by `id_sha256` with the sign-in taken from
    /// `login_state`, only when it is the account `issuer` and `subject`; `grant` is the claims
    /// and role of the step-up's ID token, `None` when they map to no role
    /// ([`ConsoleSessionStore::console_step_up_session`]).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    #[allow(clippy::too_many_arguments)]
    pub async fn step_up(
        &self,
        id_sha256: [u8; 32],
        login_state: [u8; 32],
        issuer: String,
        subject: String,
        auth_time: i64,
        acr: Option<String>,
        grant: Option<(Map<String, Value>, String)>,
        now: i64,
    ) -> Result<StepUp, SessionStoreError> {
        let up = self
            .run(move |s, l| {
                s.console_step_up_session(
                    &id_sha256,
                    &login_state,
                    &StepUpRequest {
                        issuer: &issuer,
                        subject: &subject,
                        auth_time,
                        acr: acr.as_deref(),
                        grant: grant.as_ref().map(|(c, r)| (c, r.as_str())),
                    },
                    l,
                    now,
                )
            })
            .await?;
        #[cfg(test)]
        self.fault("step_up")?;
        Ok(up)
    }

    /// Undo a step-up of the session keyed by `id_sha256` that answered [`StepUp::Raised`] with
    /// `undo`, while the session still holds what it wrote
    /// ([`ConsoleSessionStore::console_undo_step_up`]); whether it was put back.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn undo_step_up(
        &self,
        id_sha256: [u8; 32],
        auth_time: i64,
        acr: Option<String>,
        grant: (Map<String, Value>, String),
        undo: StepUpUndo,
    ) -> Result<bool, SessionStoreError> {
        self.run(move |s, _| {
            s.console_undo_step_up(
                &id_sha256,
                &StepUpRequest {
                    // Not read by the undo: the session's account was checked by the raise.
                    issuer: "",
                    subject: "",
                    auth_time,
                    acr: acr.as_deref(),
                    grant: Some((&grant.0, grant.1.as_str())),
                },
                &undo,
            )
        })
        .await
    }

    /// Delete every sign-in in progress and every session of the account `issuer` and
    /// `subject`; how many sign-ins, and how many of the sessions were live.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn revoke_subject(
        &self,
        issuer: String,
        subject: String,
        now: i64,
    ) -> Result<ConsoleRevoke, SessionStoreError> {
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
