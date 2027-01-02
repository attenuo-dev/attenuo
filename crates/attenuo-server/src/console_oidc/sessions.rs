//! Where console sessions are kept, and the marks of the sign-ins that made them: the server's
//! store ([`attenuo_audit::ConsoleSessionStore`], tables `console_sessions` and
//! `console_used_sign_ins`), on SQLite, Postgres or in memory, whichever the server runs on. So a
//! session survives a restart (SQLite, Postgres) and a failover (Postgres), and on Postgres only
//! the leader reads or changes one (the store's leader fence).
//!
//! [`Sessions`] is the handle the routes use: the store, the bounds of this server
//! ([`attenuo_audit::ConsoleLimits`]), and each call run on the blocking pool, as every store
//! call of the server is. A look-up for the cookie of a request (`Sessions::touch`,
//! `Sessions::peek`) first gets a turn (`lookups`); the calls that finish what a request began
//! do not wait for one. What the store keeps, and why no value in it lets anyone act as an
//! operator, is in [`attenuo_audit::console`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{
    AccountRule, AuditError, ConsoleLimits, ConsolePrune, ConsoleRevoke, ConsoleSession,
    ConsoleSessionStore, ConsoleSignIn, SealingFault, SessionPut, SignInCounters, StepUp,
    StepUpRequest, StepUpUndo, UnknownAccounts,
};
use serde_json::{Map, Value};

use super::lookups::{AccountTurns, Asks, NoTurn, Turn, AT_ONCE};

/// How long the counters read from the store are the ones a sign-in starts at.
const COUNTERS_STAND: Duration = Duration::from_secs(1);

/// How many live sessions a sign-in whose roles all come from tenant files may find (seven
/// eighths of `max_sessions`, at least one): the rest of the cap is kept for sign-ins with a
/// role from the platform's own config (on the platform or in the default tenant), so that a
/// tenant whose mapping matches many accounts cannot fill the session table.
pub fn tenant_share(max_sessions: usize) -> usize {
    (max_sessions / 8 * 7).max(1)
}

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionStoreError {
    /// [`ConsoleLimits::max_sessions`] sessions are live.
    #[error("too many console sessions are live")]
    SessionsFull,
    /// A revocation cancelled every sign-in in progress, this one among them.
    #[error("the sign-in was cancelled")]
    SignInCancelled,
    /// A session was made or raised with this sign-in already.
    #[error("the sign-in was already used")]
    SignInUsed,
    /// The sign-in's roles all come from tenant files, and such sessions are at their share of
    /// [`ConsoleLimits::max_sessions`] ([`tenant_share`]).
    #[error("too many console sessions of tenant roles are live")]
    TenantShareFull,
    /// With `[admin_ui.scim]`: the provider never sent this account, and `unknown_accounts` is
    /// `"refuse"`.
    #[error("the account is not known")]
    AccountUnknown,
    /// With `[admin_ui.scim]`: the account is switched off.
    #[error("the account is switched off")]
    AccountInactive,
    /// With `[admin_ui.scim]`: the account or one of its groups changed since the sign-in began.
    #[error("the account changed during the sign-in")]
    SignInAgain,
    /// The look-up of a cookie's session got no turn: too many others run and wait. Nothing was
    /// read or changed.
    #[error("too many look-ups of console sessions are waiting")]
    Overloaded,
    /// The keys of the stored sessions cannot be used for now, on an encrypted platform. The
    /// call changed nothing.
    #[error("the keys of the console sessions cannot be used: {0}")]
    KeysUnavailable(String),
    /// A key of the stored sessions was withdrawn, on an encrypted platform: waiting does not
    /// help. Answered as [`Self::Store`].
    #[error("a key of the console sessions was withdrawn: {0}")]
    KeysWithdrawn(String),
    /// The stored session does not open, or a value cannot be sealed, and waiting does not help:
    /// what is stored is refused. Answered as [`Self::Store`].
    #[error("a console session cannot be opened or sealed: {0}")]
    Unreadable(String),
    /// The end of an account's sessions ended `ended` and then failed with `error`: others of
    /// the account may be live, and it has to be tried again. Only on an encrypted platform.
    #[error("the end of an account's console sessions did not finish: {error}")]
    EndedInPart {
        /// What it is known to have ended, which stays ended.
        ended: ConsoleRevoke,
        /// Why it did not finish.
        error: Box<SessionStoreError>,
    },
    /// The store failed, or this node does not lead (Postgres).
    #[error("the session store failed: {0}")]
    Store(String),
}

impl From<AuditError> for SessionStoreError {
    fn from(e: AuditError) -> Self {
        let e = match e {
            AuditError::SessionsEndedInPart { ended, error } => {
                return SessionStoreError::EndedInPart {
                    ended,
                    error: Box::new((*error).into()),
                }
            }
            e => e,
        };
        match &e {
            AuditError::Sealing {
                kind: SealingFault::Unavailable,
                ..
            } => SessionStoreError::KeysUnavailable(e.to_string()),
            AuditError::Sealing {
                kind: SealingFault::Withdrawn,
                ..
            } => SessionStoreError::KeysWithdrawn(e.to_string()),
            AuditError::Sealing { .. } => SessionStoreError::Unreadable(e.to_string()),
            _ => SessionStoreError::Store(e.to_string()),
        }
    }
}

/// The console's sessions, and the marks of used sign-ins, in the server's store, with this server's bounds.
#[derive(Clone)]
pub struct Sessions {
    store: Arc<dyn ConsoleSessionStore>,
    limits: ConsoleLimits,
    /// `[admin_ui.scim] unknown_accounts`: with it every sign-in and step-up is checked against
    /// the stored accounts. `None` without the section: no account is looked up.
    accounts: Option<UnknownAccounts>,
    /// The turns of the look-ups that a request's cookie causes.
    lookups: AccountTurns,
    /// Tests: the call (`"finish"` or `"step_up"`) whose next success is answered as a store
    /// fault, as a commit whose outcome Postgres could not report would be.
    #[cfg(test)]
    fail_after_commit: Arc<std::sync::Mutex<Option<&'static str>>>,
    counters: Arc<KeptCounters>,
}

/// The counters a sign-in starts at, as last read ([`Sessions::sign_in_counters`]).
#[derive(Default)]
struct KeptCounters {
    /// Held during a read, so that there is one at a time.
    read: Arc<tokio::sync::Mutex<Option<ReadCounters>>>,
    /// Goes up when this server may have changed them ([`Sessions::forget_counters`]).
    changes: AtomicU64,
}

/// One read of the counters: what it gave, when it began, and [`KeptCounters::changes`] then.
#[derive(Clone, Copy)]
struct ReadCounters {
    counters: SignInCounters,
    at: Instant,
    changes: u64,
}

impl Sessions {
    /// The handle on `store` with `limits`, and turns for 16 look-ups at a time.
    pub fn new(store: Arc<dyn ConsoleSessionStore>, limits: ConsoleLimits) -> Self {
        Self {
            store,
            limits,
            accounts: None,
            lookups: AccountTurns::new(AT_ONCE),
            #[cfg(test)]
            fail_after_commit: Arc::default(),
            counters: Arc::default(),
        }
    }

    /// The same handle, with every sign-in and step-up checked against the stored accounts
    /// when `accounts` is set.
    #[must_use]
    pub(crate) fn with_accounts(self, accounts: Option<UnknownAccounts>) -> Self {
        Self { accounts, ..self }
    }

    /// The same handle, with turns for `at_once` look-ups at a time.
    #[must_use]
    pub(crate) fn with_lookups(self, at_once: usize) -> Self {
        Self {
            lookups: AccountTurns::new(at_once),
            ..self
        }
    }

    /// The turns of the look-ups.
    pub(crate) fn lookups(&self) -> &AccountTurns {
        &self.lookups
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

    /// A look-up for the cookie of a request: [`run`](Self::run) with a turn of `asks`. `f` is given the
    /// time too, which is `now` and as many seconds as the look-up waited for its turn.
    async fn look_up<R: Send + 'static>(
        &self,
        asks: Asks,
        now: i64,
        f: impl FnOnce(&dyn ConsoleSessionStore, &ConsoleLimits, i64) -> Result<R, AuditError>
            + Send
            + 'static,
    ) -> Result<R, SessionStoreError> {
        let asked = tokio::time::Instant::now();
        let turn = self
            .lookups
            .turn(asks)
            .await
            .map_err(|NoTurn| SessionStoreError::Overloaded)?;
        let now = now.saturating_add(i64::try_from(asked.elapsed().as_secs()).unwrap_or(i64::MAX));
        self.run_with(Some(turn), move |s, l| f(s, l, now)).await
    }

    async fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn ConsoleSessionStore, &ConsoleLimits) -> Result<R, AuditError>
            + Send
            + 'static,
    ) -> Result<R, SessionStoreError> {
        self.run_with(None, f).await
    }

    /// `f` on the blocking pool. It keeps `turn` until it has ended, also when nobody waits for
    /// its answer any more.
    async fn run_with<R: Send + 'static>(
        &self,
        turn: Option<Turn>,
        f: impl FnOnce(&dyn ConsoleSessionStore, &ConsoleLimits) -> Result<R, AuditError>
            + Send
            + 'static,
    ) -> Result<R, SessionStoreError> {
        let store = self.store.clone();
        let limits = self.limits;
        // The scope the request or the maintenance pass was admitted in, which the store's
        // fence checks on Postgres.
        let carry = crate::telemetry::Carry::capture();
        let done = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            crate::state::on_blocking_thread(|| carry.run(|| f(&*store, &limits)))
        })
        .await;
        match done {
            Ok(r) => r.map_err(SessionStoreError::from),
            Err(e) => Err(SessionStoreError::Store(format!(
                "the session store call did not finish: {e}"
            ))),
        }
    }

    /// The counters a sign-in starts at ([`ConsoleSessionStore::console_sign_in_counters`]), at
    /// most `COUNTERS_STAND` old: however many sign-ins start, the store is asked no more often
    /// than that, by one read at a time, unless this server changes them in between. A sign-in
    /// that starts at counters behind the store's can only be refused for it, and that takes a
    /// change by another server in the same second.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn sign_in_counters(&self) -> Result<SignInCounters, SessionStoreError> {
        let mut kept = self.counters.read.clone().lock_owned().await;
        let changes = self.counters.changes.load(Ordering::SeqCst);
        if let Some(read) = *kept {
            if read.changes == changes && read.at.elapsed() < COUNTERS_STAND {
                return Ok(read.counters);
            }
        }
        let sessions = self.clone();
        // A task, so that a client that goes away does not leave a read behind and start another.
        super::to_the_end(async move {
            let at = Instant::now();
            let counters = sessions.run(|s, _| s.console_sign_in_counters()).await?;
            *kept = Some(ReadCounters {
                counters,
                at,
                changes,
            });
            Ok(counters)
        })
        .await
    }

    /// Have the next sign-in read the counters again: this server changed them, or may have.
    pub(crate) fn forget_counters(&self) {
        self.counters.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// A callback's new session, with `sign_in` marked as used in the same transaction
    /// ([`ConsoleSessionStore::console_finish_sign_in`]); how many of the account's sessions it
    /// ended.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::SignInCancelled`] when a revocation cancelled the sign-in;
    /// [`SessionStoreError::SignInUsed`] when a session was made or raised with it already;
    /// [`SessionStoreError::SessionsFull`] at the total cap;
    /// [`SessionStoreError::TenantShareFull`] when `tenant_only` (the session's roles all come
    /// from tenant files) and [`tenant_share`] sessions are live; with the accounts checked
    /// (`with_accounts`), [`SessionStoreError::AccountUnknown`],
    /// [`SessionStoreError::AccountInactive`] and [`SessionStoreError::SignInAgain`], for the
    /// account with the session's `external_id` (a session without one is of no known account);
    /// [`SessionStoreError::Store`].
    pub async fn finish(
        &self,
        sign_in: ConsoleSignIn,
        session: ConsoleSession,
        now: i64,
        tenant_only: bool,
    ) -> Result<usize, SessionStoreError> {
        let accounts = self.accounts;
        let put = self
            .run(move |s, l| {
                let rule = rule_of(accounts, session.external_id.as_deref());
                let mut l = *l;
                if tenant_only {
                    l.max_sessions = tenant_share(l.max_sessions);
                }
                s.console_finish_sign_in(&sign_in, &session, rule.as_ref(), &l, now)
            })
            .await?;
        #[cfg(test)]
        self.fault("finish")?;
        match put {
            SessionPut::Created { ended } => Ok(ended),
            SessionPut::Full if tenant_only => Err(SessionStoreError::TenantShareFull),
            SessionPut::Full => Err(SessionStoreError::SessionsFull),
            SessionPut::SignInCancelled => Err(SessionStoreError::SignInCancelled),
            SessionPut::SignInUsed => Err(SessionStoreError::SignInUsed),
            SessionPut::AccountUnknown => Err(SessionStoreError::AccountUnknown),
            SessionPut::AccountInactive => Err(SessionStoreError::AccountInactive),
            SessionPut::SignInAgain => Err(SessionStoreError::SignInAgain),
        }
    }

    /// The live session of a request's cookie, whose digest is `id_sha256`, touched.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Overloaded`]; [`SessionStoreError::Store`].
    pub(crate) async fn touch(
        &self,
        id_sha256: [u8; 32],
        asks: Asks,
        now: i64,
    ) -> Result<Option<ConsoleSession>, SessionStoreError> {
        self.look_up(asks, now, move |s, l, now| {
            s.console_touch_session(&id_sha256, l, now)
        })
        .await
    }

    /// [`touch`](Self::touch) with no turn, for a sign-in or step-up that looks whether the
    /// store kept what it wrote: it must not be refused half way.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub(crate) async fn touch_written(
        &self,
        id_sha256: [u8; 32],
        now: i64,
    ) -> Result<Option<ConsoleSession>, SessionStoreError> {
        self.run(move |s, l| s.console_touch_session(&id_sha256, l, now))
            .await
    }

    /// The live session of a request's cookie, whose digest is `id_sha256`, read only: nothing
    /// is written ([`ConsoleSessionStore::console_peek_session`]).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Overloaded`]; [`SessionStoreError::Store`].
    pub(crate) async fn peek(
        &self,
        id_sha256: [u8; 32],
        asks: Asks,
        now: i64,
    ) -> Result<Option<ConsoleSession>, SessionStoreError> {
        self.look_up(asks, now, move |s, l, now| {
            s.console_peek_session(&id_sha256, l, now)
        })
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

    /// A step-up of the session keyed by `id_sha256` with `sign_in`, only when it is the account `issuer` and `subject`; `grant` is the claims
    /// and role of the step-up's ID token, `None` when they map to no role; `external_id` is
    /// its value of `[admin_ui.scim] join_claim`, which must be the session's when the accounts
    /// are checked ([`ConsoleSessionStore::console_step_up_session`]).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    #[allow(clippy::too_many_arguments)]
    pub async fn step_up(
        &self,
        id_sha256: [u8; 32],
        sign_in: ConsoleSignIn,
        issuer: String,
        subject: String,
        auth_time: i64,
        acr: Option<String>,
        grant: Option<(Map<String, Value>, String)>,
        external_id: Option<String>,
        now: i64,
    ) -> Result<StepUp, SessionStoreError> {
        let accounts = self.accounts;
        let up = self
            .run(move |s, l| {
                let rule = rule_of(accounts, external_id.as_deref());
                s.console_step_up_session(
                    &id_sha256,
                    &sign_in,
                    &StepUpRequest {
                        issuer: &issuer,
                        subject: &subject,
                        auth_time,
                        acr: acr.as_deref(),
                        grant: grant.as_ref().map(|(c, r)| (c, r.as_str())),
                    },
                    rule.as_ref(),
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

    /// Cancel every sign-in in progress and delete every session of the account `issuer` and
    /// `subject`; how many of the sessions were live.
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::EndedInPart`] when it ended some and does not know that it ended
    /// all; [`SessionStoreError::Store`].
    pub async fn revoke_subject(
        &self,
        issuer: String,
        subject: String,
        now: i64,
    ) -> Result<ConsoleRevoke, SessionStoreError> {
        let sessions = self.clone();
        self.run(move |s, l| {
            let ended = s.console_revoke_subject(&issuer, &subject, l, now);
            sessions.forget_counters();
            ended
        })
        .await
    }

    /// Cancel every sign-in in progress and delete every session; how many of the sessions were
    /// live ([`ConsoleSessionStore::console_revoke_all`]).
    ///
    /// # Errors
    ///
    /// [`SessionStoreError::Store`].
    pub async fn revoke_all(&self, now: i64) -> Result<ConsoleRevoke, SessionStoreError> {
        let sessions = self.clone();
        self.run(move |s, l| {
            let ended = s.console_revoke_all(l, now);
            sessions.forget_counters();
            ended
        })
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

    /// The maintenance pass: delete up to `max_rows` marks of used sign-ins whose time is over
    /// and as many sessions that ended.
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

/// The rule for the account `external_id`, when the accounts are checked. No `external_id` is
/// an empty one, which the store knows no account by and refuses.
fn rule_of(
    accounts: Option<UnknownAccounts>,
    external_id: Option<&str>,
) -> Option<AccountRule<'_>> {
    accounts.map(|unknown| AccountRule {
        external_id: external_id.unwrap_or_default(),
        unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A look-up of some account.
    fn asks() -> Asks {
        Asks {
            account: [1; 16],
            of_tenants: false,
        }
    }
    use serde_json::json;

    fn sessions(max_sessions: usize) -> Sessions {
        Sessions::new(
            Arc::new(attenuo_audit::MemoryLeaseStore::new()),
            ConsoleLimits {
                idle_seconds: 900,
                touch_every_seconds: 60,
                clock_step_seconds: 30,
                max_sessions,
                max_sessions_per_subject: 8,
            },
        )
    }

    /// A sign-in of number `n`, and its session, for the account `sub-{n}`.
    async fn begin(s: &Sessions, n: u8, now: i64) -> (ConsoleSignIn, ConsoleSession) {
        let sign_in = ConsoleSignIn {
            state_sha256: [n; 32],
            started_at: now,
            counters: s.sign_in_counters().await.unwrap(),
        };
        let mut claims = Map::new();
        claims.insert("groups".into(), json!(["staff"]));
        let session = ConsoleSession {
            id_sha256: [n.wrapping_add(0x80); 32],
            issuer: "https://idp.example".into(),
            subject: format!("sub-{n}"),
            display: format!("user {n}"),
            claims,
            role: "viewer".into(),
            csrf_sha256: [n.wrapping_add(0x40); 32],
            auth_time: Some(now),
            acr: None,
            created_at: now,
            last_seen: now,
            expires_at: now + 3600,
            external_id: None,
            client_id: None,
        };
        (sign_in, session)
    }

    /// Seven eighths of the cap, never zero.
    #[test]
    fn the_tenant_share_is_seven_eighths_of_the_cap() {
        assert_eq!(tenant_share(4096), 3584);
        assert_eq!(tenant_share(16), 14);
        assert_eq!(tenant_share(8), 7);
        assert_eq!(tenant_share(7), 1);
        assert_eq!(tenant_share(1), 1);
    }

    /// With a cap of 16, sessions whose roles all come from tenant files stop at 14 live with
    /// their own error; a session with a platform role still gets the last two places, and
    /// then the cap's own error.
    #[tokio::test]
    async fn tenant_only_sessions_leave_the_last_eighth_to_the_platform() {
        let s = sessions(16);
        let now = 1_800_000_000;
        for n in 0..14 {
            let (state, session) = begin(&s, n, now).await;
            s.finish(state, session, now, true).await.unwrap();
        }
        let (state, session) = begin(&s, 14, now).await;
        assert_eq!(
            s.finish(state, session, now, true).await,
            Err(SessionStoreError::TenantShareFull)
        );
        for n in 15..17 {
            let (state, session) = begin(&s, n, now).await;
            s.finish(state, session, now, false).await.unwrap();
        }
        assert_eq!(s.live(now).await.unwrap(), 16);
        let (state, session) = begin(&s, 17, now).await;
        assert_eq!(
            s.finish(state, session, now, false).await,
            Err(SessionStoreError::SessionsFull)
        );
        let (state, session) = begin(&s, 18, now).await;
        assert_eq!(
            s.finish(state, session, now, true).await,
            Err(SessionStoreError::TenantShareFull)
        );
    }

    /// With turns for three, three look-ups are at the store at a time and never more, and
    /// every one of them gets there.
    #[tokio::test]
    async fn no_more_look_ups_are_at_the_store_than_there_are_turns() {
        let s = sessions(16).with_lookups(3);
        // At the store now, and the most there were. The barrier opens for three at a time.
        let at_store = Arc::new(std::sync::Mutex::new((0_usize, 0_usize)));
        let three = Arc::new(std::sync::Barrier::new(3));
        let mut asked = Vec::new();
        for n in 0..39 {
            // Each is another account's: one account has a share of the turns only.
            let asks = Asks {
                account: [n; 16],
                of_tenants: n % 2 == 0,
            };
            let (s, at_store, three) = (s.clone(), at_store.clone(), three.clone());
            asked.push(tokio::spawn(async move {
                s.look_up(asks, 0, move |_, _, _| {
                    {
                        let mut n = at_store.lock().unwrap();
                        n.0 += 1;
                        n.1 = n.1.max(n.0);
                    }
                    three.wait();
                    at_store.lock().unwrap().0 -= 1;
                    Ok(())
                })
                .await
            }));
        }
        for a in asked {
            a.await.unwrap().unwrap();
        }
        assert_eq!(*at_store.lock().unwrap(), (0, 3));
        assert_eq!(s.lookups().free().0, 3);
    }

    /// A look-up keeps its turn until the store has answered, also when its request has gone.
    #[tokio::test]
    async fn a_look_up_whose_request_has_gone_keeps_its_turn_until_it_ends() {
        let s = sessions(16).with_lookups(1);
        let (started, at_store) = tokio::sync::oneshot::channel();
        let (go_on, held) = std::sync::mpsc::channel::<()>();
        let request = tokio::spawn({
            let s = s.clone();
            async move {
                s.look_up(asks(), 0, move |_, _, _| {
                    started.send(()).unwrap();
                    let _ = held.recv();
                    Ok(())
                })
                .await
            }
        });
        at_store.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(s.lookups().free().0, 0, "the store call still runs");
        go_on.send(()).unwrap();
        s.peek([1; 32], asks(), 1_800_000_000).await.unwrap();
        while s.lookups().free().0 == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// With no turn to have the two look-ups of a request's cookie are refused, and the calls
    /// that finish what a request began, or end a session, go on.
    #[tokio::test]
    async fn only_the_look_ups_of_a_cookie_need_a_turn() {
        let s = sessions(16);
        let now = 1_800_000_000;
        let taken = s.lookups().take_all(true);
        let (state, session) = begin(&s, 1, now).await;
        let id = session.id_sha256;
        s.finish(state, session, now, false).await.unwrap();
        assert!(s.touch_written(id, now).await.unwrap().is_some());
        assert_eq!(
            s.touch(id, asks(), now).await,
            Err(SessionStoreError::Overloaded)
        );
        assert_eq!(
            s.peek(id, asks(), now).await,
            Err(SessionStoreError::Overloaded)
        );
        s.delete(id).await.unwrap();
        assert_eq!(s.live(now).await.unwrap(), 0);
        drop(taken);
        assert_eq!(s.touch(id, asks(), now).await, Ok(None));
        assert_eq!(s.peek(id, asks(), now).await, Ok(None));
    }

    /// The time a look-up waits for its turn counts: a session that ended meanwhile has ended.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_ends_while_its_look_up_waits_has_ended() {
        let s = sessions(16);
        let now = 1_800_000_000;
        let (state, session) = begin(&s, 1, now).await;
        let id = session.id_sha256;
        s.finish(state, session, now, false).await.unwrap();
        // The last second of its idle time, which is 900 seconds.
        let last = now + 899;
        assert!(s.peek(id, asks(), last).await.unwrap().is_some());
        let taken = s.lookups().take_all(false);
        let waiting = [true, false].map(|touch| {
            let s = s.clone();
            tokio::spawn(async move {
                if touch {
                    s.touch(id, asks(), last).await
                } else {
                    s.peek(id, asks(), last).await
                }
            })
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        drop(taken);
        for w in waiting {
            assert_eq!(w.await.unwrap(), Ok(None));
        }
    }
}
