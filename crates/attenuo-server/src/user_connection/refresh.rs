//! Getting an access token with the login that a user left at a tool (ADR-0046 section 8, "Use
//! and refresh").
//!
//! [`Logins`] is what one build of a tenant's state has: its settings, its client of each tool
//! and the store. The tokens are in [`Connections`], which outlives the build.
//!
//! # One refresh
//!
//! It is a task of its own ([`Running`]), so a request that goes away does not stop it: the tool
//! may have used the stored refresh token, and then the answer has the only one that is good. The
//! task takes the place of the connection and then:
//!
//! 1. reads the row and looks whether it can be used, and that no other refresh of the connection
//!    runs in this process ([`super::under_way`]);
//! 2. waits for one of the 64 places at the tool, and asks the store whether it is ready;
//! 3. looks at everything that may have changed meanwhile ([`Inner::may_send`]) and whether the
//!    server stops, and asks the tool, with no wait between the two;
//! 4. stores the new refresh token over the version that was read, or reads the row again when
//!    the tool gave none;
//! 5. puts the access token in memory, and only then a call can get it.
//!
//! # What is sent twice
//!
//! - A refresh token for which the tool gave another one is not sent again, for as long as this
//!   process holds the new one: the store is tried for 60 seconds, and the calls get "not now".
//!   This holds for a tenant that is no longer served and then served again too.
//! - After "no answer" the same refresh token is sent once more, 2 seconds later, which is inside
//!   the grace period of a tool that has one. Before it the store is asked again whether it is
//!   ready, and everything is looked at again.
//! - After any other failure nothing is sent for 10 seconds at least. What is stored is sent then,
//!   since only a clear refusal ends a login.
//!
//! # Whose word counts
//!
//! The store's. A deletion or a new sign-in that came meanwhile has another id or no row, so the
//! new token is not stored and not used. With no row left the tool is asked to end the login that
//! it just renewed. With a newer row it is asked nothing, because that could end the newer login.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use attenuo_audit::{
    AuditError, ConnectionChange, ConnectionRef, ConnectionUser, CredentialKind, UserConnection,
    UserConnectionsIn,
};
use attenuo_core::log_limit::LogLimit;
use attenuo_core::TenantId;
use attenuo_proxy::{CredentialKey, UserCredential};
use time::OffsetDateTime;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::kept::{ends_at, Kept};
use super::memory::{Connections, Heard, Life, Look, No, Opening, Place, Told, Usable, Who};
use super::settings::{ProviderSettings, Settings};
use super::under_way::{Begun, Marked, Refreshing};
use crate::cluster::{scoped, Scope};
use crate::upstream_provider::{
    AskError, Credential, EndError, Ended, ProviderClient, Refreshed, Secret,
};

/// How long nothing is sent for a connection after a refresh, whatever came of it.
const REST: Duration = Duration::from_secs(10);
/// The longest rest that a tool's `Retry-After` can ask for.
const LONGEST_REST: Duration = Duration::from_secs(60);
/// How long a refresh waits for the place of its connection and one at the tool, for each.
const PLACE_WAIT: Duration = Duration::from_secs(5);
/// After "no answer" the refresh token is sent once more after this time.
const ONCE_MORE_AFTER: Duration = Duration::from_secs(2);
/// How long the store is tried with a new refresh token.
const STORE_FOR: Duration = Duration::from_secs(60);
/// The first and the longest wait between two tries of the store.
const STORE_AGAIN: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(5));
/// The longest wait between two tries to mark a row.
const MARK_AGAIN: Duration = Duration::from_secs(30);
/// How long the question before the decision may take, and how long a call waits for a refresh.
const QUESTION: Duration = Duration::from_secs(5);
const CALL_WAIT: Duration = Duration::from_secs(40);
/// How long a refresh waits for an older one of its connection. It holds the place meanwhile, and
/// a sign-in waits 30 seconds for that.
const OLDER_WAIT: Duration = Duration::from_secs(20);
/// The `Retry-After` when the store fails.
const STORE_RETRY: Duration = Duration::from_secs(5);
/// How often the changes that others make to one row are followed.
const CHANGES: usize = 8;
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What the client of a tool does here. [`ProviderClient`] is the one that asks a tool.
#[async_trait]
pub(crate) trait Tool: Send + Sync + 'static {
    /// [`ProviderClient::refresh`].
    async fn refresh(&self, refresh_token: &Secret) -> Result<Refreshed, AskError>;
    /// [`ProviderClient::end_login`].
    async fn end_login(
        &self,
        credential: &Credential,
        access: Option<&Secret>,
    ) -> Result<Ended, EndError>;
}

#[async_trait]
impl Tool for ProviderClient {
    async fn refresh(&self, refresh_token: &Secret) -> Result<Refreshed, AskError> {
        ProviderClient::refresh(self, refresh_token).await
    }

    async fn end_login(
        &self,
        credential: &Credential,
        access: Option<&Secret>,
    ) -> Result<Ended, EndError> {
        ProviderClient::end_login(self, credential, access).await
    }
}

/// What the server around the logins does for them.
#[async_trait]
pub(crate) trait Host: Send + Sync + 'static {
    /// Does this node still lead, in the term in which the work that asks was admitted
    /// ([`crate::cluster::Leadership::serves_admitted`])? Asked right before each request to a
    /// tool and before a token is given out.
    fn leads(&self) -> bool;

    /// Write the record `connect.ended`, after the row was marked. One that cannot be written is
    /// logged and counted by the host. The mark stands.
    async fn ended(&self, ended: EndedConnection);

    /// One more `outcome` for the provider, for a metric. It must not block.
    fn count(&self, provider: &str, outcome: Outcome);
}

/// A connection that ended because its tool refuses the login: what the record says.
#[derive(Debug, Clone)]
pub(crate) struct EndedConnection {
    pub(crate) id: String,
    pub(crate) provider: String,
    pub(crate) user: ConnectionUser,
    /// The name of the account at the tool, text from outside.
    pub(crate) account: Option<String>,
}

/// What came of a refresh, for a metric. Told once for each, but for the last two, which are
/// counted beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Outcome {
    /// There is a new access token, or a stored one that never ends was read.
    Refreshed,
    /// The tool refuses the login, and the connection ended.
    Refused,
    /// The row says that the user has to sign in, or there is none.
    SignInNeeded,
    /// The tool refuses attenuo.
    NotAccepted,
    /// The tool's answer cannot be used.
    Unreadable,
    /// The tool cannot answer now.
    Busy,
    /// There is no connection to the tool.
    NoConnection,
    /// The tool gave no answer, also at the second try.
    NoAnswer,
    /// The store or the keys could not be had, and the tool was not asked.
    NotReady,
    /// The tool gave a new refresh token and the store did not take it: it is lost.
    Lost,
    /// No place came free in time, and the tool was not asked.
    NoPlace,
    /// The settings changed, this node does not lead any more, or the tool is paused.
    NotSent,
    /// The row changed again and again, or the token could not be used once it was there.
    GivenUp,
    /// It ended without a result: a fault in attenuo.
    Broken,
    /// The upstream refused a token that never ends.
    RefusedByUpstream,
    /// The tool refused the login, and it is not known whether the row was marked. So there is
    /// no record that the connection ended.
    EndNotRecorded,
}

/// The logins of one tenant's users, as one build of its state uses them.
pub(crate) struct Logins<T: Tool>(Arc<Inner<T>>);

struct Inner<T> {
    tenant: TenantId,
    settings: Settings,
    /// The client of each provider, by its name.
    tools: HashMap<String, T>,
    connections: Arc<Connections>,
    store: Arc<dyn UserConnectionsIn>,
    host: Arc<dyn Host>,
    log: LogLimit,
}

/// How a refresh ended.
struct End {
    told: Told,
    outcome: Outcome,
    /// How long the tool is not asked again for this connection.
    rest: Option<Duration>,
}

impl End {
    /// The tool was not asked, or only the place is to be waited for.
    fn now(no: No, outcome: Outcome) -> Self {
        Self {
            told: Err(no),
            outcome,
            rest: None,
        }
    }

    fn resting(told: Told, outcome: Outcome) -> Self {
        Self {
            told,
            outcome,
            rest: Some(REST),
        }
    }
}

/// A row that can be used, and what is kept in it.
struct Login {
    at: ConnectionRef,
    user: ConnectionUser,
    signed_in: OffsetDateTime,
    kind: CredentialKind,
    token: Secret,
    kept: Kept,
}

/// What a refresh begins with.
struct Beginning {
    row: Login,
    /// [`Connections::keys`] before the row was read: what is read with keys that go later is not
    /// put in memory.
    keys: u64,
    /// For a login that the tool has to be asked for.
    refreshing: Option<Refreshing>,
}

/// What became of the answer to a refresh in the store.
enum Stored {
    /// The access token may be used.
    Done,
    /// The row is another one now.
    Again,
    /// The connection was deleted.
    Gone,
    /// The new refresh token could not be stored.
    Lost(No),
    /// The row could not be read again. No token is lost.
    NotRead(No),
}

impl<T: Tool> Logins<T> {
    /// Of `tenant`, with the client of each provider in `settings`, by its name.
    pub(crate) fn new(
        tenant: TenantId,
        settings: Settings,
        tools: HashMap<String, T>,
        connections: Arc<Connections>,
        store: Arc<dyn UserConnectionsIn>,
        host: Arc<dyn Host>,
    ) -> Self {
        Self(Arc::new(Inner {
            tenant,
            settings,
            tools,
            connections,
            store,
            host,
            log: LogLimit::new(LOG_EVERY),
        }))
    }

    pub(super) fn settings(&self) -> &Settings {
        &self.0.settings
    }

    pub(super) fn connections(&self) -> &Arc<Connections> {
        &self.0.connections
    }

    pub(super) fn count(&self, provider: &str, outcome: Outcome) {
        self.0.host.count(provider, outcome);
    }

    /// Is there no connection that can be used for `who`? The question before the decision: it
    /// reads the memory, and the row when that has nothing, takes no place, puts nothing in
    /// memory and asks no tool. `false` when it cannot be told in 5 seconds.
    pub(super) async fn needs_sign_in(&self, who: &Who, settings: &Arc<ProviderSettings>) -> bool {
        let inner = &self.0;
        match inner.connections.usable(who, settings) {
            Usable::Yes | Usable::NotKnown => return false,
            Usable::No => return true,
            Usable::AskRow => {}
        }
        let read = tokio::time::timeout(QUESTION, inner.read(who)).await;
        let Ok(Ok(row)) = read else {
            return false;
        };
        let refused = |row: &Login| {
            let under_way = inner.connections.under_way();
            under_way.is_marked(&inner.tenant, &row.at.id)
        };
        // Closed meanwhile, the entry answers for the row that was read.
        inner.connections.is_closed(who)
            || inner
                .usable(who, settings, row)
                .is_none_or(|row| refused(&row))
    }

    /// The access token of `who` for `key`, from memory or got now, and whether the call waited.
    pub(super) async fn get(
        &self,
        who: &Who,
        key: &CredentialKey,
        settings: &Arc<ProviderSettings>,
    ) -> Result<(UserCredential, bool), No> {
        let inner = &self.0;
        let mut told = match inner.connections.look(who, key, settings) {
            Look::Found(credential) => return Ok((credential, false)),
            Look::No(no) => return Err(no),
            Look::Wait(told) => told,
            Look::Ask(to, told) => {
                // Made before the task, so that it lets go also when the task is never run.
                let running = Running {
                    inner: inner.clone(),
                    who: who.clone(),
                    settings: settings.clone(),
                    to,
                    over: false,
                };
                // It acts in the term of the request that began it, and in no later one, and keeps
                // the place of that request until it ends.
                let running = scoped(Scope::current(), running.run());
                tokio::spawn(crate::place::along(running));
                told
            }
        };
        let told = tokio::time::timeout(CALL_WAIT, told.wait_for(Option::is_some)).await;
        let told = told.ok().and_then(Result::ok).and_then(|t| *t);
        // The memory goes before what the task said: the entry may be closed by now.
        match (inner.connections.after_waiting(who, key, settings), told) {
            (Some(answer), _) => answer.map(|credential| (credential, true)),
            (None, Some(Err(no))) => Err(no),
            (None, _) => Err(No::NotNow(Duration::ZERO)),
        }
    }
}

/// The task of one refresh. It lets go of its connection however it ends.
struct Running<T: Tool> {
    inner: Arc<Inner<T>>,
    who: Who,
    settings: Arc<ProviderSettings>,
    to: watch::Sender<Option<Told>>,
    over: bool,
}

impl<T: Tool> Running<T> {
    async fn run(mut self) {
        let end = self.refresh().await;
        self.end(&end);
    }

    /// Tell the calls that wait. What is told first counts.
    fn tell(&self, told: Told) {
        self.to.send_if_modified(|now| {
            let first = now.is_none();
            if first {
                *now = Some(told);
            }
            first
        });
    }

    fn end(&mut self, end: &End) {
        self.over = true;
        let connections = &self.inner.connections;
        if let Some(rest) = end.rest {
            let no = end.told.err().unwrap_or(No::NotNow(rest));
            connections.rest(&self.who, &self.settings, no, rest);
        }
        self.tell(end.told);
        connections.ended(&self.who, &self.to);
        self.inner.host.count(&self.who.provider, end.outcome);
    }

    async fn refresh(&self) -> End {
        let inner = &self.inner;
        let place = inner.connections.place(&self.who);
        let Ok(place) = tokio::time::timeout(PLACE_WAIT, place).await else {
            return End::now(No::NotNow(Duration::ZERO), Outcome::NoPlace);
        };
        // The second time only when the row was another one than the one that was read.
        for _ in 0..2 {
            if let Some(end) = self.once(&place).await {
                return end;
            }
        }
        End::resting(Err(No::NotNow(REST)), Outcome::GivenUp)
    }

    /// Read the row, once no other refresh of its connection runs.
    ///
    /// # Errors
    ///
    /// How this one ends when the tool is not to be asked.
    async fn begin(&self) -> Result<Beginning, End> {
        let inner = &self.inner;
        let (who, settings) = (&self.who, &self.settings);
        let under_way = inner.connections.under_way();
        let until = tokio::time::Instant::now() + OLDER_WAIT;
        let not_sent = || End::now(No::NotNow(Duration::ZERO), Outcome::NotSent);
        let mut refreshing: Option<Refreshing> = None;
        for _ in 0..CHANGES {
            let (keys, ended) = (inner.connections.keys(), under_way.ended());
            let row = match inner.read(who).await {
                Ok(row) => row,
                Err(e) => return Err(End::now(inner.not_ready(who, &e), Outcome::NotReady)),
            };
            let Some(row) = inner.usable(who, settings, row) else {
                return Err(End::now(No::SignIn, Outcome::SignInNeeded));
            };
            let same = |of: &Refreshing| of.id() == row.at.id;
            if row.kind == CredentialKind::AccessToken || refreshing.as_ref().is_some_and(same) {
                return Ok(Beginning {
                    row,
                    keys,
                    refreshing,
                });
            }
            // Of an older sign-in: let go of it before the next one is asked for.
            drop(refreshing.take());
            match under_way.begin(&inner.tenant, &row.at.id, ended) {
                Begun::Now {
                    refreshing: now,
                    read_again: false,
                } => {
                    return Ok(Beginning {
                        row,
                        keys,
                        refreshing: Some(now),
                    })
                }
                Begun::Now {
                    refreshing: now, ..
                } => refreshing = Some(now),
                Begun::Another(mut other) => {
                    let over = async { while other.changed().await.is_ok() {} };
                    if tokio::time::timeout_at(until, over).await.is_err() {
                        return Err(not_sent());
                    }
                    let left = *other.borrow();
                    if let Some((no, rest)) = left {
                        return Err(End {
                            told: Err(no),
                            outcome: Outcome::NotSent,
                            rest: Some(rest),
                        });
                    }
                }
                Begun::Marked => return Err(End::now(No::SignIn, Outcome::SignInNeeded)),
                Begun::Stopping => return Err(not_sent()),
            }
        }
        Err(End::resting(Err(No::NotNow(REST)), Outcome::GivenUp))
    }

    /// Read the row and use it. `None` when it was another one in the end.
    async fn once(&self, place: &Place) -> Option<End> {
        let Beginning {
            row,
            keys,
            refreshing,
        } = match self.begin().await {
            Ok(beginning) => beginning,
            Err(end) => return Some(end),
        };
        let Some(refreshing) = refreshing else {
            return Some(self.use_stored(place, &row, keys));
        };
        let end = self.ask_tool(place, row, keys, &refreshing).await;
        if let Some(End {
            told: Err(no),
            rest: Some(rest),
            ..
        }) = &end
        {
            refreshing.leaves(Some((*no, *rest)));
        }
        end
    }

    /// Put a stored token that never ends in memory.
    fn use_stored(&self, place: &Place, row: &Login, keys: u64) -> End {
        let inner = &self.inner;
        let opening = row.opening(row.token.clone(), Life::NeverEnds);
        if !inner.host.leads() {
            End::now(No::NotNow(Duration::ZERO), Outcome::NotSent)
        } else if inner.connections.open(place, opening, keys) {
            End {
                told: Ok(()),
                outcome: Outcome::Refreshed,
                rest: None,
            }
        } else {
            self.not_opened()
        }
    }

    /// Get an access token with the refresh token of `row`. `None` when the row was another one
    /// in the end.
    async fn ask_tool(
        &self,
        place: &Place,
        mut row: Login,
        keys: u64,
        refreshing: &Refreshing,
    ) -> Option<End> {
        let inner = &self.inner;
        let (who, settings) = (&self.who, &self.settings);
        let Some(tool) = inner.tools.get(&who.provider) else {
            return Some(End::now(No::Unusable, Outcome::Broken));
        };
        let places = inner.connections.places_at_tool(who);
        let place_at_tool = match places {
            Some(places) => tokio::time::timeout(PLACE_WAIT, places.acquire_owned()).await,
            None => return Some(End::now(No::NotNow(Duration::ZERO), Outcome::NotSent)),
        };
        let Ok(Ok(place_at_tool)) = place_at_tool else {
            return Some(End::now(No::NotNow(Duration::ZERO), Outcome::NoPlace));
        };
        let mut tries = 0;
        let (refreshed, sent) = loop {
            tries += 1;
            // Something was sent before the second try, so nothing more is for a while.
            let end = |no: No, outcome| match no {
                No::SignIn => End::now(no, outcome),
                _ if tries == 1 => End::now(no, outcome),
                _ => End::resting(Err(no), outcome),
            };
            let ready = inner.in_store(|store, tenant| store.ready_to_store_connection(tenant));
            if let Err(e) = ready.await {
                return Some(end(inner.not_ready(who, &e), Outcome::NotReady));
            }
            // A second try has the same token, which was sent already.
            if tries == 1 && inner.connections.under_way().is_stopping() {
                let no = No::NotNow(Duration::ZERO);
                return Some(End::now(no, Outcome::NotSent));
            }
            let answers = match inner.may_send(who, settings, &row) {
                Ok(answers) => answers,
                Err(no) => return Some(end(no, Outcome::NotSent)),
            };
            let sent = inner.connections.now();
            let answer = tool.refresh(&row.token).await;
            let heard = match answer {
                Err(AskError::NoConnection) => Heard::NoConnection,
                Err(AskError::TimedOut) => Heard::TimedOut,
                Err(AskError::NoAnswer) => Heard::Closed,
                _ => Heard::Answer,
            };
            inner.connections.heard(who, settings, heard, answers);
            match answer {
                Ok(refreshed) => break (refreshed, sent),
                Err(AskError::NoAnswer | AskError::TimedOut) if tries == 1 => {
                    tokio::time::sleep(ONCE_MORE_AFTER).await;
                }
                Err(AskError::Refused) => {
                    drop(place_at_tool);
                    return self.refused(place, &row, refreshing).await;
                }
                Err(e) => return Some(Self::failed(e)),
            }
        };
        // The store may take a minute, and others wait for the place at the tool.
        drop(place_at_tool);
        let Refreshed {
            access,
            new_refresh_token,
            refresh_expires_in,
            scopes,
        } = refreshed;
        if let Some(scopes) = scopes {
            row.kept.scopes = scopes;
        }
        let after = |life: Duration| {
            let life = time::Duration::try_from(life).unwrap_or(time::Duration::MAX);
            OffsetDateTime::from(sent.wall).saturating_add(life)
        };
        row.kept.refresh_ends_at = match (&new_refresh_token, refresh_expires_in) {
            (_, Some(life)) => Some(after(life)),
            (Some(_), None) => None,
            (None, None) => row.kept.refresh_ends_at,
        };
        // Anew by the value in the file, counted from the sign-in, and else as it was.
        row.kept.ends_at = ends_at(row.signed_in, settings.max_days, Some(row.kept.ends_at));
        let stored = match &new_refresh_token {
            Some(new) => self.store(&row, new).await,
            None => self.read_again(&row).await,
        };
        Some(match stored {
            Stored::Again => return None,
            Stored::Done => {
                let life = Life::Ends {
                    expires_in: access.expires_in,
                    sent,
                };
                let opening = row.opening(access.token, life);
                if !inner.host.leads() {
                    // The term ended during the call. The row is stored, and the next leader has it.
                    End::now(No::NotNow(Duration::ZERO), Outcome::NotSent)
                } else if inner.connections.open(place, opening, keys) {
                    End::resting(Ok(()), Outcome::Refreshed)
                } else {
                    self.not_opened()
                }
            }
            Stored::Gone => {
                self.tell(Err(No::SignIn));
                let refresh = new_refresh_token.unwrap_or(row.token);
                self.end_at_tool(tool, Credential::Refresh(refresh), &access.token)
                    .await;
                End::now(No::SignIn, Outcome::SignInNeeded)
            }
            Stored::Lost(no) => End::resting(Err(no), Outcome::Lost),
            Stored::NotRead(no) => End::resting(Err(no), Outcome::NotReady),
        })
    }

    /// Why a token that is there must not be used: a disconnect closed the entry, or the settings
    /// or the keys went.
    fn not_opened(&self) -> End {
        if self.inner.connections.is_closed(&self.who) {
            End::now(No::SignIn, Outcome::SignInNeeded)
        } else {
            End::now(No::NotNow(Duration::ZERO), Outcome::GivenUp)
        }
    }

    /// The tool gave nothing, and the row stays as it is.
    fn failed(error: AskError) -> End {
        let not_now = |outcome| End::resting(Err(No::NotNow(REST)), outcome);
        match error {
            AskError::NotAccepted => End::resting(Err(No::Unusable), Outcome::NotAccepted),
            AskError::Unreadable => End::resting(Err(No::Unusable), Outcome::Unreadable),
            AskError::Busy {
                retry_after_seconds,
            } => {
                let asked = Duration::from_secs(retry_after_seconds.unwrap_or(0));
                let rest = REST.max(asked.min(LONGEST_REST));
                End {
                    told: Err(No::NotNow(rest)),
                    outcome: Outcome::Busy,
                    rest: Some(rest),
                }
            }
            AskError::NoConnection => not_now(Outcome::NoConnection),
            AskError::NoAnswer | AskError::TimedOut => not_now(Outcome::NoAnswer),
            // `ask_tool` has a way of its own for it.
            AskError::Refused => not_now(Outcome::GivenUp),
        }
    }

    /// Put `new` in the place of the refresh token of `row`. The calls that wait are told "not
    /// now" at the first fault, and the store is tried again for up to a minute.
    async fn store(&self, row: &Login, new: &Secret) -> Stored {
        let inner = &self.inner;
        let began = tokio::time::Instant::now();
        let token = Zeroizing::new(new.expose().to_owned());
        let credential = match row.kept.with_token(CredentialKind::RefreshToken, token) {
            Ok(credential) => credential,
            Err(e) => return self.lost(&e),
        };
        let mut at = row.at.clone();
        let mut wait = STORE_AGAIN.0;
        let mut changes = 0;
        loop {
            let (provider, of) = (self.who.provider.clone(), at.clone());
            let (credential, now) = (credential.clone(), inner.wall());
            let change = inner
                .in_store(move |store, tenant| {
                    store.replace_connection_credential(tenant, &provider, &of, &credential, now)
                })
                .await;
            let changed = match change {
                Ok(ConnectionChange::Done(_)) => return Stored::Done,
                Ok(ConnectionChange::Changed) => true,
                Ok(ConnectionChange::Gone) => false,
                // The same again, with the same version. It needs fewer keys than a reading, and
                // when the fault came with the answer to a commit it says "changed".
                Err(error) => {
                    if self.gives_up(&error, began, &mut wait).await {
                        return self.lost(&error);
                    }
                    continue;
                }
            };
            changes += 1;
            let row_now = loop {
                match self.row_now(&at.id, changed).await {
                    Ok(row_now) => break row_now,
                    Err(e) => {
                        if self.gives_up(&e, began, &mut wait).await {
                            return self.lost(&e);
                        }
                    }
                }
            };
            match same_row(row, new, row_now) {
                Now::Old(newer) if changes <= CHANGES => at = newer,
                // Not again from the start: that would send the token that was used.
                Now::Old(_) => {
                    let error = "the row changed each time it was read";
                    return self.lost(&AuditError::Storage(error.into()));
                }
                Now::New => return Stored::Done,
                Now::Another => return Stored::Again,
                Now::None => return Stored::Gone,
            }
        }
    }

    /// The user's row, after the store said of `id` that it has `changed` or that it is gone. The
    /// one with the id is enough when it is still there: it takes no index key to read.
    async fn row_now(&self, id: &str, changed: bool) -> Result<Option<UserConnection>, AuditError> {
        if changed {
            let row = self.inner.read_id(id).await?;
            if row.is_some() {
                return Ok(row);
            }
        }
        self.inner.read(&self.who).await
    }

    /// The tool gave no new refresh token: is the row still the one that was used?
    async fn read_again(&self, row: &Login) -> Stored {
        match self.inner.read(&self.who).await {
            // With the same token only its seal or its version changed.
            Ok(now) => match same_row(row, &row.token, now) {
                Now::Old(_) | Now::New => Stored::Done,
                Now::Another => Stored::Again,
                Now::None => Stored::Gone,
            },
            // Nothing is lost: the old refresh token is still good.
            Err(e) => Stored::NotRead(self.inner.not_ready(&self.who, &e)),
        }
    }

    /// The store failed with `error`: wait for the next try. `true` when there is none: this node
    /// does not lead any more, or the time is over.
    async fn gives_up(
        &self,
        error: &AuditError,
        began: tokio::time::Instant,
        wait: &mut Duration,
    ) -> bool {
        self.tell(Err(self.inner.not_ready(&self.who, error)));
        if is_not_leading(error) || !self.inner.host.leads() || began.elapsed() + *wait > STORE_FOR
        {
            return true;
        }
        tokio::time::sleep(*wait).await;
        *wait = (*wait * 2).min(STORE_AGAIN.1);
        false
    }

    /// The new refresh token could not be stored and is dropped.
    fn lost(&self, error: &AuditError) -> Stored {
        tracing::error!(
            tenant = self.inner.connections.tenant(),
            provider = %self.who.provider,
            %error,
            "the new refresh token of a user's login could not be stored and is lost. When the \
             tool takes a refresh token once only, the user has to sign in again"
        );
        Stored::Lost(self.inner.not_ready(&self.who, error))
    }

    /// The tool refuses the login of `row`. `None` when the row is another one by now.
    async fn refused(&self, place: &Place, row: &Login, refreshing: &Refreshing) -> Option<End> {
        let inner = &self.inner;
        let who = &self.who;
        let mut closing = None;
        for _ in 0..CHANGES {
            let now = match inner.read(who).await {
                Ok(now) => now,
                // Nothing was marked, so the next refresh is refused again.
                Err(e) => {
                    self.let_go(closing);
                    let no = inner.not_ready(who, &e);
                    return Some(End::resting(Err(no), Outcome::NotReady));
                }
            };
            let at = match same_row(row, &row.token, now) {
                Now::Old(at) => at,
                Now::New => row.at.clone(),
                Now::Another => {
                    self.let_go(closing);
                    return None;
                }
                Now::None => {
                    self.let_go(closing);
                    return Some(End::now(No::SignIn, Outcome::SignInNeeded));
                }
            };
            // Before the mark, so that no call gets a token of a connection that has ended.
            if closing.is_none() {
                closing = inner.connections.close_id(place, &at.id).map(|c| c.number);
            }
            // Until the store says that it marked nothing, or the record is written.
            let mut first = FirstMark {
                inner,
                who,
                id: &at.id,
                over: false,
            };
            let marked = inner.mark(&at).await;
            first.over = !matches!(marked, Ok(ConnectionChange::Done(_)));
            match marked {
                Ok(ConnectionChange::Done(_)) => {
                    self.let_go(closing);
                    self.tell(Err(No::SignIn));
                    inner.host.ended(row.ended(who)).await;
                    first.over = true;
                    return Some(End::now(No::SignIn, Outcome::Refused));
                }
                Ok(ConnectionChange::Changed | ConnectionChange::Gone) => {}
                Err(e) if is_not_leading(&e) => {
                    self.let_go(closing);
                    let no = No::NotNow(Duration::ZERO);
                    return Some(End::now(no, Outcome::NotSent));
                }
                Err(_) => {
                    drop(first);
                    // Without the place, so that the user can sign in meanwhile. The entry stays
                    // closed until the store has said what became of the row.
                    let marking = Marking {
                        _marked: refreshing.mark(),
                        inner: inner.clone(),
                        who: who.clone(),
                        at,
                        ended: row.ended(who),
                        closing,
                        over: false,
                    };
                    tokio::spawn(scoped(Scope::current(), marking.run()));
                    return Some(End::now(No::SignIn, Outcome::Refused));
                }
            }
        }
        self.let_go(closing);
        Some(End::resting(Err(No::NotNow(REST)), Outcome::GivenUp))
    }

    /// Drop the entry that this refresh closed.
    fn let_go(&self, closing: Option<u64>) {
        if let Some(number) = closing {
            self.inner.connections.drop_closed(&self.who, number);
        }
    }

    /// Ask the tool once to end a login that nobody holds any more. The place is still held, so no
    /// new login of the user can end with it.
    async fn end_at_tool(&self, tool: &T, login: Credential, access: &Secret) {
        let inner = &self.inner;
        // Not `may_send`: the entry may be closed, which is why the login has to go. The digest
        // is what says where a token may go (ADR-0046 section 8).
        let why = if !inner.host.leads() {
            Some("this node does not lead any more")
        } else if !inner.connections.same_digest(&self.who, &self.settings) {
            Some("the settings of the tool changed, or the tenant is not served any more")
        } else {
            None
        };
        if let Some(why) = why {
            let kind = format!("{} not ended", self.who.provider);
            if let Some(left_out) = inner.log.allow(&kind) {
                tracing::warn!(
                    tenant = inner.connections.tenant(),
                    provider = %self.who.provider,
                    why,
                    left_out,
                    "a user's login was renewed while it was disconnected, and the tool is not \
                     asked to end it"
                );
            }
            return;
        }
        // The client logs what it is refused.
        let _ = tool.end_login(&login, Some(access)).await;
    }
}

impl<T: Tool> Drop for Running<T> {
    fn drop(&mut self) {
        if !self.over {
            self.end(&End::resting(Err(No::NotNow(REST)), Outcome::Broken));
        }
    }
}

/// What an orderly stop that was too short, or the end of the process, leaves of a mark.
const CUT_OFF: &str = "the server stopped before the record was written";

/// The first mark of a row and the record of it, which are cut off when this is dropped before
/// they are over.
struct FirstMark<'a, T: Tool> {
    inner: &'a Inner<T>,
    who: &'a Who,
    id: &'a str,
    over: bool,
}

impl<T: Tool> Drop for FirstMark<'_, T> {
    fn drop(&mut self) {
        if !self.over {
            self.inner.no_record_of_the_end(self.who, self.id, CUT_OFF);
        }
    }
}

/// The mark of a row that the store did not take at once.
struct Marking<T: Tool> {
    /// There is one for a connection at most.
    _marked: Marked,
    inner: Arc<Inner<T>>,
    who: Who,
    at: ConnectionRef,
    ended: EndedConnection,
    closing: Option<u64>,
    over: bool,
}

impl<T: Tool> Marking<T> {
    /// Try until the store has said what became of the row.
    async fn run(mut self) {
        let end = self.mark().await;
        self.end(end);
    }

    /// An end that this cannot know is logged and counted: the store may have marked the row and
    /// lost the answer, and then no record says that the connection ended.
    fn end(&mut self, end: Result<(), &'static str>) {
        self.over = true;
        self.let_go();
        let Err(why) = end else {
            return;
        };
        self.inner.no_record_of_the_end(&self.who, &self.at.id, why);
    }

    /// # Errors
    ///
    /// Why the store is not asked any more.
    async fn mark(&mut self) -> Result<(), &'static str> {
        const NOT_LEADING: &str = "this node does not lead any more";
        let mut wait = STORE_AGAIN.0;
        loop {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MARK_AGAIN);
            if self.inner.connections.is_shut_down() {
                return Err("the tenant is not served any more");
            }
            if !self.inner.host.leads() {
                return Err(NOT_LEADING);
            }
            match self.inner.mark(&self.at).await {
                Ok(ConnectionChange::Done(_)) => {
                    self.has_ended().await;
                    return Ok(());
                }
                Ok(ConnectionChange::Gone) => return Ok(()),
                // An earlier try may have been made, or the row was sealed again.
                Ok(ConnectionChange::Changed) => match self.inner.read_id(&self.at.id).await {
                    Ok(Some(row)) if row.credential.is_some() => self.at = row.at,
                    Ok(Some(_)) => {
                        self.has_ended().await;
                        return Ok(());
                    }
                    Ok(None) => return Ok(()),
                    Err(_) => {}
                },
                Err(e) if is_not_leading(&e) => return Err(NOT_LEADING),
                Err(_) => {}
            }
        }
    }

    /// The row is marked, so it answers from now on.
    async fn has_ended(&self) {
        self.let_go();
        self.inner.host.ended(self.ended.clone()).await;
    }

    fn let_go(&self) {
        if let Some(number) = self.closing {
            self.inner.connections.drop_closed(&self.who, number);
        }
    }
}

/// A server that stops does not wait for each mark to its end.
impl<T: Tool> Drop for Marking<T> {
    fn drop(&mut self) {
        if !self.over {
            self.end(Err(CUT_OFF));
        }
    }
}

/// What a row is now that was read before.
enum Now {
    /// The same connection with the token that was read, at this version.
    Old(ConnectionRef),
    /// The same connection with the new token.
    New,
    /// Another connection of the user, or the same one with a token of somebody else, or with
    /// none.
    Another,
    /// There is none.
    None,
}

/// What `now` is, when `before` was read and `new` was to be stored in its place.
fn same_row(before: &Login, new: &Secret, now: Option<UserConnection>) -> Now {
    let Some(now) = now else {
        return Now::None;
    };
    let token = now.credential.as_ref().map(|c| c.token());
    if now.at.id != before.at.id {
        Now::Another
    } else if token == Some(before.token.expose()) {
        Now::Old(now.at)
    } else if token == Some(new.expose()) {
        Now::New
    } else {
        Now::Another
    }
}

impl Login {
    fn opening(&self, token: Secret, life: Life) -> Opening {
        Opening {
            id: self.at.id.clone(),
            token,
            life,
            signed_in: self.signed_in,
            stored_end: Some(self.kept.ends_at),
            settings: self.kept.settings.clone(),
        }
    }

    fn ended(&self, who: &Who) -> EndedConnection {
        EndedConnection {
            id: self.at.id.clone(),
            provider: who.provider.clone(),
            user: self.user.clone(),
            account: self.kept.account.clone(),
        }
    }
}

/// Does `error` say that this node may not write or read as the leader?
fn is_not_leading(error: &AuditError) -> bool {
    matches!(
        error,
        AuditError::NotLeader { .. } | AuditError::LeaderFenced { .. }
    )
}

impl<T: Tool> Inner<T> {
    /// The mark of the connection `id` ended without its record: say so in the log, and count it.
    fn no_record_of_the_end(&self, who: &Who, id: &str, why: &'static str) {
        self.host.count(&who.provider, Outcome::EndNotRecorded);
        let kind = format!("{} end", who.provider);
        if let Some(left_out) = self.log.allow(&kind) {
            tracing::error!(
                tenant = self.connections.tenant(),
                provider = %who.provider,
                connection = %id,
                why,
                left_out,
                "a tool refused a user's login, and it is not known whether the connection was \
                 marked as ended: there is no record of its end"
            );
        }
    }

    fn wall(&self) -> OffsetDateTime {
        self.connections.now().wall.into()
    }

    /// Run `f` on the blocking pool, in the scope of the caller.
    async fn in_store<R: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn UserConnectionsIn, &TenantId) -> Result<R, AuditError> + Send + 'static,
    ) -> Result<R, AuditError> {
        let (store, tenant) = (self.store.clone(), self.tenant.clone());
        let carry = crate::telemetry::Carry::capture();
        #[cfg(test)]
        let (running, _until_answered) = refresh_tests::a_call_of_the_store();
        let call = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let _running = running;
            carry.run(|| f(&*store, &tenant))
        });
        call.await.unwrap_or_else(|_| {
            Err(AuditError::Storage(
                "a call of the store ended early".into(),
            ))
        })
    }

    /// The newest row of `who`.
    async fn read(&self, who: &Who) -> Result<Option<UserConnection>, AuditError> {
        let user = ConnectionUser::new(who.issuer.as_str(), who.user_key.as_str())?;
        let provider = who.provider.clone();
        self.in_store(move |store, tenant| store.user_connection(tenant, &provider, &user))
            .await
    }

    /// The row with this id.
    async fn read_id(&self, id: &str) -> Result<Option<UserConnection>, AuditError> {
        let id = id.to_owned();
        self.in_store(move |store, tenant| store.connection_by_id(tenant, &id))
            .await
    }

    async fn mark(&self, at: &ConnectionRef) -> Result<ConnectionChange, AuditError> {
        let (at, now) = (at.clone(), self.wall());
        self.in_store(move |store, tenant| store.mark_connection_sign_in_needed(tenant, &at, now))
            .await
    }

    /// What `row` holds, when it can be used with `settings`: it is connected, not too old, was
    /// made with the same settings, and has a token that ends or may never end.
    fn usable(
        &self,
        who: &Who,
        settings: &ProviderSettings,
        row: Option<UserConnection>,
    ) -> Option<Login> {
        let row = row?;
        let credential = row.credential?;
        let kept = Kept::of(&credential)?;
        let login = Login {
            at: row.at,
            user: row.user,
            signed_in: row.created_at,
            kind: credential.kind(),
            token: Secret::new(credential.token().to_owned()),
            kept,
        };
        let may_end = login.kind == CredentialKind::RefreshToken;
        let may = self.may_be_sent(who, settings, &login)
            && (may_end || settings.entry.allow_non_expiring);
        may.then_some(login)
    }

    /// Was `row` made with these settings, and is it young enough?
    fn may_be_sent(&self, who: &Who, settings: &ProviderSettings, row: &Login) -> bool {
        let end = ends_at(row.signed_in, settings.max_days, Some(row.kept.ends_at));
        settings.digest_for(&who.issuer) == Some(row.kept.settings.as_str()) && self.wall() < end
    }

    /// May the refresh token of `row` go to the tool now? Everything that may have changed since
    /// the row was read. Nothing is waited for between this and the start of the connection. How
    /// many requests the tool answered so far.
    fn may_send(
        &self,
        who: &Who,
        settings: &Arc<ProviderSettings>,
        row: &Login,
    ) -> Result<u64, No> {
        let answers = self.connections.may_send(who, settings)?;
        if !self.may_be_sent(who, settings, row) {
            return Err(No::SignIn);
        }
        if !self.host.leads() {
            return Err(No::NotNow(Duration::ZERO));
        }
        Ok(answers)
    }

    /// The store or the keys cannot be had: what the calls get. Logged once a minute for each
    /// provider. The error names no user.
    fn not_ready(&self, who: &Who, error: &AuditError) -> No {
        if is_not_leading(error) {
            return No::NotNow(Duration::ZERO);
        }
        if let Some(left_out) = self.log.allow(&who.provider) {
            tracing::error!(
                tenant = self.connections.tenant(),
                provider = %who.provider,
                %error,
                left_out,
                "the stored login of a user cannot be read or stored now"
            );
        }
        if error.is_key_unusable() {
            No::Keys
        } else {
            No::NotNow(STORE_RETRY)
        }
    }
}

#[cfg(test)]
#[path = "refresh_tests.rs"]
pub(super) mod refresh_tests;
