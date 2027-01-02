//! A user connects a tool (ADR-0046 section 8, "The flow"): what the button of the consent page
//! begins, and `GET /connect/callback/{provider}`, where the tool sends the browser back to.
//!
//! **A flow** is in the page session it began in ([`super::sessions::Flow`]). `state` is 32 random
//! bytes, made when the user has agreed and not before. The browser gets a cookie of the flow's
//! own, whose name ends in the first 16 hex digits of the SHA-256 of `state`, with the time the flow
//! ends and 32 random bytes. The PKCE verifier is made from what the cookie holds. The server keeps
//! the SHA-256 of `state` and of the cookie, and neither of them.
//!
//! **The callback, before the code is sent.** Each step ends it when it fails, and then the tool has
//! given no login:
//!
//! 1. take the flow by its `state`, which works once whatever comes after;
//! 2. compare the provider in the path, the cookie and the page session with those of the flow, then
//!    `iss` with the issuer of the entry, and the digest of the settings the user agreed to with the
//!    one in force;
//! 3. take the place of the connection, for which it waits [`PLACE_WAIT`], and one of the places for
//!    the codes to this tool;
//! 4. read the user's connections, which takes every index key, and the account of the one that
//!    will be replaced, and ask the store whether it could store now;
//! 5. make the id of the new connection, and look at the settings, the page session and the lead
//!    once more.
//!
//! **From there the work is a task of its own** ([`Connecting::run`]) that goes on when the browser
//! goes away: redeem the code; look at the page session once more; write `connect.connected`; close
//! the entry in memory; store; open the entry with the new id and access token; write
//! `connect.ended` for each connection that was replaced; give the place back. So nothing works that
//! the log does not know.
//!
//! **A login that is not kept is ended.** The tool is asked while the place is still held, and only
//! with the settings the login was made with. When they are no longer in force, or the tool does not
//! say that the whole login has ended, the page says where the user can end it, and a line in the log
//! has the id that the connection would have had. After "not stored"
//! the entry is dropped. After "not known" it stays closed, and [`Removing`] deletes the row by its
//! id until the store has answered.

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{
    AuditError, ConnectionCredential, ConnectionUser, CredentialKind, NewConnectionId,
    PutConnection, PutError,
};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::deletes::OfUser;
use super::pages::{self, Left, NotKept, Older, Refusal};
use super::records::{About, Event, Refused, Unwritten};
use super::sessions::{Flow, IdDigest, SignedIn};
use super::signed_in::{cookies_to_clear, with_cookies, Answer, LOG};
use super::{Pages, Tool};
use crate::cluster::{scoped, Scope};
use crate::oidc_client::places::{self, Group};
use crate::oidc_client::{b64, clear_cookie, cookie, derived_value, random32, set_cookie, sha256};
use crate::routes::admin::constant_time_eq;
use crate::state::AppState;
use crate::tenant::TenantCtx;
use crate::upstream_provider::{Credential, Ended, NewLogin, RedeemError, Secret};
use crate::user_connection::{ends_at, Connections, Kept, Life, Opening, Place, Who};

/// How long a flow may take: 10 minutes.
pub(super) const FLOW_SECONDS: i64 = 600;
/// How long a callback waits for the place of its connection.
const PLACE_WAIT: Duration = Duration::from_secs(30);
/// The first and the longest wait between two tries to delete a row.
pub(super) const DELETE_AGAIN: (Duration, Duration) =
    (Duration::from_millis(500), Duration::from_secs(30));

/// Tests: what stands for the answer of a store whose row is there.
#[cfg(test)]
type LostAnswer = fn(PutConnection) -> Result<PutConnection, PutError>;
#[cfg(test)]
thread_local! {
    /// Tests: the next row that this thread's callbacks store is there, and the store seems to have
    /// said this instead. When it could not be stored, the store seems not to know that.
    pub(crate) static LOSE_THE_ANSWER: std::cell::Cell<Option<LostAnswer>> =
        const { std::cell::Cell::new(None) };
    /// Tests: this thread's next callback waits for a permit of it right before it stores the row.
    pub(crate) static HOLD_THE_STORE: std::cell::Cell<Option<Arc<tokio::sync::Semaphore>>> =
        const { std::cell::Cell::new(None) };
    /// Tests: the same, once the row is stored and before its entry is opened.
    pub(crate) static HOLD_AFTER_THE_STORE: std::cell::Cell<Option<Arc<tokio::sync::Semaphore>>> =
        const { std::cell::Cell::new(None) };
    /// Tests: what happens once the store has said that the next login of this thread's callbacks
    /// can be stored.
    pub(crate) static STORE_IS_READY: std::cell::Cell<Option<fn()>> =
        const { std::cell::Cell::new(None) };
}

const VERIFIER: &[u8] = b"attenuo connect flow pkce verifier v1\0";

/// How the names of the cookies of a tenant's flows begin. A tenant's name has no dot.
fn cookie_prefix(tenant: &str) -> String {
    format!("__Host-attenuo-connect-to.{tenant}.")
}

/// The name of the cookie of the flow whose `state` has the SHA-256 `id`.
fn cookie_name(tenant: &str, id: &IdDigest) -> String {
    format!("{}{}", cookie_prefix(tenant), hex::encode(&id[..8]))
}

/// When the flow of a cookie ends, by what the cookie says. It only decides which cookies go.
fn ends_by_cookie(value: &[u8]) -> Option<i64> {
    let (ends_at, secret) = value.split_first_chunk::<8>()?;
    (secret.len() == 32).then(|| i64::from_be_bytes(*ends_at))
}

fn verifier(value: &str) -> Secret {
    Secret::new(derived_value(VERIFIER, value))
}

/// The user `who`, who has the page session `session`, agreed to connect `tool` with the settings
/// `settings`: the address at the tool to go on to, with `state` in it, and the cookies.
///
/// # Errors
///
/// [`Refusal::SessionOver`] when the session has ended meanwhile.
pub(super) fn begin(
    pages: &Pages,
    tool: &Tool,
    headers: &HeaderMap,
    (now, term): (i64, u64),
    session: &IdDigest,
    settings: String,
) -> Result<(Secret, Vec<HeaderValue>), Refusal> {
    let ends_at = now + FLOW_SECONDS;
    let state = Zeroizing::new(b64(&random32()));
    let value = [&ends_at.to_be_bytes()[..], &random32()].concat();
    let value = Zeroizing::new(b64(&value));
    let id = sha256(state.as_bytes());
    let flow = Flow {
        id,
        cookie: sha256(value.as_bytes()),
        provider: tool.provider.clone(),
        settings,
        ends_at,
        taken: false,
    };
    let sessions = &pages.shared.sessions;
    if !sessions.begin_flow(&pages.place, term, now, session, flow) {
        return Err(Refusal::SessionOver);
    }
    let to = tool
        .client
        .authorization_url(&tool.redirect_uri, &state, &verifier(&value));
    let prefix = cookie_prefix(&pages.tenant);
    let others = cookies_to_clear(headers, &prefix, now, FLOW_SECONDS, ends_by_cookie);
    let mut cookies: Vec<HeaderValue> = others.iter().map(|n| clear_cookie(n, "Lax")).collect();
    cookies.push(set_cookie(&cookie_name(&pages.tenant, &id), &value, "Lax"));
    Ok((to, cookies))
}

/// A flow that its callback has taken. It ends with this.
struct UnderWay {
    pages: Arc<Pages>,
    id: IdDigest,
    /// The term in which the callback began.
    term: u64,
}

impl UnderWay {
    /// Is the page session that has the flow still there, and still that of `user`?
    fn is_of(&self, state: &AppState, user: &ConnectionUser) -> bool {
        let pages = &self.pages;
        let now = state.now().unix_timestamp();
        let sessions = &pages.shared.sessions;
        let who = sessions.whose_flow(&pages.place, self.term, now, &self.id);
        who.is_some_and(|who| {
            who.user == *user && pages.sign_in_is_in_force(&who.entry, &who.settings)
        })
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        let sessions = &self.pages.shared.sessions;
        sessions.end_flow(&self.pages.place, &self.id);
    }
}

/// The answer to a callback at the address of `provider`, and the cookie that goes.
pub(super) async fn finish(
    pages: &Arc<Pages>,
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    provider: &str,
    query: &str,
    headers: &HeaderMap,
) -> Response {
    let answer = match Answer::of(query) {
        Ok(answer) => answer,
        // There is no `state`.
        Err(Refusal::SignInOver) => return super::refused(pages, Refusal::FlowOver),
        Err(refusal) => return super::refused(pages, refusal),
    };
    let id = sha256(answer.state.as_bytes());
    let name = cookie_name(&pages.tenant, &id);
    let value = cookie(headers, &name);
    let gone = value.map(|_| clear_cookie(&name, "Lax"));
    let page = match check(pages, state, tenant, provider, answer, &id, value, headers).await {
        Ok(connecting) => crate::console_oidc::to_the_end(connecting.run()).await,
        Err(refusal) => super::refused(pages, refusal),
    };
    with_cookies(page, gone)
}

/// Steps 1 to 5 of the callback (see the module).
#[allow(clippy::too_many_arguments)]
async fn check(
    pages: &Arc<Pages>,
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    provider: &str,
    answer: Answer,
    id: &IdDigest,
    value: Option<&str>,
    headers: &HeaderMap,
) -> Result<Connecting, Refusal> {
    let (now, term) = (state.now().unix_timestamp(), super::term(state));
    let sessions = &pages.shared.sessions;
    let taken = sessions.take_flow(&pages.place, term, now, id);
    let taken = taken.ok_or(Refusal::FlowOver)?;
    let under_way = UnderWay {
        pages: Arc::clone(pages),
        id: *id,
        term,
    };
    let flow = taken.flow;

    // Who sent the request, which need not be who began the flow.
    let who = pages.who(state, headers);
    let session = super::session_id(headers, &pages.tenant);
    let who = match who {
        Some(who) if session == Some(taken.session) => who,
        Some(other) => {
            let user = (other.user.issuer(), other.user.key());
            let records = &pages.shared.records;
            let why = Refused::AnotherSession;
            records
                .refused(state, tenant, Some(&flow.provider), user, why)
                .await;
            return Err(Refusal::FlowOver);
        }
        None => return Err(Refusal::FlowOver),
    };
    if flow.provider != provider {
        return Err(Refusal::OtherTool);
    }
    let value = value.filter(|v| constant_time_eq(&sha256(v.as_bytes()), &flow.cookie));
    let value = value.ok_or(Refusal::FlowOver)?;
    let tool = pages.tool(provider).ok_or(Refusal::SettingsChanged)?;
    if tool.client.check_iss(answer.iss.as_deref()).is_err() {
        return Err(Refusal::OtherTool);
    }
    let whose = Who {
        provider: tool.provider.clone(),
        issuer: who.user.issuer().to_owned(),
        user_key: who.user.key().to_owned(),
    };
    let connections = Arc::clone(pages.place.connections());
    let settings_are_good = || {
        tool.settings.digest_for(&whose.issuer) == Some(flow.settings.as_str())
            && connections.same_digest(&whose, &tool.settings)
    };
    if !settings_are_good() {
        return Err(Refusal::SettingsChanged);
    }
    if answer.error {
        return Err(Refusal::ToolSaidNo);
    }
    let code = Secret::new(answer.code.ok_or(Refusal::BadRequest)?);

    let place = tokio::time::timeout(PLACE_WAIT, connections.place(&whose)).await;
    let place = place.map_err(|_| Refusal::ConnectionBusy)?;
    // No issuer and no user key has a control character.
    let user = format!("{}\0{}", whose.issuer, whose.user_key);
    let turn = tool.lane.place(Group::Main, &user).await;
    let turn = turn.map_err(|_| Refusal::TooManyAtTool)?;
    let (user, at) = (who.user.clone(), tool.provider.clone());
    let ready = tenant.blocking(state, move |_, t| -> Result<Option<OlderRow>, AuditError> {
        let own = t.stores.leases.connections_of_user(&user)?;
        let older = own.into_iter().find(|c| c.provider == at).map(|c| c.at.id);
        t.stores.leases.ready_to_store_connection()?;
        Ok(older.map(|id| {
            // The name is only to be shown: a login that does not open is replaced all the same.
            let row = t.stores.leases.connection_by_id(&id).ok().flatten();
            let kept = row.and_then(|row| Kept::of(row.credential.as_ref()?));
            let account = kept.and_then(|kept| kept.account);
            OlderRow { id, account }
        }))
    });
    let ready = ready.await.and_then(|older| {
        let new = NewConnectionId::random()?;
        Ok((older, new))
    });
    let (older, new) = ready.map_err(|error| {
        if let Some(suppressed) = LOG.allow(&format!("not ready\0{}", pages.tenant)) {
            tracing::error!(
                tenant = %pages.tenant, provider = %tool.provider, %error, suppressed,
                "a user's login at a tool cannot be stored now, and the tool was not asked for it"
            );
        }
        Refusal::NotReady
    })?;
    #[cfg(test)]
    if let Some(then) = STORE_IS_READY.take() {
        then();
    }

    if !state.leadership.serves_admitted() {
        return Err(Refusal::NotReady);
    }
    if !settings_are_good() {
        return Err(Refusal::SettingsChanged);
    }
    if !under_way.is_of(state, &who.user) {
        return Err(Refusal::SessionOver);
    }
    Ok(Connecting {
        state: Arc::clone(state),
        tenant: tenant.clone(),
        verifier: verifier(value),
        settings: flow.settings,
        tool: Arc::clone(tool),
        connections,
        of_user: under_way
            .pages
            .shared
            .deletes
            .of(&under_way.pages.tenant, &who.user),
        under_way,
        who,
        whose,
        connection: new.as_str().to_owned(),
        new: Some(new),
        place,
        turn: Some(turn),
        code,
        older,
    })
}

/// The connection that the user has now.
#[derive(Clone)]
struct OlderRow {
    id: String,
    /// The name of its account at the tool, when it can be read.
    account: Option<String>,
}

/// A callback whose code can be sent.
struct Connecting {
    state: Arc<AppState>,
    tenant: TenantCtx,
    tool: Arc<Tool>,
    connections: Arc<Connections>,
    /// The digest of the settings that the user agreed to and the tool is asked with.
    settings: String,
    who: SignedIn,
    whose: Who,
    /// What others know who delete connections of the user.
    of_user: Arc<OfUser>,
    /// The id that the connection gets.
    connection: String,
    /// The same, until the row is stored under it.
    new: Option<NewConnectionId>,
    /// Held until the tool has answered to the last request.
    place: Place,
    /// Until the code was sent.
    turn: Option<places::Place>,
    code: Secret,
    verifier: Secret,
    older: Option<OlderRow>,
    /// The flow is unfinished until the answer is there.
    under_way: UnderWay,
}

impl Connecting {
    async fn run(mut self) -> Response {
        let sent = self.connections.now();
        let client = &self.tool.client;
        let given = client.redeem(&self.code, &self.tool.redirect_uri, &self.verifier);
        let given = given.await;
        // The store and the end of a login take none of the places for codes.
        drop(self.turn.take());
        let login = match given {
            Ok(login) => login,
            Err(RedeemError::Failed(e)) => {
                let (why, left) = match e.may_have_been_used() {
                    true => (NotKept::NoAnswer, Left::MayBeThere),
                    false => (NotKept::CodeRefused, Left::Nothing),
                };
                return self.not_kept(why, left, Older::Unknown);
            }
            Err(RedeemError::NotKept { why, login }) => {
                let left = self.end_login(&login, None).await;
                return self.not_kept(why.into(), left, self.older_now());
            }
        };
        // Before the look at the page session, and until the work has ended.
        let pages = &self.under_way.pages;
        let _stores = pages
            .shared
            .callbacks
            .storing(&pages.tenant, &self.who.user);
        #[cfg(test)]
        self.note("the last look at the session");
        if !self.under_way.is_of(&self.state, &self.who.user) {
            return self
                .end(&login, NotKept::SessionOver, self.older_now())
                .await;
        }

        let signed_in = OffsetDateTime::from(sent.wall);
        let stored = self.credential(&login, signed_in).and_then(|kept| {
            let used = || AuditError::Storage("the id of a connection was used before".into());
            Ok((self.new.take().ok_or_else(used)?, kept))
        });
        let (id, (credential, kept)) = match stored {
            Ok(new) => new,
            Err(error) => {
                self.log_not_stored("cannot be stored", &error);
                return self.end(&login, NotKept::NotStored, self.older_now()).await;
            }
        };
        let about = self.about(&self.connection, login.account.as_deref());
        let announced = match self.write(Event::Connected, &about).await {
            Ok(record) => record,
            Err(unwritten) => {
                if unwritten.may_be_in_log {
                    // If it is there, this one says that nothing was stored. If not, it names a
                    // connection that nobody has read of.
                    let event = Event::NotStored {
                        announced: unwritten.id,
                        known: true,
                        older_may_be_gone: false,
                    };
                    let _ = self.write(event, &about).await;
                }
                return self
                    .end(&login, NotKept::NotRecorded, self.older_now())
                    .await;
            }
        };

        // From here on no call uses the older connection, whatever becomes of its row.
        let closed = self.connections.close(&self.whose).number;
        let (provider, user) = (self.tool.provider.clone(), self.who.user.clone());
        #[cfg(test)]
        if let Some(hold) = HOLD_THE_STORE.take() {
            hold.acquire().await.unwrap().forget();
        }
        let turn = self.of_user.turn().await;
        let put = self.tenant.blocking(&self.state, move |_, t| {
            let store = &t.stores.leases;
            store.put_user_connection(id, &provider, &user, &credential, signed_in)
        });
        let put = put.await;
        #[cfg(test)]
        let put = match (LOSE_THE_ANSWER.take(), put) {
            (Some(lose), Ok(put)) => lose(put),
            (Some(_), Err(PutError::NotStored(error))) => Err(PutError::NotKnown(error)),
            (_, put) => put,
        };
        let replaced = match &put {
            Ok(put) => &put.replaced[..],
            Err(error) => match error.error() {
                AuditError::ConnectionsDeletedInPart { deleted, .. } => &deleted[..],
                _ => &[],
            },
        };
        for row in replaced {
            self.of_user.went(&row.id);
        }
        drop(turn);
        #[cfg(test)]
        if let Some(hold) = HOLD_AFTER_THE_STORE.take() {
            hold.acquire().await.unwrap().forget();
        }
        match put {
            Ok(PutConnection { replaced, .. }) => {
                self.open(&about.connection, login, &kept, sent, closed);
                for row in replaced {
                    self.ended(&row.id).await;
                }
                super::see(&format!("{}/connect", self.under_way.pages.start))
            }
            Err(error) => self.failed(error, &login, about, announced, closed).await,
        }
    }

    /// What is stored of `login`, and what is kept beside its token.
    fn credential(
        &self,
        login: &NewLogin,
        signed_in: OffsetDateTime,
    ) -> Result<(ConnectionCredential, Kept), AuditError> {
        let after = |life: Duration| {
            let life = time::Duration::try_from(life).unwrap_or(time::Duration::MAX);
            signed_in.saturating_add(life)
        };
        let kept = Kept {
            // Of the settings the tool was asked with, whatever is in force by now.
            settings: self.settings.clone(),
            scopes: login.scopes.clone(),
            refresh_ends_at: login.refresh_expires_in.map(after),
            ends_at: ends_at(signed_in, self.tool.settings.max_days, None),
            account: login.account.clone(),
        };
        let (kind, token) = match &login.credential {
            Credential::Refresh(token) => (CredentialKind::RefreshToken, token),
            Credential::Access(token) => (CredentialKind::AccessToken, token),
        };
        let token = Zeroizing::new(token.expose().to_owned());
        Ok((kept.with_token(kind, token)?, kept))
    }

    /// The row is stored: the calls get the access token that came with it.
    fn open(
        &self,
        id: &str,
        login: NewLogin,
        kept: &Kept,
        sent: attenuo_kms::ClockReading,
        closed: u64,
    ) {
        if !self.state.leadership.serves_admitted() {
            // The node that leads next goes by the row.
            self.connections.drop_closed(&self.whose, closed);
            return;
        }
        let life = match login.credential {
            Credential::Access(_) => Life::NeverEnds,
            Credential::Refresh(_) => Life::Ends {
                expires_in: login.access.expires_in,
                sent,
            },
        };
        let opening = Opening {
            id: id.to_owned(),
            token: login.access.token,
            life,
            signed_in: OffsetDateTime::from(sent.wall),
            stored_end: Some(kept.ends_at),
            settings: self.settings.clone(),
        };
        #[cfg(test)]
        self.note("the entry is opened");
        self.connections.signed_in(&self.place, opening);
    }

    #[cfg(test)]
    fn note(&self, step: &'static str) {
        let pages = &self.under_way.pages;
        let callbacks = &pages.shared.callbacks;
        callbacks.note(step, &pages.tenant, Some(&self.who.user));
    }

    /// The store failed after `connect.connected`.
    async fn failed(
        &self,
        error: PutError,
        login: &NewLogin,
        about: About,
        announced: Uuid,
        closed: u64,
    ) -> Response {
        let known = error.is_not_stored();
        self.log_not_stored("was not stored, or may not be", error.error());
        let (deleted, may_be_gone) = match error.error() {
            AuditError::ConnectionsDeletedInPart { deleted, .. } => {
                (deleted.clone(), deleted.is_empty())
            }
            // The commit whose answer is missing would have replaced it.
            _ => (Vec::new(), !known && self.older.is_some()),
        };
        let event = Event::NotStored {
            announced,
            known,
            older_may_be_gone: may_be_gone,
        };
        // One that cannot be written is logged and counted.
        let _ = self.write(event, &about).await;
        for row in &deleted {
            self.ended(&row.id).await;
        }
        if known {
            self.connections.drop_closed(&self.whose, closed);
        } else {
            let older = self.older.clone();
            let older = older.filter(|older| deleted.iter().all(|row| row.id != older.id));
            let removing = Removing {
                state: Arc::clone(&self.state),
                tenant: self.tenant.clone(),
                pages: Arc::clone(&self.under_way.pages),
                connections: Arc::clone(&self.connections),
                whose: self.whose.clone(),
                of_user: Arc::clone(&self.of_user),
                older: older.map(|row| self.about(&row.id, row.account.as_deref())),
                id: about.connection,
                closed,
            };
            // Without the place, so that the user can sign in meanwhile.
            tokio::spawn(scoped(Scope::current(), removing.run()));
        }
        let older = match deleted.is_empty() && !may_be_gone {
            true => self.older_now(),
            false => Older::Gone,
        };
        self.end(login, NotKept::NotStored, older).await
    }

    /// `login` is not kept: ask the tool to end it, and say so.
    async fn end(&self, login: &NewLogin, why: NotKept, older: Older) -> Response {
        let left = self
            .end_login(&login.credential, Some(&login.access.token))
            .await;
        self.not_kept(why, left, older)
    }

    /// Ask the tool to end a login that is not kept, with the settings it was made with and only
    /// while they are in force. The place is held.
    async fn end_login(&self, login: &Credential, access: Option<&Secret>) -> Left {
        let place = self.connections.place_to_end(&self.whose).await;
        let why = if !self.state.leadership.serves_admitted() {
            "this node does not lead any more"
        } else if !self
            .connections
            .same_digest(&self.whose, &self.tool.settings)
        {
            "the settings of the tool changed, or the tenant is not served any more"
        } else if place.is_none() {
            "too many logins are being ended at the tool"
        } else {
            // The client logs what it is refused.
            return match self.tool.client.end_login(login, access).await {
                Ok(Ended::Login) => Left::Nothing,
                Ok(Ended::AccessToken | Ended::NotKnown) | Err(_) => Left::MayBeThere,
            };
        };
        let pages = &self.under_way.pages;
        let kind = format!("not ended\0{}\0{}", pages.tenant, self.tool.provider);
        if let Some(suppressed) = LOG.allow(&kind) {
            tracing::warn!(
                tenant = %pages.tenant, provider = %self.tool.provider, why, suppressed,
                "a user's new login at a tool is not kept, and the tool is not asked to end it"
            );
        }
        Left::MayBeThere
    }

    /// What the user is told of an older connection when nothing replaced it. The tool may have
    /// ended its login with the new one.
    fn older_now(&self) -> Older {
        match self.older {
            Some(_) => Older::MayNotWork,
            None => Older::None,
        }
    }

    fn not_kept(&self, why: NotKept, left: Left, older: Older) -> Response {
        let pages = &self.under_way.pages;
        let reason = why.code();
        let connection = &self.connection;
        match left {
            Left::Nothing => tracing::info!(
                tenant = %pages.tenant, provider = %self.tool.provider, %connection, reason,
                "a sign-in at a tool was not kept"
            ),
            // Nobody may be there to read the page.
            Left::MayBeThere => tracing::warn!(
                tenant = %pages.tenant, provider = %self.tool.provider, %connection, reason,
                "a sign-in at a tool was not kept, and the login may still be there"
            ),
        }
        pages::not_kept(pages, &self.tool, why, left, older)
    }

    fn log_not_stored(&self, what: &'static str, error: &AuditError) {
        tracing::error!(
            tenant = %self.under_way.pages.tenant, provider = %self.tool.provider, %error,
            "a user's new login at a tool {what}"
        );
    }

    fn about(&self, connection: &str, account: Option<&str>) -> About {
        About {
            provider: self.tool.provider.clone(),
            user: self.who.user.clone(),
            connection: connection.to_owned(),
            account: account.map(str::to_owned),
        }
    }

    async fn write(&self, event: Event, about: &About) -> Result<Uuid, Unwritten> {
        let records = &self.under_way.pages.shared.records;
        records.write(&self.state, &self.tenant, event, about).await
    }

    /// The connection `id` was replaced. Its account is known when it was the one that was read.
    async fn ended(&self, id: &str) {
        let older = self.older.as_ref().filter(|older| older.id == id);
        let account = older.and_then(|older| older.account.as_deref());
        // One that cannot be written is logged and counted. The connection is gone.
        let _ = self.write(Event::Replaced, &self.about(id, account)).await;
    }
}

/// The delete of a row of which the store does not say whether it is there. No call uses the
/// connection meanwhile: its entry is closed.
struct Removing {
    state: Arc<AppState>,
    tenant: TenantCtx,
    pages: Arc<Pages>,
    connections: Arc<Connections>,
    whose: Who,
    of_user: Arc<OfUser>,
    /// The connection that it replaced if it was stored, and that no record says has ended.
    older: Option<About>,
    id: String,
    closed: u64,
}

impl Removing {
    /// Try until the store has answered, this node leads no more, or the tenant is not served.
    async fn run(self) {
        let mut wait = DELETE_AGAIN.0;
        // Whether the row may have been there: a delete found it, or one failed after it may have.
        let mut was_there = false;
        loop {
            if self.is_over() {
                tracing::error!(
                    tenant = %self.pages.tenant, provider = %self.whose.provider,
                    connection = %self.id, older = self.older_id(),
                    "it is not known whether a user's login at a tool was stored, and this node \
                     cannot delete it any more"
                );
                return;
            }
            let id = self.id.clone();
            let delete = self.tenant.blocking(&self.state, move |_, t| {
                t.stores.leases.delete_connection(&id)
            });
            match delete.await {
                Ok(row) => {
                    was_there |= row.is_some();
                    break;
                }
                Err(error) => {
                    was_there |= matches!(error, AuditError::ConnectionsDeletedInPart { .. });
                    if let Some(suppressed) = LOG.allow(&format!("delete\0{}", self.pages.tenant)) {
                        tracing::warn!(
                            tenant = %self.pages.tenant, provider = %self.whose.provider,
                            connection = %self.id, %error, suppressed,
                            "a login that may have been stored could not be deleted; it is tried \
                             again"
                        );
                    }
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(DELETE_AGAIN.1);
        }
        // With another who closed or opened the entry since, that one has recorded what it replaced.
        if was_there || self.connections.is_closed_by(&self.whose, self.closed) {
            self.look_for_the_older().await;
        }
        self.connections.drop_closed(&self.whose, self.closed);
    }

    /// If the row had been stored it had replaced the older one. Write that this has ended, when
    /// the store says that it is gone. A look that fails is made again, with the waits of the
    /// delete.
    async fn look_for_the_older(&self) {
        let Some(older) = &self.older else {
            return;
        };
        let mut wait = DELETE_AGAIN.0;
        while let Err(error) = self.look_once(older).await {
            if let Some(suppressed) = LOG.allow(&format!("older\0{}", self.pages.tenant)) {
                tracing::warn!(
                    tenant = %self.pages.tenant, provider = %self.whose.provider,
                    older = %older.connection, %error, suppressed,
                    "it cannot be read whether a sign-in replaced a user's older connection; it is \
                     tried again"
                );
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(DELETE_AGAIN.1);
            if self.is_over() {
                tracing::error!(
                    tenant = %self.pages.tenant, provider = %self.whose.provider,
                    connection = %self.id, older = self.older_id(),
                    "it is not known whether a sign-in replaced a user's older connection, and \
                     there is no record that it ended"
                );
                return;
            }
        }
    }

    async fn look_once(&self, older: &About) -> Result<(), AuditError> {
        let _turn = self.of_user.turn().await;
        let id = older.connection.clone();
        let read = self.tenant.blocking(&self.state, move |_, t| {
            t.stores.leases.connection_by_id(&id)
        });
        // Whoever deleted it since has the record.
        if read.await?.is_none() && self.of_user.went(&older.connection) {
            let records = &self.pages.shared.records;
            let _ = records
                .write(&self.state, &self.tenant, Event::Replaced, older)
                .await;
        }
        Ok(())
    }

    /// The tenant is not served any more by the state that this began in, or this node leads no
    /// more.
    fn is_over(&self) -> bool {
        self.connections.is_shut_down() || !self.state.leadership.serves_admitted()
    }

    /// For the log: the connection of which it is not known whether it was replaced.
    fn older_id(&self) -> Option<&str> {
        self.older.as_ref().map(|older| &*older.connection)
    }
}

#[cfg(test)]
#[path = "flow_tests.rs"]
mod tests;
