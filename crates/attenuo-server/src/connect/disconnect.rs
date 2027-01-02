//! `POST /connect/disconnect/{provider}`: a user ends a connection (ADR-0046 section 8, "Ending a
//! connection").
//!
//! The work is a task of its own ([`Disconnecting::run`]), so it goes to its end when the browser
//! goes away:
//!
//! 1. close the entry in memory and hold it closed until the work has ended, so that no call gets a
//!    token of the connection from now on;
//! 2. wait [`PLACE_WAIT`] for the place of the connection. When it does not come free the work goes
//!    on without it, and keeps its turn;
//! 3. find the row in the user's list, which takes every index key, and read its login by its id;
//!    look whether the tenant is still served by the state that this began in; close the entry again
//!    if a sign-in opened it; delete the row. Then look at the list again, and delete an older row
//!    that was beside it;
//! 4. write `connect.disconnected` for each, and answer. When no row went, the work ends here;
//! 5. with the place, close the entry of each row that went once more, because a sign-in that was at
//!    work until then may have opened it after its row was deleted. Ask the tool once to end each
//!    login, and then give the place back. So a new sign-in sends its code only after that.
//!
//! **What stays.** A row that was stored after the one that was found first: the user signed in
//! anew. The store's own order says which is newer, and no clock. When there is such a row, or that
//! cannot be known once the work has its turn, the tool is asked nothing, because one request can
//! end every login of the user there.
//!
//! **At most four** of one user and tool are at work at once ([`Connections::disconnect`]). One more
//! is refused at once.
//!
//! **When the tenant is not served any more**, or was and is served again, its entries in memory are
//! other ones, which this work cannot close. So nothing more is deleted, and the page does not say
//! that no agent can use the connection.
//!
//! **When the list cannot be read** nothing is deleted: nobody can tell which row is the user's. The
//! entry goes, and the row counts. **When the store fails after a row was found** the entry stays
//! closed, and the same is tried again without the place, so that the user can sign in meanwhile
//! ([`Disconnecting::again`]). That holds no place in `[limits] max_in_flight` either, and all
//! before it holds the one of the request ([`crate::place`]). A sign-in that is stored ends the tries. The record of a row follows
//! once it has gone.
//!
//! **When the store did not say whether a delete took a row**, a later look can see the row and it
//! can go after that: the delete was still being committed. So the row is not forgotten before it is
//! known that it has gone, also when a later disconnect goes on with it. Whoever first knows that it
//! has gone claims it ([`OfUser::went`]) and has the record.
//!
//! **The tool is not asked** with other settings than those of the login, and a login that does not
//! open cannot be sent. The page has been answered by the time the tool answers, so it always says
//! where the user can end the login, and what came of the request is in the log ([`outcome`]). For
//! each login that the tool is not asked to end there is a line with the id of its connection.

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{
    AuditError, ConnectionState, ConnectionUser, CredentialKind, DeletedConnection, UserConnection,
};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use futures_util::future::BoxFuture;
use tokio::sync::oneshot;
use tracing::Instrument as _;

use super::deletes::OfUser;
use super::flow::DELETE_AGAIN;
use super::pages::{self, Disconnected, Refusal};
use super::records::{About, Event};
use super::signed_in::LOG;
use super::{Pages, Tool};
use crate::cluster::{scoped, Scope};
use crate::state::AppState;
use crate::tenant::TenantCtx;
use crate::upstream_provider::{Credential, EndError, Ended, Secret};
use crate::user_connection::{ClosedToken, Connections, Kept, Place, Who};

/// How long a disconnect waits for the place of its connection before it answers without it.
pub(super) const PLACE_WAIT: Duration = Duration::from_secs(12);
/// How many rows one try deletes. There are two at most, unless a process stopped in the middle of
/// a sign-in several times.
const ROWS: usize = 16;

/// Tests: what happens at a delete.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum AtDelete {
    /// The row has gone, and the store seems not to have answered.
    AnswerIsLost,
    /// The row is there, and the store seems not to have answered.
    AnswerIsLostAndRowStays,
    /// Somebody else has deleted the row right before it.
    AnotherIsFirst,
    /// The answer comes two seconds after the row has gone.
    AnswerIsSlow,
    /// The tenant is not served any more right after it.
    TenantGoes,
    /// Right after it this is called, by which the node loses its lead.
    LeadGoes(fn(&AppState)),
}

#[cfg(test)]
thread_local! {
    /// Tests: for the next row that this thread's disconnects delete.
    pub(crate) static AT_DELETE: std::cell::Cell<Option<AtDelete>> =
        const { std::cell::Cell::new(None) };
}

/// End the connection of `user` at `tool`: the answer to the button.
pub(super) async fn disconnect(
    pages: &Arc<Pages>,
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    tool: Arc<Tool>,
    user: ConnectionUser,
) -> Response {
    let whose = Who {
        provider: tool.provider.clone(),
        issuer: user.issuer().to_owned(),
        user_key: user.key().to_owned(),
    };
    let connections = Arc::clone(pages.place.connections());
    let Some(closing) = connections.disconnect(&whose) else {
        return super::refused(pages, Refusal::DisconnectUnderWay);
    };
    let work = Disconnecting {
        state: Arc::clone(state),
        tenant: tenant.clone(),
        pages: Arc::clone(pages),
        tool,
        of_user: pages.shared.deletes.of(&pages.tenant, &user),
        user,
        held: Held {
            connections,
            whose,
            number: closing.number,
            by_operator: false,
        },
        tokens: closing.token.into_iter().collect(),
        first: None,
        unsure: None,
        gone: Vec::new(),
    };
    let (answer, answered) = oneshot::channel();
    // What is tried again holds nothing of the request: that can go on for as long as the store
    // fails, and would leave other requests without a place.
    let first = crate::place::along(work.run(answer));
    let work = async move {
        let again = first.await;
        if let Some((work, gone)) = again {
            work.run_again(gone).await;
        }
    };
    tokio::spawn(scoped(Scope::current(), work).in_current_span());
    // It ends without an answer only when it breaks.
    let broken = |_| StatusCode::INTERNAL_SERVER_ERROR.into_response();
    answered.await.unwrap_or_else(broken)
}

/// The entry that a disconnect, or an operator's delete, closed and holds closed. That ends with
/// this.
pub(super) struct Held {
    pub(super) connections: Arc<Connections>,
    pub(super) whose: Who,
    pub(super) number: u64,
    pub(super) by_operator: bool,
}

impl Drop for Held {
    fn drop(&mut self) {
        match self.by_operator {
            true => self.connections.deleted(&self.whose, self.number),
            false => self.connections.disconnected(&self.whose, self.number),
        }
    }
}

/// A connection of the user, as it was read before it is deleted.
pub(super) struct Row {
    pub(super) id: String,
    /// Its place in the order in which the store took the rows.
    position: i64,
    pub(super) login: Login,
    /// The name of the account at the tool, when it can be read.
    account: Option<String>,
}

/// What a row holds.
pub(super) enum Login {
    /// Nothing: the tool refused the login before.
    None,
    /// A login that does not open, or beside which nothing can be read.
    Unreadable,
    Is {
        credential: Credential,
        /// The digest of the settings that it was made with.
        settings: String,
    },
}

impl Row {
    pub(super) fn of(id: String, position: i64, read: Option<UserConnection>) -> Self {
        let mut account = None;
        let login = match read.map(|row| row.credential) {
            None => Login::Unreadable,
            Some(None) => Login::None,
            Some(Some(credential)) => match Kept::of(&credential) {
                None => Login::Unreadable,
                Some(kept) => {
                    account = kept.account;
                    let token = Secret::new(credential.token().to_owned());
                    let credential = match credential.kind() {
                        CredentialKind::RefreshToken => Credential::Refresh(token),
                        CredentialKind::AccessToken => Credential::Access(token),
                    };
                    Login::Is {
                        credential,
                        settings: kept.settings,
                    }
                }
            },
        };
        Self {
            id,
            position,
            login,
            account,
        }
    }

    /// One that was deleted before it could be read.
    pub(super) fn not_read(id: String, state: ConnectionState) -> Self {
        Self {
            id,
            position: 0,
            login: match state {
                ConnectionState::Connected => Login::Unreadable,
                ConnectionState::SignInNeeded => Login::None,
            },
            account: None,
        }
    }
}

/// A connection at a tool, for whoever deletes it: a disconnect, or an operator who deletes all of
/// the user's ([`super::deletion`]).
pub(super) struct AtTool<'a> {
    pub(super) state: &'a Arc<AppState>,
    pub(super) tenant: &'a TenantCtx,
    pub(super) pages: &'a Pages,
    pub(super) tool: &'a Tool,
    pub(super) user: &'a ConnectionUser,
    pub(super) held: &'a Held,
    /// For the log: `user` or `operator`.
    pub(super) by: &'static str,
}

/// A disconnect.
struct Disconnecting {
    state: Arc<AppState>,
    tenant: TenantCtx,
    pages: Arc<Pages>,
    tool: Arc<Tool>,
    user: ConnectionUser,
    /// What others know who delete connections of the user.
    of_user: Arc<OfUser>,
    held: Held,
    /// The access tokens of the entries that this closed.
    tokens: Vec<ClosedToken>,
    /// The position of the row that was found first. A row with a higher one stays.
    first: Option<i64>,
    /// A row of which the store did not say whether it was deleted. It is here until it is known
    /// that it has gone.
    unsure: Option<Row>,
    /// The rows that were deleted and that have no record yet.
    gone: Vec<Row>,
}

/// What a try to delete left, when the store had no fault.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    Nothing,
    /// A row of a newer sign-in.
    Newer,
    /// The tenant is not served any more by the state that this began in. Rows may be there.
    NotServed,
}

const NEWER: &str = "the user has a newer connection there";

impl Disconnecting {
    /// The first run, to the end of its last request to the tool. When the delete has to be tried
    /// again, this work and the rows that went and that the tool was not asked about, for
    /// [`Self::run_again`].
    async fn run(mut self, answer: oneshot::Sender<Response>) -> Option<(Self, Vec<Row>)> {
        let mut turn = self.turn();
        let place = tokio::time::timeout(PLACE_WAIT, &mut turn).await.ok();
        let had_place = place.is_some();

        let deleted = self.delete().await;
        let is_asked = match deleted {
            Ok(Left::Newer) => Some(false),
            _ => had_place.then_some(true),
        };
        let mut done = self.record(is_asked).await;
        // Nobody waits for it when the browser has gone.
        let _ = answer.send(self.page(&deleted, &done, had_place));
        if let Ok(Left::Newer) = deleted {
            self.at().log_not_asked(&done, NEWER);
            return None;
        }

        if let Err(error) = deleted {
            self.log_fault(&error);
            if self.first.is_some() {
                if had_place {
                    let done = std::mem::take(&mut done);
                    self.at().end_at_tool(done, &self.tokens).await;
                }
                return Some((self, done));
            }
        }
        // No row went here, so there is no login to end and no entry to close once more. It does not
        // wait for a turn in which there is nothing to do.
        if done.is_empty() {
            return None;
        }
        let _place = match place {
            Some(place) => place,
            None => turn.await,
        };
        self.end(done, had_place).await;
        None
    }

    /// Try the delete again, and then do what is left to do. `done`: the rows that went before, which
    /// the tool was not asked about. It takes another turn, so that the user can sign in meanwhile.
    async fn run_again(mut self, mut done: Vec<Row>) {
        let is_newer = self.again().await == Some(Left::Newer);
        done.extend(self.record(is_newer.then_some(false)).await);
        if is_newer {
            return self.at().log_not_asked(&done, NEWER);
        }
        let _place = self.turn().await;
        self.end(done, false).await;
    }

    /// The last step, with the place: nobody else is at work on the connection now. `had_place`:
    /// this had it since before the delete.
    async fn end(&mut self, done: Vec<Row>, had_place: bool) {
        for row in &done {
            self.close_for(&row.id);
        }
        if had_place || self.at().has_no_newer_row(&done).await {
            self.at().end_at_tool(done, &self.tokens).await;
        }
    }

    fn at(&self) -> AtTool<'_> {
        AtTool {
            state: &self.state,
            tenant: &self.tenant,
            pages: &self.pages,
            tool: &self.tool,
            user: &self.user,
            held: &self.held,
            by: "user",
        }
    }

    fn turn(&self) -> BoxFuture<'static, Place> {
        let connections = Arc::clone(&self.held.connections);
        let whose = self.held.whose.clone();
        Box::pin(async move { connections.place(&whose).await })
    }

    /// Close the entry again if a sign-in opened it for the connection `id`.
    fn close_for(&mut self, id: &str) {
        let held = &self.held;
        let token = held.connections.close_for(&held.whose, held.number, id);
        self.tokens.extend(token);
    }

    /// `row` has gone. It gets its record here, unless somebody else has it. The turn at the store is
    /// held.
    fn went(&mut self, row: Row) {
        if self.of_user.went(&row.id) {
            self.gone.push(row);
        }
    }

    /// Delete the user's connections at the tool, the newest first, until the list has none or a
    /// newer one than the first, or the tenant is not served any more. Those that went are in
    /// `self.gone`.
    ///
    /// # Errors
    ///
    /// The fault of the store. With `self.first` a row was found, and it or an older one may be
    /// there still.
    async fn delete(&mut self) -> Result<Left, AuditError> {
        let of_user = Arc::clone(&self.of_user);
        let _turn = of_user.turn().await;
        for _ in 0..ROWS {
            let found = self.at().find().await?;
            let is_there = |row: &Row| found.as_ref().is_some_and(|found| found.id == row.id);
            if let Some(row) = self.unsure.take_if(|row| !is_there(row)) {
                self.went(row);
            }
            let Some(row) = found else {
                return Ok(Left::Nothing);
            };
            if self.is_newer(&row) {
                return Ok(Left::Newer);
            }
            // The entries that count now are not those that this can close.
            if self.held.connections.is_shut_down() {
                return Ok(Left::NotServed);
            }
            self.first.get_or_insert(row.position);
            // A sign-in that had the place may have opened it.
            self.close_for(&row.id);
            match self.delete_row(&row.id).await {
                Ok(Some(_)) => {
                    self.unsure = None;
                    self.went(row);
                }
                // An earlier delete of this one took it. If not, somebody else ended it, and has the
                // record.
                Ok(None) => {
                    if self.unsure.take().is_some() {
                        self.went(row);
                    }
                }
                Err(error) => {
                    if matches!(error, AuditError::ConnectionsDeletedInPart { .. }) {
                        self.unsure = Some(row);
                    }
                    return Err(error);
                }
            }
        }
        let error = "a user has more connections at one tool than one try deletes";
        Err(AuditError::Storage(error.into()))
    }

    async fn delete_row(&self, id: &str) -> Result<Option<DeletedConnection>, AuditError> {
        let delete = || {
            let id = id.to_owned();
            self.tenant.blocking(&self.state, move |_, t| {
                t.stores.leases.delete_connection(&id)
            })
        };
        #[cfg(test)]
        {
            let lost = || AuditError::ConnectionsDeletedInPart {
                deleted: Vec::new(),
                left: None,
                error: Box::new(AuditError::Storage("the answer is lost".into())),
            };
            match AT_DELETE.take() {
                None => {}
                Some(AtDelete::AnswerIsLost) => {
                    delete().await.unwrap();
                    return Err(lost());
                }
                Some(AtDelete::AnswerIsLostAndRowStays) => return Err(lost()),
                Some(AtDelete::AnotherIsFirst) => drop(delete().await.unwrap()),
                Some(AtDelete::AnswerIsSlow) => {
                    let deleted = delete().await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    return deleted;
                }
                Some(AtDelete::LeadGoes(goes)) => {
                    let deleted = delete().await;
                    goes(&self.state);
                    return deleted;
                }
                Some(AtDelete::TenantGoes) => {
                    let deleted = delete().await;
                    self.held.connections.shut_down();
                    return deleted;
                }
            }
        }
        delete().await
    }

    /// Was `row` stored after the one that was found first?
    fn is_newer(&self, row: &Row) -> bool {
        self.first.is_some_and(|first| row.position > first)
    }

    /// Try the delete again until the store has answered, this node leads no more, the tenant is not
    /// served any more, a sign-in was stored, or a later disconnect goes on with it. In the last two
    /// cases it goes on only to learn of a row that this may have deleted. It holds no place. What
    /// the store said, if it did.
    async fn again(&mut self) -> Option<Left> {
        let held = &self.held;
        held.connections.tries_again(&held.whose, held.number);
        let mut wait = DELETE_AGAIN.0;
        let why = loop {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(DELETE_AGAIN.1);
            if self.held.connections.is_shut_down() {
                break "the tenant is not served any more";
            }
            if !self.state.leadership.serves_admitted() {
                break "this node does not lead any more";
            }
            let held = &self.held;
            let tried = match held.connections.still_tries(&held.whose, held.number) {
                true => self.delete().await.map(Some),
                false => self.settle().await.map(|()| None),
            };
            match tried {
                Ok(Some(Left::NotServed)) => break "the tenant is not served any more",
                // The row is there still, and may go yet.
                Ok(None) if self.unsure.is_some() => {}
                Ok(left) => return left,
                Err(error) => self.log_fault(&error),
            }
        };
        tracing::error!(
            tenant = %self.pages.tenant, provider = %self.tool.provider, why,
            not_known = self.unsure.as_ref().map(|row| &*row.id),
            "a user disconnected a tool, and the connection may still be stored"
        );
        None
    }

    /// Nothing is left to delete here. A row that this may have deleted, without an answer of the
    /// store, has its record all the same once it has gone. It stays in `self.unsure` while it is
    /// there.
    async fn settle(&mut self) -> Result<(), AuditError> {
        let Some(row) = &self.unsure else {
            return Ok(());
        };
        let of_user = Arc::clone(&self.of_user);
        let _turn = of_user.turn().await;
        let id = row.id.clone();
        let read = self.tenant.blocking(&self.state, move |_, t| {
            t.stores.leases.connection_by_id(&id)
        });
        if read.await?.is_none() {
            if let Some(row) = self.unsure.take() {
                self.went(row);
            }
        }
        Ok(())
    }

    fn log_fault(&self, error: &AuditError) {
        if let Some(suppressed) = LOG.allow(&format!("disconnect\0{}", self.pages.tenant)) {
            tracing::error!(
                tenant = %self.pages.tenant, provider = %self.tool.provider, %error, suppressed,
                "a user's connection cannot be read or deleted now"
            );
        }
    }

    /// Write the record of each row that went. `is_asked`: whether the tool is asked to end what can
    /// be ended, `None` when that is not known yet.
    async fn record(&mut self, is_asked: Option<bool>) -> Vec<Row> {
        let gone = std::mem::take(&mut self.gone);
        for row in &gone {
            let tool_is_asked = match (&row.login, self.at().why_not(row)) {
                (Login::Is { .. }, None) => is_asked,
                _ => Some(false),
            };
            let about = About {
                provider: self.tool.provider.clone(),
                user: self.user.clone(),
                connection: row.id.clone(),
                account: row.account.clone(),
            };
            let records = &self.pages.shared.records;
            let event = Event::Disconnected { tool_is_asked };
            // One that cannot be written is logged and counted. The connection is gone.
            let _ = records
                .write(&self.state, &self.tenant, event, &about)
                .await;
        }
        gone
    }

    fn page(&self, deleted: &Result<Left, AuditError>, done: &[Row], has_place: bool) -> Response {
        let is_asked = |row: &Row| {
            has_place && matches!(row.login, Login::Is { .. }) && self.at().why_not(row).is_none()
        };
        let what = match deleted {
            // The list shows what is there now.
            Ok(Left::Newer) => return super::see(&format!("{}/connect", self.pages.start)),
            Ok(Left::NotServed) => return super::refused(&self.pages, Refusal::NotDisconnected),
            // An entry that is not this one's to close may be open by now.
            _ if self.held.connections.is_shut_down() => {
                return super::refused(&self.pages, Refusal::NotDisconnected)
            }
            Err(_) if self.first.is_none() || !self.state.leadership.serves_admitted() => {
                return super::refused(&self.pages, Refusal::NotDisconnected)
            }
            Err(_) => Disconnected::MayBeStored,
            Ok(Left::Nothing) if self.first.is_none() => Disconnected::NotThere,
            Ok(Left::Nothing) if done.iter().any(is_asked) => Disconnected::ToolIsAsked,
            Ok(Left::Nothing)
                if !done.is_empty() && done.iter().all(|r| matches!(r.login, Login::None)) =>
            {
                Disconnected::NoLogin
            }
            Ok(Left::Nothing) => Disconnected::LoginMayBeThere,
        };
        pages::disconnected(&self.pages, &self.tool, what)
    }
}

impl AtTool<'_> {
    /// The user's newest row at the tool.
    async fn find(&self) -> Result<Option<Row>, AuditError> {
        let (user, provider) = (self.user.clone(), self.tool.provider.clone());
        let find = self.tenant.blocking(self.state, move |_, t| {
            let store = &t.stores.leases;
            let own = store.connections_of_user(&user)?;
            let row = own.into_iter().find(|c| c.provider == provider);
            Ok(row.map(|row| {
                // One that does not open is deleted all the same.
                let read = store.connection_by_id(&row.at.id).ok().flatten();
                Row::of(row.at.id, row.position, read)
            }))
        });
        find.await
    }

    /// Why the tool is not asked to end the login of `row`.
    pub(super) fn why_not(&self, row: &Row) -> Option<&'static str> {
        let whose = &self.held.whose;
        let settings = &self.tool.settings;
        match &row.login {
            Login::None => Some("there is no login any more"),
            Login::Unreadable => Some("the login cannot be read"),
            Login::Is { settings: made, .. }
                if settings.digest_for(&whose.issuer) != Some(made.as_str())
                    || !self.held.connections.same_digest(whose, settings) =>
            {
                Some("the settings of the tool changed, or the tenant is not served any more")
            }
            Login::Is { .. } if !self.state.leadership.serves_admitted() => {
                Some("this node does not lead any more")
            }
            Login::Is { .. } if !self.tool.client.can_end() => Some("the entry has no revoke_url"),
            Login::Is { .. } => None,
        }
    }

    /// Whether the user has no newer login at the tool, for a disconnect that did not have the
    /// place all the time. The place is held now. What is there now came after the delete, or could
    /// not be deleted.
    pub(super) async fn has_no_newer_row(&self, done: &[Row]) -> bool {
        if done.is_empty() {
            return false;
        }
        let why = match self.find().await {
            Ok(None) => return true,
            Ok(Some(_)) => "the user has another connection there",
            Err(_) => "it cannot be read whether the user has another connection there",
        };
        self.log_not_asked(done, why);
        false
    }

    /// One line for each login of `rows`: it may still be at the tool. A user has to sign in there
    /// for each, so nobody makes many of them.
    fn log_not_asked<'a>(&self, rows: impl IntoIterator<Item = &'a Row>, why: &'static str) {
        for row in rows {
            if matches!(row.login, Login::None) {
                continue;
            }
            tracing::warn!(
                tenant = %self.pages.tenant, provider = %self.tool.provider,
                connection = %row.id, by = self.by, why,
                "a user's connection was deleted, and the tool is not asked to end the login"
            );
        }
    }

    /// Ask the tool once to end the login of each of `rows`. The place is held, and the user has no
    /// newer login there.
    /// `tokens` are the access tokens of the entries that were closed.
    pub(super) async fn end_at_tool(&self, rows: Vec<Row>, tokens: &[ClosedToken]) {
        for row in rows {
            let connections = &self.held.connections;
            let place = match self.why_not(&row) {
                None => connections.place_to_end(&self.held.whose).await,
                Some(_) => None,
            };
            // Right before the request: the settings may have changed since the record.
            let why = self.why_not(&row);
            let credential = match (&row.login, why, &place) {
                (Login::Is { credential, .. }, None, Some(_)) => credential,
                (_, why, _) => {
                    let why = why.unwrap_or("too many logins are being ended at the tool");
                    self.log_not_asked([&row], why);
                    continue;
                }
            };
            let now = connections.now();
            let mut tokens = tokens.iter();
            let access = tokens.find(|t| t.id == row.id && !t.has_ended(now));
            let access = access.map(|t| &t.token);
            // The client logs what it is refused.
            let outcome = outcome(self.tool.client.end_login(credential, access).await);
            tracing::info!(
                tenant = %self.pages.tenant, provider = %self.tool.provider,
                connection = %row.id, by = self.by, outcome,
                "a tool was asked to end the login of a connection that was deleted"
            );
        }
    }
}

/// What came of the request to end a login, as the log has it. Only after `ended` the login is
/// known to be over. After `not_known` and `refreshed_and_not_ended` the token that was stored may
/// be used up, so nobody here could ask again.
fn outcome(ended: Result<Ended, EndError>) -> &'static str {
    match ended {
        Ok(Ended::Login) => "ended",
        Ok(Ended::AccessToken) => "access_token_ended",
        Ok(Ended::NotKnown) => "refused_by_tool",
        Err(EndError::NoAddress) => "no_revoke_url",
        Err(EndError::Failed(e)) if e.may_have_been_used() => "not_known",
        Err(EndError::Failed(_)) => "not_ended",
        Err(EndError::AfterRefresh(_)) => "refreshed_and_not_ended",
    }
}
