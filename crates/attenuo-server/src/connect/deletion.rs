//! `POST /admin/connections/delete`: an operator deletes all connections of one user (ADR-0046
//! section 8, "Ending a connection"), who is named by issuer and user key. It is the last step when
//! a person leaves: by then the company's provider signs the user in no more, and the user's runs
//! are revoked.
//!
//! The work is a task of its own ([`Deleting::run`]), so it goes to its end when the caller goes
//! away:
//!
//! 1. wait for the sign-ins on the page that come back now, since each can make a session;
//! 2. end the user's page sessions, and the flows at the tools with them;
//! 3. wait for the callbacks that have a login of the user to store and had looked at the session
//!    before. From here on nothing that was under way can store a connection;
//! 4. close the user's entries in memory, so that no call gets a token of a connection, and wait for
//!    the place of each as a disconnect does ([`PLACE_WAIT`]). It goes on without one that does not
//!    come free, and keeps its turn;
//! 5. read the logins, delete the rows, write `admin.connections.delete`, and answer;
//! 6. ask each tool once to end each login, by the rules of a disconnect ([`AtTool`]).
//!
//! **What a sign-in later than that does.** A callback that begins after the first step is of a
//! user whom the provider still signs in, or who had a code of the provider from before. Its
//! connection goes when it is stored before the delete, and stays when it is stored after it.
//!
//! **When the store fails** nobody knows whether all rows have gone. The answer is an error, the
//! entries stay closed, and the delete is tried again without the places ([`Work::again`]), and
//! without the one of its request in `[limits] max_in_flight`, which all else holds. It
//! stops for a later delete of an operator, when that is tried again too or the store has answered
//! it. The connections of which nobody knows whether they went are with the user ([`deletes`]), and
//! the next delete that the store answers has them. A disconnect of the user goes on beside it.
//!
//! **When the tenant is not served any more**, or was and is served again, its entries and page
//! sessions are other ones, which this cannot end. So nothing more is deleted, and the answer is an
//! error.
//!
//! **When a key is out** the rows of which it cannot be told whose they are
//! stay, and it is not tried again: the answer says so, and the same call can be sent once more.
//!
//! No line of the log and no answer has a token. The lines name connections and no user.

use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_audit::{
    AuditError, ConnectionUser, DeletedConnection, ListedUser, TenantScoped, UserConnectionsIn,
};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use futures_util::future::{join_all, BoxFuture};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tracing::Instrument as _;

use super::deletes::{self, Unsure};
use super::disconnect::{AtTool, Held, Row, PLACE_WAIT};
use super::flow::DELETE_AGAIN;
use super::signed_in::LOG;
use super::Pages;
use crate::cluster::{scoped, Scope};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::place::along_with;
use crate::routes::admin::reason_or;
use crate::routes::extract::Body;
use crate::routes::{audit_taken_action, REASON_ADMIN_ACTION, REASON_ADMIN_ACTION_UNFINISHED};
use crate::state::AppState;
use crate::tenant::TenantCtx;
use crate::user_connection::{ClosedToken, Connections, Place, Who};

/// The tool of the record.
pub(crate) const TOOL: &str = "admin.connections.delete";

/// How many connections the list of all is asked for at once.
#[cfg(not(test))]
const PAGE: usize = attenuo_audit::MAX_CONNECTIONS_LISTED;
#[cfg(test)]
const PAGE: usize = 1;

/// Tests: what happens at a delete.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum AtDeletion {
    /// The connections have gone, and the store seems not to have answered.
    AnswerIsLost,
    /// They are there, and the store seems not to have answered.
    AnswerIsLostAndRowsStay,
    /// The answer comes two seconds after the rows have gone.
    AnswerIsSlow,
    /// The tenant is not served any more right after it.
    TenantGoes,
}

#[cfg(test)]
thread_local! {
    /// Tests: for the next delete of this thread's calls.
    pub(crate) static AT_DELETION: std::cell::Cell<Option<AtDeletion>> =
        const { std::cell::Cell::new(None) };
}

/// Body of `POST /admin/connections/delete`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteBody {
    /// The `issuer` of the user's `[[idps]]` entry.
    issuer: String,
    /// The value of the claim that names the user there (`user_key_claim`, `sub` by default).
    user_key: String,
    /// Why, for the audit record. Default `deleted by <operator>`.
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /admin/connections/delete` with `{"issuer": "...", "user_key": "...", "reason": "..."}`:
/// delete every connection of the user to a tool, and end the user's sessions on the connect pages
/// (see the module). Answers `{issuer, issuer_in_force, user_key, page_sessions_ended, deleted, connections, reason,
/// audit_id}`, where each of `connections` is `{id, provider, tool_is_asked}`. A user without a
/// connection is no error. `issuer_in_force` is `false` when no entry of the settings signs the
/// users of the issuer in: the rows of such users can still be there, and a wrong issuer looks the
/// same.
///
/// The delete stands when its record cannot be written: `audit_id` is `null` then, and the record is
/// in the server's log and counted.
///
/// # Errors
///
/// 404 `not_found` without `[connect]`; 400 `invalid_request` for a body that is not the expected
/// JSON, names nobody who can have a connection, or has a `reason` against the rules of a
/// revocation's; 503 `encryption_key_unavailable`, or 410
/// `encryption_key_withdrawn`, when a key is out and it cannot be told of every connection whether it
/// is the user's; 500 or 503 when the store fails; 503 `tenant_changed` when the tenant is not served
/// any more by the state that this began in. After such an error the member `connections` of
/// the body says how many were `deleted`, which have `gone`, and how many are `left` of which it is
/// not known whose they are.
pub(crate) async fn delete_connections(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let Some(pages) = tenant.connect.clone() else {
        return Err(ApiError::not_found(
            "the connect pages are not configured ([connect]), so no user has a connection",
        ));
    };
    let body: DeleteBody = crate::routes::parse_json(&body)?;
    let user = ConnectionUser::new(body.issuer, body.user_key).map_err(|_| {
        ApiError::bad_request(
            "invalid_request",
            "`issuer` and `user_key` must name one user: neither may be empty, too long or hold a \
             control character",
        )
    })?;
    let reason = reason_or(body.reason, "deleted", &who)?;
    let work = Deleting {
        connections: Arc::clone(pages.place.connections()),
        of_user: pages.shared.deletes.of(&pages.tenant, &user),
        state,
        tenant,
        pages,
        who,
        user,
        reason,
        sessions: 0,
    };
    let (answer, answered) = oneshot::channel();
    let work = work.run(answer, crate::place::current());
    tokio::spawn(scoped(Scope::current(), work).in_current_span());
    // It ends without an answer only when it breaks.
    let broken = |_| {
        Err(ApiError::internal(
            "the delete of a user's connections broke",
        ))
    };
    answered.await.unwrap_or_else(broken)
}

/// A connection of the user, as it was read before it was deleted, and its provider.
type OfUser = (String, Row);

/// Why it is not known that all connections have gone.
enum Fault {
    /// The store failed, or a key is out.
    Store(AuditError),
    /// The state of the tenant that this began in is not served any more, or this node leads no more
    /// in the term that this began in. The entries and the page sessions of the state that is served
    /// now, if there is one, are other ones.
    NotServed,
}

/// What became of a try to delete.
struct Tried {
    /// The connections that went.
    gone: Vec<OfUser>,
    /// Why others may be there.
    fault: Option<Fault>,
}

/// An operator's delete: what it is about.
struct Deleting {
    state: Arc<AppState>,
    tenant: TenantCtx,
    pages: Arc<Pages>,
    connections: Arc<Connections>,
    /// What others know who delete connections of the user.
    of_user: Arc<deletes::OfUser>,
    who: AdminIdentity,
    user: ConnectionUser,
    reason: String,
    /// How many page sessions ended.
    sessions: usize,
}

/// Its work at the store.
struct Work<'a> {
    of: &'a Deleting,
    /// The entries that it holds closed, by the provider. Each goes once nobody has it any more:
    /// this, and what asks the tool ([`Ending`]).
    held: BTreeMap<String, Arc<Held>>,
    /// The connections that were read and are not known to have gone.
    read: Vec<OfUser>,
    /// The access tokens of the entries that this closed.
    tokens: Vec<ClosedToken>,
}

/// The logins at one tool, to be ended.
struct Ending {
    provider: String,
    rows: Vec<Row>,
    tokens: Vec<ClosedToken>,
    held: Arc<Held>,
    /// The place, when it was there at the delete.
    place: Option<Place>,
    /// Else the turn for it.
    turn: Option<Turn>,
}

type Turn = BoxFuture<'static, Place>;
/// Where the answer goes.
type Answers = oneshot::Sender<Result<Json<Value>, ApiError>>;

impl Deleting {
    /// All of it. `place` is that of the request ([`crate::place`]): the first run holds it to the
    /// end of its last request to a tool. What is tried again does not, because it can go on for as
    /// long as the store fails.
    async fn run(mut self, answer: Answers, place: Option<Arc<crate::place::Place>>) {
        along_with(place.clone(), self.end_what_is_under_way()).await;
        let of = &self;
        let first = along_with(place.clone(), of.first(answer)).await;
        let Some((now, mut later, mut work)) = first else {
            return;
        };
        let go_on = async move {
            later.extend(work.again().await);
            let mut turns = work.turns();
            let ends = work.ends(later, &mut BTreeMap::new(), &mut turns);
            drop((work, turns));
            of.end_at_tools(ends).await;
        };
        tokio::join!(along_with(place, of.end_at_tools(now)), go_on);
    }

    /// Delete, answer and have the tools asked. When the delete has to be tried again: the logins
    /// that are to be ended now, the connections that went besides, and the work at the store.
    async fn first(&self, answer: Answers) -> Option<(Vec<Ending>, Vec<OfUser>, Work<'_>)> {
        let of = self;
        let mut work = Work::of(of);
        let mut turns = work.turns();
        let mut waits = Vec::new();
        for (provider, turn) in &mut turns {
            let turn = tokio::time::timeout(PLACE_WAIT, turn);
            waits.push(async move { Some((provider.clone(), turn.await.ok()?)) });
        }
        let places = join_all(waits).await.into_iter().flatten();
        let mut places: BTreeMap<String, Place> = places.collect();
        turns.retain(|provider, _| !places.contains_key(provider));

        let Tried { gone, mut fault } = {
            let _turn = self.of_user.turn().await;
            work.delete().await
        };
        if fault.is_none() && self.connections.is_shut_down() {
            fault = Some(Fault::NotServed);
        }
        let shown = work.shown(&gone, |provider| places.contains_key(provider));
        let audit_id = self.record(&shown, fault.is_none()).await;
        let goes_on = matches!(&fault, Some(Fault::Store(error)) if !is_of_a_key(error));
        // Nobody waits for it when the caller has gone.
        let _ = answer.send(self.answer(shown, fault, audit_id));

        if !goes_on {
            let ends = work.ends(gone, &mut places, &mut turns);
            // The entries, places and turns of the other tools go now.
            drop((work, places, turns));
            self.end_at_tools(ends).await;
            return None;
        }
        // The logins whose place is held are ended now, beside the next tries. The others wait for
        // another turn, so that the user's calls and sign-ins do not wait for the store.
        let (now, later): (Vec<OfUser>, _) = gone
            .into_iter()
            .partition(|(at, _)| places.contains_key(at));
        let now = work.ends(now, &mut places, &mut turns);
        Some((now, later, work))
    }

    /// Steps 1 to 3 (see the module).
    async fn end_what_is_under_way(&mut self) {
        let shared = &self.pages.shared;
        shared.callbacks.sign_ins_end(&self.pages.tenant).await;
        self.sessions = shared.sessions.end_all_of(&self.pages.place, &self.user);
        let stores = shared.callbacks.stores_end(&self.pages.tenant, &self.user);
        stores.await;
    }

    async fn delete_rows(&self) -> Result<Vec<DeletedConnection>, AuditError> {
        let delete = || {
            let user = self.user.clone();
            self.tenant.blocking(&self.state, move |_, t| {
                t.stores.leases.delete_user_connections(&user)
            })
        };
        #[cfg(test)]
        if let Some(what) = AT_DELETION.take() {
            let deleted = match what {
                AtDeletion::AnswerIsLostAndRowsStay => Vec::new(),
                _ => delete().await.unwrap(),
            };
            if matches!(what, AtDeletion::AnswerIsSlow) {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                return Ok(deleted);
            }
            if matches!(what, AtDeletion::TenantGoes) {
                self.connections.shut_down();
                return Ok(deleted);
            }
            return Err(AuditError::ConnectionsDeletedInPart {
                deleted: Vec::new(),
                left: None,
                error: Box::new(AuditError::Storage("the answer is lost".into())),
            });
        }
        delete().await
    }

    fn at(&self, provider: &str) -> Who {
        Who {
            provider: provider.to_owned(),
            issuer: self.user.issuer().to_owned(),
            user_key: self.user.key().to_owned(),
        }
    }

    /// The connection at `provider`, when a tool of that name is in force and used.
    fn at_tool<'a>(&'a self, provider: &str, held: &'a Held) -> Option<AtTool<'a>> {
        Some(AtTool {
            state: &self.state,
            tenant: &self.tenant,
            pages: &self.pages,
            tool: self.pages.tool(provider)?,
            user: &self.user,
            held,
            by: "operator",
        })
    }

    /// Write the record of the connections `shown`, which have gone. One that cannot be written is
    /// logged and counted: they are gone.
    async fn record(&self, shown: &[Value], finished: bool) -> Option<uuid::Uuid> {
        let arguments = json!({
            "issuer": self.user.issuer(),
            "user_key": self.user.key(),
            "reason": self.reason,
            "page_sessions_ended": self.sessions,
            "connections": shown,
            "finished": finished,
        });
        let reason = match finished {
            true => REASON_ADMIN_ACTION,
            false => REASON_ADMIN_ACTION_UNFINISHED,
        };
        let who = self.who.clone();
        let now = self.state.now();
        let write = self.tenant.blocking(&self.state, move |s, t| {
            let slack = crate::routes::Slack::No;
            let audit = &t.stores.audit;
            audit_taken_action(s, audit, &who, TOOL, reason, vec![], arguments, now, slack)
        });
        let id = write.await;
        let text = |c: &Value, key: &str| c[key].as_str().unwrap_or_default().to_owned();
        let connections: Vec<(String, String)> = shown
            .iter()
            .map(|c| (text(c, "provider"), text(c, "id")))
            .collect();
        tracing::warn!(
            tenant = %self.pages.tenant, operator = %self.who.name, record = ?id, finished,
            page_sessions_ended = self.sessions, ?connections,
            "an operator deleted a user's connections"
        );
        id
    }

    fn answer(
        &self,
        shown: Vec<Value>,
        fault: Option<Fault>,
        audit_id: Option<uuid::Uuid>,
    ) -> Result<Json<Value>, ApiError> {
        let deleted = shown.len();
        let Some(fault) = fault else {
            return Ok(Json(json!({
                "issuer": self.user.issuer(),
                "issuer_in_force": self.pages.signs_in(self.user.issuer()),
                "user_key": self.user.key(),
                "page_sessions_ended": self.sessions,
                "deleted": deleted,
                "connections": shown,
                "reason": self.reason,
                "audit_id": audit_id,
            })));
        };
        let mut left = None;
        let answer = match fault {
            Fault::NotServed => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                NOT_SERVED_DETAIL,
            )
            .with_code("tenant_changed"),
            Fault::Store(error) => {
                self.log_fault(&error);
                if let AuditError::ConnectionsDeletedInPart { left: n, .. } = &error {
                    left = *n;
                }
                let detail = match is_of_a_key(&error) {
                    true => KEY_IS_OUT_DETAIL,
                    false => STORE_FAILED_DETAIL,
                };
                let mut answer = ApiError::from(error);
                answer.detail = detail.into();
                answer
            }
        };
        let connections = json!({
            "deleted": deleted, "left": left, "audit_id": audit_id, "gone": shown,
        });
        Err(answer.with_member("connections", connections))
    }

    /// Ask the tools to end the logins, each once its place is there, all at the same time. A login
    /// whose place was not held at the delete is ended only when the user has no newer one there.
    async fn end_at_tools(&self, ends: Vec<Ending>) {
        join_all(ends.into_iter().map(|end| self.end_at_a_tool(end))).await;
    }

    async fn end_at_a_tool(&self, end: Ending) {
        let Ending {
            provider,
            rows,
            mut tokens,
            held,
            place,
            turn,
        } = end;
        let had_place = place.is_some();
        let _place = match (place, turn) {
            (Some(place), _) => Some(place),
            (None, Some(turn)) => Some(turn.await),
            (None, None) => None,
        };
        // A sign-in that had the place stored its row, and may have opened the entry only after the
        // row was deleted.
        for row in &rows {
            let closing = self
                .connections
                .close_deleted(&held.whose, Some(held.number), &row.id);
            tokens.extend(closing.and_then(|closing| closing.token));
        }
        let Some(at) = self.at_tool(&provider, &held) else {
            for row in rows {
                tracing::warn!(
                    tenant = %self.pages.tenant, provider, connection = %row.id, by = "operator",
                    why = "no upstream uses the provider, or it is not in the settings",
                    "a user's connection was deleted, and the tool is not asked to end the login"
                );
            }
            return;
        };
        if had_place || at.has_no_newer_row(&rows).await {
            at.end_at_tool(rows, &tokens).await;
        }
    }

    fn log_fault(&self, error: &AuditError) {
        if let Some(suppressed) = LOG.allow(&format!("deletion\0{}", self.pages.tenant)) {
            tracing::error!(
                tenant = %self.pages.tenant, %error, suppressed,
                "the connections of a user cannot all be read or deleted now"
            );
        }
    }
}

impl<'a> Work<'a> {
    /// Close the user's entry at every provider in force.
    fn of(of: &'a Deleting) -> Self {
        let mut work = Self {
            of,
            held: BTreeMap::new(),
            read: Vec::new(),
            tokens: Vec::new(),
        };
        let all = of
            .connections
            .delete_all_of(of.user.issuer(), of.user.key());
        for (whose, closing) in all {
            work.tokens.extend(closing.token);
            work.hold(whose, closing.number);
        }
        work
    }

    fn hold(&mut self, whose: Who, number: u64) {
        let provider = whose.provider.clone();
        let held = Held {
            connections: Arc::clone(&self.of.connections),
            whose,
            number,
            by_operator: true,
        };
        self.held.insert(provider, Arc::new(held));
    }

    /// The turn for each place.
    fn turns(&self) -> BTreeMap<String, Turn> {
        let turn = |(provider, held): (&String, &Arc<Held>)| {
            let held = Arc::clone(held);
            let turn: Turn = Box::pin(async move { held.connections.place(&held.whose).await });
            (provider.clone(), turn)
        };
        self.held.iter().map(turn).collect()
    }

    /// Read what the user has, to end the logins later. What was read before stays when the row is
    /// not there any more, or does not open now ([`deletes::read_again`]). A fault here
    /// stops nothing: the delete finds the rows by itself, and a login that was not read is not
    /// ended at its tool.
    async fn read(&mut self) {
        let user = self.of.user.clone();
        let read = self
            .of
            .tenant
            .blocking(&self.of.state, move |_, t| rows_of(&t.stores.leases, &user));
        match read.await {
            Ok(now) => deletes::read_again(&mut self.read, now),
            Err(error) => self.of.log_fault(&error),
        }
    }

    /// Read and delete the user's connections at every provider, and drop what the memory has of
    /// them. The turn of the user is held.
    async fn delete(&mut self) -> Tried {
        // The entries that count now are not those that this can close, or not those of this node.
        let leads = self.of.state.leadership.serves_admitted();
        if !leads || self.of.connections.is_shut_down() {
            return Tried {
                gone: Vec::new(),
                fault: Some(Fault::NotServed),
            };
        }
        self.read().await;
        // A sign-in may have opened an entry since: no call uses it from before its row goes.
        let id = |(provider, row): &OfUser| (provider.clone(), row.id.clone());
        for (provider, id) in self.read.iter().map(id).collect::<Vec<_>>() {
            self.close_again(&provider, &id);
        }
        let (deleted, error) = match self.of.delete_rows().await {
            Ok(deleted) => (deleted, None),
            Err(error) => match &error {
                AuditError::ConnectionsDeletedInPart { deleted, .. } => {
                    (deleted.clone(), Some(error))
                }
                _ => (Vec::new(), Some(error)),
            },
        };
        let mut gone: Vec<OfUser> = deleted.into_iter().map(|row| self.gone(row)).collect();
        match &error {
            // What an earlier delete took, this one or another, and what nobody has said yet.
            None => {
                let before = self.of.of_user.all_went();
                gone.extend(before.rows);
                self.tokens.extend(before.tokens);
            }
            Some(error @ AuditError::ConnectionsDeletedInPart { .. }) if !is_of_a_key(error) => {
                self.of.of_user.not_known(Unsure {
                    rows: std::mem::take(&mut self.read),
                    tokens: std::mem::take(&mut self.tokens),
                });
            }
            Some(_) => {}
        }
        // One that was not read.
        for (provider, row) in &gone {
            self.close_again(provider, &row.id);
        }
        Tried {
            gone,
            fault: error.map(Fault::Store),
        }
    }

    /// The connection that was deleted, as it was read.
    fn gone(&mut self, deleted: DeletedConnection) -> OfUser {
        self.of.of_user.went(&deleted.id);
        let at = self.read.iter().position(|(_, row)| row.id == deleted.id);
        let read = at.map(|at| self.read.swap_remove(at));
        read.unwrap_or_else(|| {
            let row = Row::not_read(deleted.id, deleted.state);
            (deleted.provider, row)
        })
    }

    /// A sign-in that had the place may have opened the entry with the connection `id`.
    fn close_again(&mut self, provider: &str, id: &str) {
        let number = self.held.get(provider).map(|held| held.number);
        let whose = self.of.at(provider);
        let closing = self.of.connections.close_deleted(&whose, number, id);
        if let Some(closing) = closing {
            self.tokens.extend(closing.token);
            if number.is_none() {
                // The provider is not in force, or it came into force meanwhile.
                self.hold(whose, closing.number);
            }
        }
    }

    /// Try the delete again until the store has answered, this node leads no more, the tenant is
    /// not served any more, or a later delete goes on with it or had its answer: what it deleted.
    /// The entries stay closed, and it holds no place.
    async fn again(&mut self) -> Vec<OfUser> {
        let of = self.of;
        let trying = of.of_user.try_again();
        let mut all = Vec::new();
        let mut wait = DELETE_AGAIN.0;
        let why = loop {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(DELETE_AGAIN.1);
            let turn = of.of_user.turn().await;
            if !trying.is_last() {
                return all;
            }
            if !of.state.leadership.serves_admitted() {
                break "this node does not lead any more";
            }
            // The user may have signed in since.
            let Tried { gone, fault } = self.delete().await;
            drop(turn);
            if matches!(fault, Some(Fault::NotServed)) {
                break "the tenant is not served any more";
            }
            // The answer has said that it goes on, so a key that is out now does not end it.
            let is_known = fault.is_none();
            if is_known || !gone.is_empty() {
                let shown = self.shown(&gone, |_| false);
                of.record(&shown, is_known).await;
            }
            if let Some(Fault::Store(error)) = &fault {
                of.log_fault(error);
            }
            all.extend(gone);
            if is_known {
                return all;
            }
        };
        tracing::error!(
            tenant = %of.pages.tenant, why, not_known = ?of.of_user.unsure(),
            "an operator deleted a user's connections, and some may still be stored"
        );
        all
    }

    /// Each of `gone` for the record and the answer. `has_place` says whether the tool is asked
    /// right after them.
    fn shown(&self, gone: &[OfUser], has_place: impl Fn(&str) -> bool) -> Vec<Value> {
        let may_be_asked = |provider: &str, row: &Row| {
            let held = self.held.get(provider)?;
            let at = self.of.at_tool(provider, held)?;
            at.why_not(row).is_none().then_some(())
        };
        let shown = |(provider, row): &OfUser| {
            let tool_is_asked = match may_be_asked(provider, row) {
                Some(()) => has_place(provider).then_some(true),
                None => Some(false),
            };
            json!({ "id": row.id, "provider": provider, "tool_is_asked": tool_is_asked })
        };
        gone.iter().map(shown).collect()
    }

    /// What is to be ended of `gone` at each tool, with the place there or the turn for it.
    fn ends(
        &mut self,
        gone: Vec<OfUser>,
        places: &mut BTreeMap<String, Place>,
        turns: &mut BTreeMap<String, Turn>,
    ) -> Vec<Ending> {
        let mut rows: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        for (provider, row) in gone {
            rows.entry(provider).or_default().push(row);
        }
        let mut ends = Vec::new();
        for (provider, rows) in rows {
            // Each has one since its row was closed again, unless the entry names a newer
            // connection.
            let held = self.held.get(&provider).cloned();
            let held = held.unwrap_or_else(|| {
                let whose = self.of.at(&provider);
                let number = self.of.connections.hold_deleted(&whose);
                self.hold(whose, number);
                Arc::clone(&self.held[&provider])
            });
            let is_of = |t: &ClosedToken| rows.iter().any(|row| row.id == t.id);
            let (tokens, others) = std::mem::take(&mut self.tokens)
                .into_iter()
                .partition(is_of);
            self.tokens = others;
            ends.push(Ending {
                rows,
                tokens,
                held,
                place: places.remove(&provider),
                turn: turns.remove(&provider),
                provider,
            });
        }
        ends
    }
}

const KEY_IS_OUT_DETAIL: &str = "the user's page sessions have ended, and the connections could \
     not all be deleted: a key is out, so it cannot be told of each whose it is. Those that were \
     deleted stay deleted. Send the same call again once the key can be used";

const NOT_SERVED_DETAIL: &str =
    "the tenant was disabled while the delete ran, or its files changed \
     and it is served anew: connections and page sessions of the user may be left. Send the same \
     call again once the tenant is served";

const STORE_FAILED_DETAIL: &str = "the user's page sessions have ended, and it is not known \
     whether all connections were deleted: the store failed. No agent can use them now, and the \
     delete is tried again for as long as this server leads. Send the same call again to know";

/// Whether `error` is that of a key: the store works, and another try finds the same until the key
/// is back.
fn is_of_a_key(error: &AuditError) -> bool {
    match error {
        AuditError::ConnectionsDeletedInPart { error, .. } => is_of_a_key(error),
        error => matches!(error, AuditError::Sealing { .. }),
    }
}

/// The connections of `user` with their logins, also an older one beside the newest of its provider.
/// The user's own list takes every index key. When it
/// cannot be had, they are looked for among all connections, whose users open with the data key.
fn rows_of<S: UserConnectionsIn + ?Sized>(
    store: &TenantScoped<S>,
    user: &ConnectionUser,
) -> Result<Vec<OfUser>, AuditError> {
    let mut rows = Vec::new();
    let read = |id: String, provider: String, position| {
        // One that does not open is deleted all the same.
        let read = store.connection_by_id(&id).ok().flatten();
        (provider, Row::of(id, position, read))
    };
    if let Ok(own) = store.all_connections_of_user(user) {
        let row = |c: attenuo_audit::ConnectionOfUser| read(c.at.id, c.provider, c.position);
        return Ok(own.into_iter().map(row).collect());
    }
    let mut after = None;
    loop {
        let page = store.list_connections(after.as_deref(), PAGE)?;
        for c in page.connections {
            if matches!(&c.user, ListedUser::Known(whose) if whose == user) {
                // That list has no position, and nothing here compares one.
                rows.push(read(c.id, c.provider, 0));
            }
        }
        after = page.next;
        if after.is_none() {
            return Ok(rows);
        }
    }
}
