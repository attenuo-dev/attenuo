//! The listener that the console's identity provider calls (`[admin_ui.scim]`, ADR-0045): SCIM
//! 2.0 (RFC 7643 and RFC 7644) for the accounts and groups of console operators.
//!
//! **It takes access away and never gives any.** A call can block a console account, lift that
//! block, or delete the account, and it can sign out whoever leaves a group. It gives no role: a role
//! comes only from the claims of an ID token, and nothing here reads or writes one. The store has
//! every rule of who is signed out ([`attenuo_audit::ConsoleAccountStore`]); this module reads
//! calls, chooses the store call and writes the answer.
//!
//! **Only `/scim/v2/*` is here.** The listener has no admin route, no metrics and no health
//! route, and no other listener has a SCIM route. The provider's token
//! (`[[admin_ui.scim.tokens]]`) is the only credential that works here, and it works nowhere
//! else.
//!
//! **The order of a request.** The number of requests at once, then the leader gate
//! ([`crate::cluster::gate`]), then the bearer token, all before a byte of the body is read. A live
//! token is let through whatever came from its address before.
//! Then the calls of the minute are counted. A call that takes access away has a count of its
//! own ([`limits`]). Whether a call for a user is one is known only once the body was read, so that
//! body is small ([`BODY_LIMIT`]). The body of a call for a group can hold every member, and long ones
//! share a bound ([`body`]).
//!
//! **Where the parts are.** [`names`], [`json`], [`read`], [`fold`], [`group_json`],
//! [`group_members`], [`group_read`], [`filter`], [`project`] and [`query`] are pure: text in, a
//! plain value out. [`accounts`] and [`group_calls`] make the store calls and write the audit
//! records; [`store_places`] says how many at once, and [`arrivals`] which of two came first.
//! [`users`], [`groups`] and [`describe`] have the routes, and [`admin`] has those that an operator
//! reads.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Serialize;
use serde_json::{json, Value};
use tower_http::trace::TraceLayer;

use crate::console_scim::TokenCheck;
use crate::error::ApiError;
use crate::metrics::AdminAuthFailure;
use crate::state::AppState;

pub(crate) mod accounts;
pub(crate) mod admin;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod alike;
mod arrivals;
mod body;
pub(crate) mod describe;
pub(crate) mod filter;
mod fold;
pub(crate) mod group_calls;
mod group_json;
mod group_members;
pub(crate) mod group_read;
pub(crate) mod groups;
pub(crate) mod json;
pub(crate) mod limits;
pub(crate) mod metrics;
pub(crate) mod names;
pub(crate) mod project;
pub(crate) mod query;
pub(crate) mod read;
pub(crate) mod store_places;
pub(crate) mod users;

/// Most bytes of the body of a call for a user. A user of the largest providers has a few KiB. The
/// body of a call for a group can be longer ([`limits::group_body_limit`]).
pub(crate) const BODY_LIMIT: usize = 64 * 1024;

/// The media type of every answer (RFC 7644 section 8.1).
const SCIM_JSON: &str = "application/scim+json";

/// Most bytes of an answer of another layer that [`in_scim_form`] reads. Theirs are a few lines.
const FOREIGN_ANSWER_LIMIT: usize = 16 * 1024;

/// The router of the listener. [`crate::run`] serves it when `[admin_ui.scim]` is set.
pub(crate) fn router(state: Arc<AppState>) -> Router {
    let app = Router::new()
        .route("/scim/v2/Users", get(users::list).post(users::create))
        .route(
            "/scim/v2/Users/{id}",
            get(users::show)
                .put(users::replace)
                .patch(users::patch)
                .delete(users::delete),
        )
        .route("/scim/v2/Groups", get(groups::list).post(groups::create))
        .route(
            "/scim/v2/Groups/{id}",
            get(groups::show)
                .put(groups::replace)
                .patch(groups::patch)
                .delete(groups::delete),
        )
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(describe::service_provider_config),
        )
        .route("/scim/v2/ResourceTypes", get(describe::resource_types))
        .route("/scim/v2/ResourceTypes/{id}", get(describe::resource_type))
        .route("/scim/v2/Schemas", get(describe::schemas))
        .route("/scim/v2/Schemas/{id}", get(describe::schema))
        .route(
            "/scim/v2/Me",
            get(not_served)
                .post(not_served)
                .put(not_served)
                .patch(not_served)
                .delete(not_served),
        )
        .route("/scim/v2/Bulk", post(not_served))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            limits::count,
        ))
        // Before a byte of the body is read, for every path, also one that is not served.
        .layer(axum::middleware::from_fn_with_state(state.clone(), bearer))
        // `[limits] request_body_timeout_seconds` and `request_timeout_seconds`.
        .layer(axum::middleware::from_fn_with_state(
            state.limits.clone(),
            crate::limits::deadlines,
        ))
        .layer(axum::middleware::from_fn_with_state(
            (state.leadership.clone(), crate::cluster::Listener::Scim),
            crate::cluster::gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            limits::in_flight,
        ))
        .with_state(state.clone());
    crate::takeover::install(&state);
    // With `[server.forwarded_client_cert]`: a `Client-Cert` header here is refused (400).
    let app = crate::with_forwarded_headers(app, &state);
    // `[admin_ui.scim.tls]`: nothing runs for a request that did not come over TLS.
    let app = if state.scim_tls.is_some() {
        app.layer(axum::middleware::from_fn_with_state(
            crate::tls::ADMIN_UI_SCIM_TLS,
            crate::listen::require_tls,
        ))
    } else {
        app
    };
    app.layer(axum::middleware::from_fn(in_scim_form))
        // The span has the route template, never the URI: an id or a filter is in it.
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(attenuo_proxy::http_trace::request_span)
                .on_failure(attenuo_proxy::http_trace::BoundedOnFailure),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            crate::metrics::track_http,
        ))
        .layer(axum::middleware::from_fn(
            crate::early_close::mark_early_refusal,
        ))
}

/// A refusal in SCIM's form (RFC 7644 section 3.12). `detail` never holds a value of the call or a
/// digest, and names no other account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: Cow<'static, str>,
    retry_after: Option<u32>,
}

impl ScimError {
    pub(crate) fn new(
        status: StatusCode,
        scim_type: Option<&'static str>,
        detail: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
            retry_after: None,
        }
    }

    /// A 400 with this `scimType`.
    pub(crate) fn bad_request(
        scim_type: &'static str,
        detail: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }

    /// The 404 of a resource that is not there: the same for one that never was, one that was
    /// deleted, and one of another issuer.
    pub(crate) fn no_such_resource() -> Self {
        Self::new(StatusCode::NOT_FOUND, None, "there is no such resource")
    }

    /// The 429 of a call past a limit.
    pub(crate) fn too_many(detail: &'static str, retry_after: u64) -> Self {
        Self {
            retry_after: Some(u32::try_from(retry_after.max(1)).unwrap_or(u32::MAX)),
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, None, detail)
        }
    }

    /// The HTTP status.
    #[cfg(test)]
    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    /// The body (RFC 7644 section 3.12): `status` is a string.
    fn body(&self) -> Value {
        let mut body = json!({
            "schemas": [names::ERROR_URN],
            "status": self.status.as_str(),
            "detail": self.detail,
        });
        if let Some(scim_type) = self.scim_type {
            body["scimType"] = scim_type.into();
        }
        body
    }
}

/// An error of the code that this listener shares with the others: a store fault, a node that
/// does not lead, a body that is too large. The stable code (`docs/reference/http-api.md`) is in
/// front of the text. The cause of a 500 is in the log only.
impl From<ApiError> for ScimError {
    fn from(e: ApiError) -> Self {
        e.log();
        Self {
            retry_after: e.retry_after,
            ..Self::new(e.status, None, format!("{}: {}", e.stable_code(), e.detail))
        }
    }
}

impl From<attenuo_audit::AuditError> for ScimError {
    fn from(e: attenuo_audit::AuditError) -> Self {
        ApiError::from(e).into()
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut answer = scim_json(self.status, &self.body());
        let headers = answer.headers_mut();
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(seconds) = self.retry_after {
            headers.insert(header::RETRY_AFTER, seconds.into());
        }
        answer
    }
}

/// An answer with `body`: SCIM's media type, and never kept by a cache.
pub(crate) fn scim_json(status: StatusCode, body: &impl Serialize) -> Response {
    let mut answer = match serde_json::to_vec(body) {
        Ok(text) => (status, text).into_response(),
        // No body here can fail: every key is a text.
        Err(e) => return ScimError::from(ApiError::internal(e)).into_response(),
    };
    set_scim_headers(answer.headers_mut());
    answer
}

/// The answer of a call that has nothing to show.
pub(crate) fn no_content() -> Response {
    let mut answer = StatusCode::NO_CONTENT.into_response();
    answer
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    answer
}

fn set_scim_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(SCIM_JSON));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// Middleware: gives the refusals of the layers that this listener shares with the others (the
/// leader gate, the deadlines, TLS, a method that a path does not have) SCIM's form. The status and
/// every other header stay, `Retry-After` and `Allow` too.
async fn in_scim_form(req: Request, next: Next) -> Response {
    let answer = next.run(req).await;
    let status = answer.status();
    let ours = answer
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes() == SCIM_JSON.as_bytes());
    if ours || !(status.is_client_error() || status.is_server_error()) {
        return answer;
    }
    let (mut parts, body) = answer.into_parts();
    let sent = axum::body::to_bytes(body, FOREIGN_ANSWER_LIMIT)
        .await
        .unwrap_or_default();
    let detail = match serde_json::from_slice::<Value>(&sent) {
        Ok(error) if error["code"].is_string() => format!(
            "{}: {}",
            error["code"].as_str().unwrap_or_default(),
            error["detail"].as_str().unwrap_or_default()
        ),
        _ => status
            .canonical_reason()
            .unwrap_or("the request was refused")
            .to_owned(),
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    set_scim_headers(&mut parts.headers);
    let body = ScimError::new(status, None, detail).body().to_string();
    Response::from_parts(parts, body.into())
}

/// Middleware: lets only a request with a live token of the provider through. The answer is the
/// same for an expired token as for an unknown one; the log tells them apart.
async fn bearer(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    match check_bearer(&state, &req) {
        Ok(()) => next.run(req).await,
        Err(refused) => refused.into_response(),
    }
}

fn check_bearer(state: &AppState, req: &Request) -> Result<(), ScimError> {
    let (Some(scim), Some(limits)) = (state.console_scim(), &state.scim_limits) else {
        return Err(not_configured());
    };
    let failure = match bearer_token(req.headers()) {
        Presented::Token(token) => match scim.tokens().check(token, state.now()) {
            // Whatever the count of wrong tokens says (`limits`).
            TokenCheck::Live => return Ok(()),
            TokenCheck::Expired => AdminAuthFailure::Expired,
            TokenCheck::Unknown => AdminAuthFailure::Invalid,
        },
        Presented::Nothing => AdminAuthFailure::Missing,
        Presented::Unreadable => AdminAuthFailure::Invalid,
    };
    let peer = crate::failed_auth::request_peer(req.extensions());
    Err(limits
        .token_refused(failure, &peer, Instant::now())
        .unwrap_or_else(|| {
            ScimError::new(
                StatusCode::UNAUTHORIZED,
                None,
                "this needs a bearer token of the identity provider",
            )
        }))
}

/// What a request has in `Authorization`.
#[derive(Debug, PartialEq, Eq)]
enum Presented<'a> {
    Nothing,
    /// More than one header, another scheme, or no text.
    Unreadable,
    Token(&'a str),
}

/// The token of the one `Authorization: Bearer` header (RFC 6750 section 2.1). Not the `DPoP`
/// scheme, which the token endpoints take too: nothing here checks a proof.
fn bearer_token(headers: &HeaderMap) -> Presented<'_> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let value = match (all.next(), all.next()) {
        (None, _) => return Presented::Nothing,
        (Some(value), None) => value,
        (Some(_), Some(_)) => return Presented::Unreadable,
    };
    let is_bearer = |v: &str| {
        v.split_once(' ')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
    };
    value
        .to_str()
        .ok()
        .filter(|v| is_bearer(v))
        .and_then(attenuo_core::authorization::token_of)
        .map_or(Presented::Unreadable, Presented::Token)
}

/// The listener runs only with the section, so this is a fault of the server.
pub(crate) fn not_configured() -> ScimError {
    ApiError::internal("a SCIM call without [admin_ui.scim]").into()
}

/// `/Me` and `/Bulk`, which are not served (501: RFC 7644 section 3.11, and table 8 in section 3.12).
async fn not_served() -> ScimError {
    ScimError::new(
        StatusCode::NOT_IMPLEMENTED,
        None,
        "this part of SCIM is not served here",
    )
}

async fn not_found() -> ScimError {
    ScimError::new(StatusCode::NOT_FOUND, None, "there is no such path")
}

#[cfg(test)]
pub(crate) mod listener_tests;
