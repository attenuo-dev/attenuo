//! `/admin/*`: leases, audit log and policy reload. Every route requires an admin
//! credential (`[admin] token` or an `[[admin.operators]]` entry) whose role reaches the
//! route's (see [`require_admin`] and [`crate::operators`]). The read-only policy routes
//! (`GET /admin/policies`, `/check`, `POST /admin/policies/evaluate`) are in
//! [`super::policies`].

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use attenuo_audit::{
    AuditEntry, AuditError, AuditExportCursors, AuditLog, AuditRetention, AuditSink, ChainOptions,
    EntryFilter, LeaseNode, LeaseRegistry, LeaseSelector, LeaseTree, Order, RecordedChanges,
    RunLimits, RunState, SelectorRevocation, SignedVerifyReport,
};
use attenuo_core::{AgentId, DecisionRecord, LeaseId, RecordKind};
use axum::body::Bytes;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::extract::{param, Body, Path, Query};
use super::page;
use super::shown_entry;
use super::{
    audit_admin, bearer_of, record_revocation, Slack, REASON_ADMIN_ACTION,
    REASON_ADMIN_ACTION_UNFINISHED,
};
use crate::error::{revocation_failed, ApiError};
use crate::metrics::{AdminAuthFailure, RefundSource};
use crate::notify::LeaseRevocation;
use crate::opened::Opener;
use crate::operators::{
    reaches, required_role, route_scope, AdminIdentity, AdminRole, AuthFailure,
};
use crate::state::AppState;
use crate::tenancy::access::{check_reason, MAX_REASON};
use crate::tenant::{TenantCtx, TenantState};
use attenuo_core::Decision;
use attenuo_proxy::session::{session_digest, session_tag};
use sha2::Digest;

/// The 401 code of an admin bearer that matches an operator whose `expires_at` has passed.
pub const REASON_ADMIN_CREDENTIAL_EXPIRED: &str = "admin_credential_expired";

/// Largest page `GET /admin/audit` and `GET /admin/audit/checkpoints` return; a larger
/// `limit` is a 400.
pub const MAX_AUDIT_PAGE: usize = 1000;
/// Page size of `GET /admin/audit` and `GET /admin/audit/checkpoints` without `limit`.
pub const DEFAULT_AUDIT_PAGE: usize = 100;

/// The chain an audit read route reads (the tenancy design, section 3.8): the chain's handle on
/// the audit log, and whose chain it is, which gives the keys it is verified with. The default
/// tenant's and every tenant's audit routes read through the view of their tenant
/// ([`ChainView::of_tenant`]), the platform's audit routes through the platform chain's
/// ([`crate::routes::platform_chain`]). The handlers read nothing else of a tenant: so one
/// handler serves every chain, and the platform routes answer what their twins answer.
#[derive(Clone)]
pub(crate) struct ChainView {
    /// The chain's handle: every call names the chain to the store.
    pub(crate) audit: Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>,
    /// The tenant whose chain it is; `None` for the platform chain.
    tenant: Option<Arc<TenantState>>,
}

impl ChainView {
    /// The view of `tenant`'s chain.
    pub(crate) fn of_tenant(tenant: &TenantCtx) -> Self {
        Self {
            audit: Arc::clone(&tenant.stores.audit),
            tenant: Some(Arc::clone(tenant.state())),
        }
    }

    /// The view of the platform chain, through its handle (`audit`, whose chain must be the
    /// platform's).
    pub(crate) fn of_platform(
        audit: Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>,
    ) -> Self {
        Self {
            audit,
            tenant: None,
        }
    }

    /// The tenant whose chain this is; `None` for the platform chain.
    pub(crate) fn tenant(&self) -> Option<&TenantState> {
        self.tenant.as_deref()
    }

    /// The keys the chain's checkpoints and anchors are verified with, and their generation
    /// (a keys reload swaps them): the tenant's checkpoint keys, or the platform key this node
    /// installed on the platform chain (none while it holds none: every checkpoint is then
    /// reported signed by an unknown key). For a tenant brought in from another store also the
    /// source's keys its chain trusts, which count for the imported section alone.
    pub(crate) fn checkpoint_keys(&self, state: &AppState) -> (attenuo_audit::CheckpointKeys, u64) {
        match &self.tenant {
            Some(t) => {
                let keys = t.keys();
                let source = self.audit.checkpoint_trust().source_keys();
                let trusted = attenuo_audit::CheckpointTrust::of_keys(&keys.checkpoint_keys)
                    .with_source_keys(&source)
                    .uncapped_keys();
                (trusted, keys.generation())
            }
            None => state.platform_chain().checkpoint_keys_now(),
        }
    }

    /// [`AppState::blocking`] with this view: `f` gets the server's state and the view.
    pub(crate) async fn blocking<R, F>(&self, state: &Arc<AppState>, f: F) -> R
    where
        F: FnOnce(&AppState, &ChainView) -> R + Send + 'static,
        R: Send + 'static,
    {
        let view = self.clone();
        state.blocking(move |s| f(s, &view)).await
    }
}

/// Middleware: the request must carry `Authorization: Bearer <token>` with the token of an
/// admin credential whose role is at least the one the route needs.
///
/// - No credential configured: 403 `admin_disabled` on every route, so a forgotten setting
///   fails closed rather than open.
/// - No bearer, or one that matches no credential: 401 with
///   `WWW-Authenticate: Bearer realm="attenuo-admin"`. The bearer is hashed and compared with
///   every credential in constant time ([`AdminCredentials::authenticate`]).
/// - A bearer that matches an operator whose `expires_at` has passed: the same 401, with the
///   code `admin_credential_expired`. The expiry is checked only after the comparison with
///   every credential.
/// - With tenancy on, the credentials tried are the platform's and, under
///   `/t/{tenant}/admin/`, that tenant's operators (`authenticate_bearer`): on the path of a
///   tenant other than the default, a bearer that is no credential there answers the fixed
///   `404 tenant_unknown` in place of the two 401s above, but for the tenant's own expired
///   operator.
/// - With tenancy on, a credential whose scope does not cover the route (ADR-0039 section 4,
///   [`crate::operators::reaches`]): a default tenant's operator on a platform route; a
///   platform operator on a tenant's route without a live grant of `POST /admin/tenants/{tenant}/access`; a credential with no scope
///   anywhere. The answer is the fixed `404 tenant_unknown` of a tenant that does not exist,
///   before the role is looked at, so it says nothing of the tenant or the role.
/// - A role below [`required_role`] of the matched route (a route with no entry in
///   [`crate::operators::ROUTE_ROLES`] needs `admin`): 403 `admin_role_insufficient`, naming
///   the role needed.
///
/// Otherwise the request goes on with an [`AdminIdentity`] in its extensions, which the
/// handlers record as the actor. The credentials are read once, from the set in force when
/// the request arrives: a request admitted before an operators reload completes even if the
/// reload removed or demoted its operator.
///
/// [`AdminCredentials::authenticate`]: crate::operators::AdminCredentials::authenticate
pub async fn require_admin(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    let routed = prefixed.then_some(&tenant);
    let identity = match authenticate_bearer(&state, req.headers(), req.extensions(), routed) {
        Ok(identity) => identity,
        Err(resp) => return *resp,
    };
    if let Err(resp) = check_scope(&state, &identity, &req) {
        return *resp;
    }
    if let Err(resp) = check_role(&identity, &req) {
        return *resp;
    }
    req.extensions_mut().insert(identity);
    next.run(req).await
}

/// The scope half of [`require_admin`] (ADR-0039 section 4): `404 tenant_unknown` when
/// `identity`'s scope does not cover the route `req` matched and the tenant of its path (the
/// tenant the dispatch of a `/t/{tenant}/admin/` route resolved, the default tenant without a
/// prefix). Nothing with tenancy off. A route with no entry in
/// [`crate::operators::ROUTE_ROLES`] is a platform route (fail closed).
pub(crate) fn check_scope(
    state: &AppState,
    identity: &AdminIdentity,
    req: &Request,
) -> Result<(), Box<Response>> {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let kind = route_scope(req.method(), route);
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    let now = state.now();
    // A grant is live in the (term, epoch) it was made in only.
    let term = state.leadership.serving();
    let granted = |who: &AdminIdentity, t: &attenuo_core::TenantId| {
        state.admin_access.live(who, t, now, term)
    };
    if reaches(
        identity,
        kind,
        &tenant,
        prefixed,
        state.tenancy().is_some(),
        granted,
    ) {
        return Ok(());
    }
    Err(Box::new(
        crate::tenancy::routes::tenant_unknown().into_response(),
    ))
}

/// The bearer half of [`require_admin`]: the identity of the admin credential whose token
/// `headers` carry, or the answer that refuses the request (403 `admin_disabled`, or 401 with
/// `WWW-Authenticate`). Reads `Authorization` and nothing else: never a cookie.
///
/// `routed` is the tenant a `/t/{tenant}/admin/` path named (`None` unprefixed and on the
/// console): the credentials tried are the platform's and that tenant's operators only
/// ([`AppState::admin_credentials_now`]). On the path of a tenant other than the default, a
/// token that is not one of those credentials (an unknown token, another tenant's operator,
/// an expired platform credential) answers the fixed `404 tenant_unknown` of a tenant that
/// does not exist, so a caller with a token cannot tell from the answer whether the tenant
/// exists (the response time is not made equal). A request with no token there answers 401,
/// as anywhere; the tenant's own expired operator answers 401 with the expiry reason. An
/// operator of the tenant whose token is the identity provider's too is no credential here
/// ([`crate::operators::CredentialsNow::authenticate`]): it answers as an unknown token does, and
/// the log names the tenant and the operator.
///
/// Failed sign-ins are counted, logged and limited per peer address (`extensions` holds the
/// request's peer, [`crate::failed_auth::request_peer`]): a peer over `[limits]
/// admin_failed_auth_per_minute` is answered `429` `admin_auth_rate_limited` before its token
/// is looked at ([`crate::limits::Limits::admin_gate`]), and every bearer that is no
/// credential, or an expired operator's, counts against its peer
/// ([`crate::limits::Limits::admin_failed`]). A request with no bearer is counted in the
/// metrics only, and a request that signs in is not counted at all.
pub(crate) fn authenticate_bearer(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    extensions: &axum::http::Extensions,
    routed: Option<&attenuo_core::TenantId>,
) -> Result<AdminIdentity, Box<Response>> {
    // One snapshot per request: a reload that swaps the set meanwhile does not affect it.
    let creds = state.admin_credentials_now(routed);
    let bearer = bearer_of(headers);
    // A token on another tenant's path: whatever fails answers as a tenant that does not exist.
    let hide = routed.is_some_and(|t| !t.is_default()) && !matches!(bearer, Ok(None));
    if creds.is_empty() && !hide {
        return Err(Box::new(
            ApiError::new(
                StatusCode::FORBIDDEN,
                "admin_disabled",
                "no admin credential is configured ([admin] token or [[admin.operators]])",
            )
            .into_response(),
        ));
    }
    let peer = crate::failed_auth::request_peer(extensions);
    let clock = std::time::Instant::now();
    let gate = state
        .limits
        .admin_gate(&peer, clock)
        .map_err(|e| Box::new(e.into_response()))?;
    let now = state.now();
    let identity = match bearer {
        Ok(Some(token)) => creds.authenticate(token, now),
        _ => Err(AuthFailure::Unknown),
    };
    let providers_operator = match (&identity, bearer_of(headers)) {
        (Err(_), Ok(Some(token))) => creds.providers_operator(token).map(str::to_owned),
        _ => None,
    };
    let own_expired = match (&identity, bearer_of(headers)) {
        (Err(AuthFailure::Expired { .. }), Ok(Some(token))) => creds.is_tenants_expired(token, now),
        _ => false,
    };
    drop(creds);
    identity.map_err(|failure| {
        let counted = match (&failure, bearer_of(headers)) {
            (AuthFailure::Expired { .. }, _) => AdminAuthFailure::Expired,
            (AuthFailure::Unknown, Ok(None)) => AdminAuthFailure::Missing,
            (AuthFailure::Unknown, _) => AdminAuthFailure::Invalid,
        };
        if let Some(refusal) = state.limits.admin_failed(&gate, counted, &peer, clock) {
            return Box::new(refusal.into_response());
        }
        if let (Some(operator), Some(tenant)) = (&providers_operator, routed) {
            tracing::info!(
                %tenant,
                %operator,
                "the token of a tenant's operator was refused: it is the identity provider's too \
                 ([[admin_ui.scim.tokens]]); give the operator a token of its own"
            );
        }
        if hide && !own_expired {
            return Box::new(crate::tenancy::routes::tenant_unknown().into_response());
        }
        let reason = match (&failure, bearer_of(headers)) {
            (AuthFailure::Expired { name }, _) => {
                tracing::info!(operator = %name, "an expired admin credential was presented");
                REASON_ADMIN_CREDENTIAL_EXPIRED
            }
            (AuthFailure::Unknown, Ok(None)) => crate::error::REASON_MISSING_TOKEN,
            (AuthFailure::Unknown, _) => crate::error::REASON_INVALID_TOKEN,
        };
        let mut resp =
            ApiError::unauthorized(reason, "admin bearer token required").into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"attenuo-admin\""),
        );
        Box::new(resp)
    })
}

/// The role half of [`require_admin`]: 403 `admin_role_insufficient` when `identity`'s role is
/// below [`required_role`] of the route `req` matched.
pub(crate) fn check_role(identity: &AdminIdentity, req: &Request) -> Result<(), Box<Response>> {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let needed = required_role(req.method(), route.as_deref());
    if identity.role < needed {
        return Err(Box::new(
            ApiError::new(
                StatusCode::FORBIDDEN,
                "admin_role_insufficient",
                format!(
                    "this route needs the `{needed}` role; the credential presented has the `{}` \
                 role",
                    identity.role
                ),
            )
            .into_response(),
        ));
    }
    Ok(())
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `GET /admin/whoami`: the name, role and expiry of the credential that sent the request,
/// `{"name": ..., "role": "viewer" | "operator" | "admin", "expires_at": <RFC 3339> | null}`.
/// The operator of `[admin] token` is `{"name": "admin", "role": "admin", "expires_at":
/// null}`. With tenancy on (ADR-0039 section 4) it adds `scope: {platform, tenant}`: whether
/// the credential covers the platform, and the tenant it covers (`null` for none); and
/// `roles` (see `roles_shown`): the caller's role on the platform and in each tenant it has one
/// in. With tenancy off the answer is as before. Reads nothing else and records nothing.
pub async fn whoami(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
    session: Option<Extension<Arc<crate::console_oidc::SessionRoles>>>,
) -> Json<Value> {
    Json(whoami_body(
        &state,
        &who,
        session.as_deref().map(AsRef::as_ref),
    ))
}

/// The answer of [`whoami`] for `who`, with `session` the roles of a console sign-in.
pub(crate) fn whoami_body(
    state: &AppState,
    who: &AdminIdentity,
    session: Option<&crate::console_oidc::SessionRoles>,
) -> Value {
    let expires_at = who
        .expires_at
        .and_then(|t| t.format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String);
    let mut body = json!({ "name": who.name, "role": who.role, "expires_at": expires_at });
    if let Some((platform, tenant)) = who.scope.shown() {
        body["scope"] = json!({ "platform": platform, "tenant": tenant });
    }
    if let Some(roles) = roles_shown(state, who, session) {
        body["roles"] = roles;
    }
    body
}

/// With tenancy on, `{"platform": <role> | null, "tenants": [{"tenant", "role",
/// "access_until"}]}`: the caller's role on the platform's routes, and each tenant it has a
/// role in, by name, `default` included. Exactly the tenants whose routes the caller reaches:
///
/// - a bearer: the tenant of its scope (`default` for `[admin] token`);
/// - a console sign-in: each tenant served here its claims map to a role in;
/// - and, for a platform `admin`, each tenant it holds a live access to (`POST
///   /admin/tenants/{tenant}/access`) with role `admin` and `access_until`, the access's end.
///
/// A tenant the caller has no role in is never named, so the answer tells nothing of the
/// other tenants. `None` with tenancy off.
fn roles_shown(
    state: &AppState,
    who: &AdminIdentity,
    session: Option<&crate::console_oidc::SessionRoles>,
) -> Option<Value> {
    use crate::operators::AdminScope;
    state.tenancy()?;
    let (platform, mut tenants): (Option<AdminRole>, BTreeMap<String, (AdminRole, Value)>) =
        match (session, &who.scope) {
            (Some(roles), _) => (
                roles.platform,
                roles
                    .tenants
                    .iter()
                    .map(|(t, r)| (t.clone(), (*r, Value::Null)))
                    .collect(),
            ),
            (None, AdminScope::Unscoped) => return None,
            (None, AdminScope::PlatformAndDefault) => (
                Some(who.role),
                BTreeMap::from([(
                    crate::tenant::DEFAULT_TENANT.to_owned(),
                    (who.role, Value::Null),
                )]),
            ),
            (None, AdminScope::Platform) => (Some(who.role), BTreeMap::new()),
            (None, AdminScope::Tenant(t)) => (
                None,
                BTreeMap::from([(t.as_str().to_owned(), (who.role, Value::Null))]),
            ),
        };
    // A live access counts only for a platform admin, as `operators::reaches` honours it.
    if platform == Some(AdminRole::Admin) {
        let now = state.now();
        let term = state.leadership.serving();
        for (tenant, until) in state.admin_access.held_by(who, now, term) {
            let until = until.format(&Rfc3339).map_or(Value::Null, Value::String);
            match tenants.get(&tenant) {
                Some((AdminRole::Admin, _)) => {}
                _ => {
                    tenants.insert(tenant, (AdminRole::Admin, until));
                }
            }
        }
    }
    Some(json!({
        "platform": platform,
        "tenants": tenants
            .into_iter()
            .map(|(t, (role, until))| json!({ "tenant": t, "role": role, "access_until": until }))
            .collect::<Vec<_>>(),
    }))
}

/// The reason of a revocation, a refund or a delete of connections: the caller's, by the rules of an
/// access's reason ([`check_reason`]), or `<what> by <the caller's name>` when none was given.
pub(crate) fn reason_or(
    given: Option<String>,
    what: &str,
    who: &AdminIdentity,
) -> Result<String, ApiError> {
    let Some(reason) = given else {
        return Ok(format!("{what} by {}", who.name));
    };
    check_reason(&reason, &format!("nothing was {what}"))?;
    Ok(reason)
}

/// The reason of a revocation as an answer shows it: at most [`MAX_REASON`] characters. A
/// longer one that is stored already is cut and then ends in `…`.
fn shown_reason(stored: Option<&str>) -> Option<Cow<'_, str>> {
    let reason = stored?;
    if reason.chars().nth(MAX_REASON).is_none() {
        return Some(Cow::Borrowed(reason));
    }
    let cut: String = reason.chars().take(MAX_REASON - 1).collect();
    Some(Cow::Owned(cut + "…"))
}

/// Body of `POST /admin/leases/{lease_id}/revoke`; an empty body is allowed.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBody {
    /// Why the lease is revoked, stored with each lease of the cascade: 1 to 500 characters, by
    /// the rules of the reason of an access to a tenant. The audit record keeps only a digest
    /// that covers it, with the other arguments (`arguments_digest`). Default
    /// `revoked by admin`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /admin/leases/{lease_id}/revoke` with `{ "reason": "..." }`: revoke the lease and
/// every lease delegated from it. Returns how many leases changed state.
///
/// # Errors
///
/// 400 `invalid_request` when a non-empty body is not the expected JSON or its reason is refused
/// (nothing is revoked then), 404 `not_found` when the registry has no such lease, and 500
/// `server_error` when the lease store fails. A failure to write the audit record is not an
/// error (`audit_id` is null).
pub async fn revoke_lease(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Path(mut params): Path<HashMap<String, String>>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let lease_id = param(&mut params, "lease_id")?;
    let body: RevokeBody = if body.is_empty() {
        RevokeBody::default()
    } else {
        super::parse_json(&body)?
    };
    let reason = reason_or(body.reason, "revoked", &who)?;
    let lease = LeaseId::new(lease_id);
    let now = state.now();
    tenant
        .blocking(&state, move |state, tenant| {
            // The revocation and its record commit together (one transaction on Postgres).
            // The revocation stands even if it cannot be recorded: undoing it would be the
            // unsafe direction. The response says whether it was audited.
            let unit = tenant.stores.recorded.begin_change();
            let revoked = unit.revoke(&lease, &reason, now)?;
            let shown = |revoked: &u64| {
                (
                    vec![lease.clone()],
                    json!({ "lease": lease, "reason": reason, "revoked": revoked }),
                    *revoked,
                )
            };
            let (revoked, audit_id, audit_pending) = record_revocation(
                state,
                tenant.stores.recorded.as_pending(),
                &who,
                unit,
                revoked,
                &shown,
                &|pending, record| pending.revoke_recorded(&lease, &reason, now, &|n| record(&n)),
                &|| tenant.stores.leases.revoke(&lease, &reason, now),
                now,
            )?;
            state.metrics.leases_revoked(revoked);
            tracing::warn!(lease = ?lease.0, reason = ?reason, revoked, "lease revoked");
            let named = std::slice::from_ref(&lease);
            notify_revoked(
                tenant,
                &who,
                named,
                &[],
                None,
                revoked,
                &reason,
                now,
                audit_id,
            );
            Ok(Json(json!({
                "lease_id": lease,
                "revoked": revoked,
                "reason": reason,
                "audit_id": audit_id,
                "audit_pending": audit_pending,
            })))
        })
        .await
}

/// `[leases.notify]`: after a revocation that changed at least one lease, and its audit
/// record (`audit_id`, `None` when it could not be written), store and queue one
/// `lease.revoked` notice naming the top leases of what was revoked
/// ([`LeaseRevocation::tops`] over `matched` and `revoked`; for a revocation by id `matched`
/// is the lease and `revoked` is left empty) and their chains. Local reads and one outbox
/// insert, never the network: a receiver that is slow or down cannot delay or fail the
/// revocation. Nothing is sent when `revoked` is 0 or the notifier is unset.
#[allow(clippy::too_many_arguments)]
fn notify_revoked(
    tenant: &TenantState,
    who: &AdminIdentity,
    matched: &[LeaseId],
    revoked_ids: &[LeaseId],
    selector: Option<Value>,
    revoked: u64,
    reason: &str,
    now: OffsetDateTime,
    audit_id: Option<uuid::Uuid>,
) {
    let Some(n) = &tenant.lease_notifier else {
        return;
    };
    if revoked == 0 {
        return;
    }
    let (lease_ids, chain_ids, truncated) =
        LeaseRevocation::tops(&*tenant.stores.leases, matched, revoked_ids);
    n.revoked(&LeaseRevocation {
        lease_ids,
        chain_ids,
        truncated,
        selector,
        revoked,
        reason: reason.to_string(),
        revoked_at: now,
        audit_record_id: audit_id,
        by: who.name.clone(),
        by_subject: who.subject(),
        nonce: uuid::Uuid::new_v4(),
    });
}

/// Most lease ids `POST /admin/leases/revoke` lists in its response, per list (`matched`,
/// `revoked`). The counts are always complete; `truncated` says a list was cut.
pub const MAX_SELECTOR_RESPONSE_IDS: usize = 10_000;
/// Most lease ids the audit record of a selector revocation names in `leases`. The record's
/// arguments carry the full count.
pub const MAX_SELECTOR_AUDIT_IDS: usize = 256;

/// Body of `POST /admin/leases/revoke`: exactly one selector, and an optional reason.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorRevokeBody {
    /// The originating user's subject (`sub`).
    #[serde(default)]
    pub user: Option<String>,
    /// A delegation chain id: the lease of the chain's first hop.
    #[serde(default)]
    pub chain_id: Option<String>,
    /// An MCP session id (`Mcp-Session-Id`), as the client or upstream saw it. The server
    /// hashes it and resolves it to the chains that opened it through the proxy.
    #[serde(default)]
    pub session: Option<String>,
    /// Why the leases are revoked, with the rules of [`RevokeBody::reason`]. Default
    /// `revoked by admin`; ignored with `?preview=true`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Query of `POST /admin/leases/revoke`.
#[derive(Debug, Default, Deserialize)]
pub struct SelectorRevokeQuery {
    /// Dry run: answer what would be revoked and write nothing.
    #[serde(default)]
    pub preview: bool,
}

/// The selector of a [`SelectorRevokeBody`] and how the response shows it, or 400 unless
/// exactly one non-empty selector is given.
fn selector_of(body: &SelectorRevokeBody) -> Result<(LeaseSelector, Value), ApiError> {
    let given = [
        body.user.is_some(),
        body.chain_id.is_some(),
        body.session.is_some(),
    ];
    if given.iter().filter(|g| **g).count() != 1 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "give exactly one of `user`, `chain_id`, `session`",
        ));
    }
    let non_empty = |field: &str, v: &str| {
        if v.is_empty() {
            Err(ApiError::bad_request(
                "invalid_request",
                format!("`{field}` must not be empty"),
            ))
        } else {
            Ok(())
        }
    };
    if let Some(user) = &body.user {
        non_empty("user", user)?;
        return Ok((
            LeaseSelector::Subject(user.clone()),
            json!({ "user": user }),
        ));
    }
    if let Some(chain) = &body.chain_id {
        non_empty("chain_id", chain)?;
        return Ok((
            LeaseSelector::Chain(LeaseId::new(chain.clone())),
            json!({ "chain_id": chain }),
        ));
    }
    let session = body.session.as_deref().unwrap_or_default();
    non_empty("session", session)?;
    // The raw id is a secret that grants use of the session: only its digest is looked up,
    // and only its audit tag is shown (the resolved chains are added by the caller).
    Ok((
        LeaseSelector::Session(session_digest(session)),
        json!({ "session_tag": session_tag(session) }),
    ))
}

/// For a session selector, add the chains the session resolves to (`chain_ids`, ordered by
/// server, one per upstream the session was opened with) to how the response shows it.
fn resolve_shown(
    tenant: &TenantState,
    selector: &LeaseSelector,
    shown: &mut Value,
) -> Result<(), AuditError> {
    if let LeaseSelector::Session(digest) = selector {
        let chains: Vec<LeaseId> = tenant
            .stores
            .leases
            .sessions(digest)?
            .into_iter()
            .map(|b| b.chain_id)
            .collect();
        shown["chain_ids"] = json!(chains);
    }
    Ok(())
}

/// The response of `POST /admin/leases/revoke`, each list cut at
/// [`MAX_SELECTOR_RESPONSE_IDS`].
fn selector_response(
    shown: Value,
    out: &SelectorRevocation,
    reason: Option<&str>,
    audit_id: Option<uuid::Uuid>,
    audit_pending: bool,
) -> Json<Value> {
    let list = |ids: &[LeaseId]| -> Vec<LeaseId> {
        ids.iter()
            .take(MAX_SELECTOR_RESPONSE_IDS)
            .cloned()
            .collect()
    };
    Json(json!({
        "selector": shown,
        "preview": reason.is_none(),
        "matched": list(&out.matched),
        "revoked": list(&out.revoked),
        "matched_count": out.matched.len(),
        "revoked_count": out.revoked.len(),
        "truncated": out.matched.len() > MAX_SELECTOR_RESPONSE_IDS
            || out.revoked.len() > MAX_SELECTOR_RESPONSE_IDS,
        "reason": reason,
        "audit_id": audit_id,
        "audit_pending": audit_pending,
    }))
}

/// `POST /admin/leases/revoke[?preview=true]` with `{"user": "..."}`, `{"chain_id": "..."}`
/// or `{"session": "..."}` (exactly one) and an optional `"reason"`: revoke every unrevoked
/// lease the selector names, each with the descendant cascade of
/// `POST /admin/leases/{id}/revoke`, in one transaction. An expired lease is matched too,
/// since `POST /token/renew` could bring it back while its token is valid.
///
/// - `user` matches the leases issued for that originating user (`sub`), under any issuer.
///   Leases registered by a server older than this route have no recorded subject and are
///   not matched; revoke them by `chain_id` or by id.
/// - `chain_id` matches that chain's first-hop lease and everything delegated from it. A
///   lease with a parent is not a chain id and matches nothing.
/// - `session` takes a raw MCP session id, hashes it ([`session_digest`]) and matches, as
///   `chain_id` would, the chain of each caller that opened the session through the proxy
///   (`RunState::record_session`, written when the proxy binds a new session for a verified
///   token). The response's `selector` is `{session_tag, chain_ids}`: the session's audit
///   tag and the resolved chains, never the id. A session the server never recorded (unknown,
///   or opened before this route existed) resolves to no chain and matches nothing.
///
/// Answers `{selector, preview, matched, revoked, matched_count, revoked_count, truncated,
/// reason, audit_id}`: `matched` the leases the selector named, `revoked` every lease that
/// changed (the matches first, then the cascade), each list cut at
/// [`MAX_SELECTOR_RESPONSE_IDS`]. Matching nothing is a 200 with empty lists. With
/// `preview=true` nothing is written, not even an audit record, and `revoked` is what a
/// revocation sent now would change (`reason` and `audit_id` are null).
///
/// A revocation appends one `admin.lease.revoke` record (kind `lease_revoke`) whose `leases`
/// holds the first [`MAX_SELECTOR_AUDIT_IDS`] revoked ids and whose arguments (stored as a
/// digest, like every admin record) are the selector, the reason, the count and whether the
/// list was cut. As with a single revocation, the revocation stands if the record cannot be
/// written; `audit_id` is then null.
///
/// # Errors
///
/// 400 `invalid_request` when the body is not the expected JSON, names none or more than one of
/// `user`, `chain_id` and `session`, gives an empty one, or gives a reason that is refused, and
/// 500 `server_error` when the lease store fails (nothing is revoked in either case). Where the
/// users of leases are sealed (ADR-0040), a revocation by `user` that needs a key it cannot have
/// is a 503 `encryption_key_unavailable`, a 410 `encryption_key_withdrawn` for one that was
/// withdrawn, or a 500 for one that is refused for what it is. When that is found first, nothing is revoked
/// ([`REVOKED_NOTHING_DETAIL`](crate::error::REVOKED_NOTHING_DETAIL)). When it is found
/// at the read of the keys that follows a revocation, what was revoked stays revoked
/// ([`REVOKED_IN_PART_DETAIL`](crate::error::REVOKED_IN_PART_DETAIL)), and the answer names no
/// lease. The audit record of the revocation names them, and the server's log (the `error` line
/// "a revocation by user did not finish"). On Postgres each try commits its record with its
/// revocation; on SQLite, and for a last try made when no such record could be written, a record
/// with the reason `admin_action_unfinished` follows. The leases are counted and are in a
/// `lease.revoked` notice either way.
///
/// Matching nothing and a failed audit append are not errors.
pub async fn revoke_by_selector(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Query(q): Query<SelectorRevokeQuery>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let body: SelectorRevokeBody = if body.is_empty() {
        SelectorRevokeBody::default()
    } else {
        super::parse_json(&body)?
    };
    let (selector, mut shown) = selector_of(&body)?;
    // A preview has no reason: nothing is written.
    let reason = reason_or(body.reason.filter(|_| !q.preview), "revoked", &who)?;
    let now = state.now();
    tenant
        .blocking(&state, move |state, tenant| {
            resolve_shown(tenant, &selector, &mut shown)?;
            let failed = |e| revocation_failed(&selector, e);
            let describe = |out: &SelectorRevocation| {
                let revoked = out.revoked.len() as u64;
                let audited: Vec<LeaseId> = out
                    .revoked
                    .iter()
                    .take(MAX_SELECTOR_AUDIT_IDS)
                    .cloned()
                    .collect();
                let listed = audited.len();
                let arguments = json!({
                    "selector": shown,
                    "reason": reason,
                    "revoked": revoked,
                    "listed": listed,
                    "truncated": out.revoked.len() > listed,
                });
                (audited, arguments, revoked)
            };
            let failed_revoking = |e: AuditError| {
                record_in_part(state, tenant, &who, &e, &describe, &shown, &reason, now);
                failed(e)
            };
            if q.preview {
                let leases = &tenant.stores.leases;
                let out = leases.preview_selected(&selector).map_err(failed)?;
                return Ok(selector_response(shown, &out, None, None, false));
            }
            // The revocation and its record commit together (one transaction on Postgres).
            // It stands even if it cannot be recorded (see `revoke_lease`).
            let unit = tenant.stores.recorded.begin_change();
            let out = match unit.revoke_selected(&selector, &reason, now) {
                Ok(out) => out,
                Err(e) => {
                    drop(unit);
                    return Err(failed_revoking(e));
                }
            };
            let (out, audit_id, audit_pending) = record_revocation(
                state,
                tenant.stores.recorded.as_pending(),
                &who,
                unit,
                out,
                &describe,
                &|pending, record| {
                    pending.revoke_selected_recorded(&selector, &reason, now, record)
                },
                &|| {
                    tenant
                        .stores
                        .leases
                        .revoke_selected(&selector, &reason, now)
                },
                now,
            )
            .map_err(failed_revoking)?;
            let revoked = out.revoked.len() as u64;
            state.metrics.leases_revoked(revoked);
            tracing::warn!(
                selector = %shown,
                reason = ?reason,
                matched = out.matched.len(),
                revoked,
                "leases revoked by selector"
            );
            notify_revoked(
                tenant,
                &who,
                &out.matched,
                &out.revoked,
                Some(shown.clone()),
                revoked,
                &reason,
                now,
                audit_id,
            );
            Ok(selector_response(
                shown,
                &out,
                Some(&reason),
                audit_id,
                audit_pending,
            ))
        })
        .await
}

/// The leases, arguments and count of a revocation by selector, for its record.
type Describe<'a> = &'a dyn Fn(&SelectorRevocation) -> (Vec<LeaseId>, Value, u64);

/// What a revocation by selector leaves to do when it fails with `e` after it revoked leases
/// ([`AuditError::RevokedInPart`]): every lease it revoked is counted and is in one
/// `lease.revoked` notice, since the same call made again finds them revoked. Those with no
/// record get one, with the reason [`REASON_ADMIN_ACTION_UNFINISHED`] and `"finished": false`
/// among its arguments; while the keys of the audit log cannot be used it holds its header only,
/// which is that of any revocation. Nothing is done for any other error.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_in_part(
    state: &AppState,
    tenant: &TenantState,
    who: &AdminIdentity,
    e: &AuditError,
    describe: Describe<'_>,
    shown: &Value,
    reason: &str,
    now: OffsetDateTime,
) {
    let AuditError::RevokedInPart {
        recorded,
        unrecorded,
        ..
    } = e
    else {
        return;
    };
    let all = [recorded.as_slice(), unrecorded].concat();
    if all.is_empty() {
        return;
    }
    let audit_id = (!unrecorded.is_empty())
        .then(|| {
            let (leases, mut arguments, _) = describe(&SelectorRevocation {
                matched: unrecorded.clone(),
                revoked: unrecorded.clone(),
            });
            arguments["finished"] = false.into();
            super::audit_taken_action(
                state,
                &tenant.stores.audit,
                who,
                "admin.lease.revoke",
                REASON_ADMIN_ACTION_UNFINISHED,
                leases,
                arguments,
                now,
                Slack::Use,
            )
        })
        .flatten();
    let revoked = all.len() as u64;
    state.metrics.leases_revoked(revoked);
    let selector = Some(shown.clone());
    notify_revoked(
        tenant, who, &all, &all, selector, revoked, reason, now, audit_id,
    );
}

/// Body of `POST /admin/budgets/refund`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefundBody {
    /// The decision whose run-limit charge to return: the id of the allowed call's decision
    /// record (the AuthZEN `context.decision_id`).
    pub decision_id: String,
    /// Why the charge is returned, for the audit record, with the rules of
    /// [`RevokeBody::reason`]. Default `refunded by admin`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /admin/budgets/refund` with `{"decision_id": "...", "reason": "..."}` (ADR-0010):
/// return to every run-limit counter what that decision charged, at most once, and append an
/// `admin` record (tool `admin.budget.refund`) naming the decision. For an allowed call whose
/// effect an operator knows did not happen; neither the agent nor the upstream can refund.
/// When the charge log has nothing for the decision, the audit log (append-only, every
/// decision kept unless the log was pruned past it, `[audit.retention]`) tells why
/// (`no_charge_refusal`): 410 `charge_pruned` when its record shows
/// a run-limit charge (the charge-log entry was pruned, `[leases] run_state_retention_seconds`,
/// only once the run's leases are gone), 404 `not_found` naming "charged nothing" or "unknown
/// decision" otherwise. 409 when it was already refunded. The run usage the
/// decision charged (run-limits design section 3.5) is returned too; `refunded` counts only
/// token-limit counters, so it is 0 for a call that charged usage alone.
///
/// The id of the follow-up `deny` that stopped an allowed call after its allow was recorded
/// (ADR-0037 section 11) refunds that allow: the refund, its record and the answer's
/// `decision_id` are the allow's, as if the allow's id had been given.
///
/// As with a revocation, the refund stands if its record cannot be written; the response
/// then carries `audit_id: null` and the failure is logged.
///
/// # Errors
///
/// 400 `invalid_request` when the body is not the expected JSON or its reason is refused (nothing
/// is refunded then); 404 `not_found` or 410 `charge_pruned` when the charge log has nothing for
/// the decision, as above; 409 `already_refunded` when it was refunded before; 503
/// `encryption_key_unavailable` when nothing can be said of the decision because its record is
/// sealed and the key cannot be had now; 410 `encryption_key_withdrawn` when that key was withdrawn; 500 `server_error` when that record
/// does not open for another reason, or the lease store or the audit lookup fails.
pub async fn refund_budget(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let body: RefundBody = super::parse_json(&body)?;
    let reason = reason_or(body.reason, "refunded", &who)?;
    let decision_id = body.decision_id;
    let now = state.now();
    tenant
        .blocking(&state, move |state, tenant| {
            // The refund and its record commit together (one transaction on Postgres).
            let unit = tenant.stores.recorded.begin_change();
            let (unit, decision_id, refunded) = match unit.refund(&decision_id, now) {
                Ok(n) => (unit, decision_id, n),
                // Why there is no charge is in the audit log; the rest is the central mapping
                // (409 `already_refunded` included).
                Err(AuditError::UnknownCharge(_)) => {
                    // The record can be sealed, and its key is then asked for: the unit ends
                    // first, whatever the store still holds for it. It changed nothing.
                    drop(unit);
                    let record = refunded_record(tenant, &decision_id)?;
                    // The follow-up `deny` of a call stopped after its allow (ADR-0037 section
                    // 11) charged nothing: refund the allow it names. Only a decision with no
                    // charge can be one, so no other refusal reads the audit log here.
                    let Some(allow) = record.as_ref().and_then(stopped_allow) else {
                        return Err(no_charge_refusal(tenant, &decision_id, record));
                    };
                    let unit = tenant.stores.recorded.begin_change();
                    match unit.refund(&allow, now) {
                        Ok(n) => (unit, allow, n),
                        Err(AuditError::UnknownCharge(_)) => {
                            drop(unit);
                            let record = refunded_record(tenant, &allow)?;
                            return Err(no_charge_refusal(tenant, &allow, record));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) => return Err(e.into()),
            };
            let audit_id = record_refund(
                state,
                tenant,
                &who,
                unit,
                &decision_id,
                &reason,
                refunded,
                now,
            )?;
            state.metrics.budget_refunded(RefundSource::Operator);
            tracing::warn!(decision = ?decision_id, reason = ?reason, refunded, "budget refunded");
            Ok(Json(json!({
                "decision_id": decision_id,
                "refunded": refunded,
                "reason": reason,
                "audit_id": audit_id,
            })))
        })
        .await
}

/// Commit the unit of an operator's refund with its record (tool `admin.budget.refund`, no
/// checkpoint slack), and answer the record's id. A refund widens what a run may spend, so
/// where the two can commit together (Postgres) a refund without its record is not applied:
/// the answer is [`super::not_audited`]'s (`admin_action_not_audited`, 503 at the log's
/// bound), with nothing refunded unless the commit's outcome is unknown. On SQLite the refund
/// is in the store once the unit's write succeeded and stands without its record (ADR-0035):
/// the record it would have had is logged and counted, and the id is `None`.
#[allow(clippy::too_many_arguments)]
fn record_refund(
    state: &AppState,
    tenant: &TenantState,
    who: &AdminIdentity,
    unit: Box<dyn attenuo_audit::ChangeUnit + '_>,
    decision_id: &str,
    reason: &str,
    refunded: u64,
    now: OffsetDateTime,
) -> Result<Option<uuid::Uuid>, ApiError> {
    const TOOL: &str = "admin.budget.refund";
    let arguments = json!({ "decision_id": decision_id, "reason": reason, "refunded": refunded });
    let record = super::admin_record(
        who,
        TOOL,
        Decision::Allow,
        REASON_ADMIN_ACTION,
        Vec::new(),
        arguments.clone(),
        now,
    );
    let id = record.id;
    let logged = serde_json::to_string(&record).unwrap_or_default();
    match super::commit_recorded(state, unit, vec![record], ChainOptions::default()) {
        Ok(_) => Ok(Some(id)),
        // A node that no longer leads answers as such (`503 not_leader`): the refund is for
        // the leader to make.
        Err(failed)
            if matches!(
                failed.error,
                AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. }
            ) =>
        {
            Err(ApiError::from(failed.error))
        }
        Err(failed) if tenant.stores.recorded.atomic() => {
            Err(super::not_audited(TOOL, &ApiError::from(failed.error)))
        }
        Err(failed) => {
            super::log_unaudited(
                &state.metrics,
                who,
                TOOL,
                &arguments,
                &logged,
                &failed.error,
            );
            Ok(None)
        }
    }
}

/// The audit record of the decision `id`, which has no entry in the charge log: `None` when no
/// record has the id, or it is no UUID. The record of a decision is opened when it is sealed
/// (ADR-0040): what it charged, and the allow it stopped, are not in its clear header. Of any
/// other kind the header is enough, since only a decision charges.
///
/// A key service may be asked, so the caller holds no unit of the store.
///
/// # Errors
///
/// A sealed decision whose key cannot be used says nothing of a charge, so the refund has no
/// answer: 503 `encryption_key_unavailable`, 410 `encryption_key_withdrawn` when the key was
/// withdrawn, or 500 when the record does not open. 500 when the log cannot be read.
fn refunded_record(tenant: &TenantState, id: &str) -> Result<Option<DecisionRecord>, ApiError> {
    // Records store the hyphenated lower-case form.
    let Ok(id) = uuid::Uuid::parse_str(id) else {
        return Ok(None);
    };
    let audit = &*tenant.stores.audit;
    let entry = audit
        .entry_by_record_id(&id.to_string())
        .map_err(ApiError::internal)?;
    match entry {
        Some(e) if e.record.kind == RecordKind::Decision => {
            Ok(Some(Opener::new(audit).record(&e)?))
        }
        other => Ok(other.map(|e| e.record)),
    }
}

/// The allow that `record` stopped, when it is the follow-up `deny` the lease re-check after the
/// append writes for a call stopped after its allow (ADR-0037 section 11): a `decision` record
/// whose `decision_id` names the allow. `None` for any other record.
fn stopped_allow(record: &DecisionRecord) -> Option<String> {
    (record.kind == RecordKind::Decision && record.decision == Decision::Deny)
        .then_some(record.decision_id)
        .flatten()
        .map(|allow| allow.to_string())
}

/// The refusal of a refund whose decision has no entry in the charge log, told apart by the
/// decision's audit `record` ([`refunded_record`]), which outlives the charge log:
///
/// - the record carries `budget.charged` (the allowed call charged run-limit counters): the
///   entry can only have gone by run-state pruning, so 410 `charge_pruned`;
/// - an allowed decision whose `usage` carries `user_window` charged per-user windows, which
///   go only by their own retention: 410 `charge_pruned`;
/// - an allowed decision with `usage` and no `budget.charged` charged run usage only, which
///   is dropped when its run's root lease is revoked as well as when it is pruned: 404
///   `not_found` saying so (the two cannot be told apart from the record);
/// - any other record charged nothing: 404 `not_found`, "charged nothing";
/// - no record with that id (or not a UUID): 404 `not_found`, "unknown decision", naming the
///   prune boundary when the audit log was pruned (`[audit.retention]`).
///
/// Reads only; nothing is audited for the refusal. A failed audit read is a 500.
fn no_charge_refusal(
    tenant: &TenantState,
    decision_id: &str,
    record: Option<DecisionRecord>,
) -> ApiError {
    let Some(record) = record else {
        return match tenant.stores.audit.newest_anchor() {
            Ok(Some(a)) => ApiError::not_found(format!(
                "unknown decision `{decision_id}`: no audit record has this id; nothing to \
                 refund. The audit log was pruned through seq {} at {}: a record written \
                 before then is not in the log and may be in the prune's archive",
                a.anchor.through_seq, a.anchor.at
            )),
            Ok(None) => ApiError::not_found(format!(
                "unknown decision `{decision_id}`: no audit record has this id; nothing to refund"
            )),
            Err(e) => ApiError::internal(e),
        };
    };
    let decided = record.kind == RecordKind::Decision && record.decision.is_allow();
    if decided
        && record
            .budget
            .as_ref()
            .is_some_and(|b| !b.charged.is_empty())
    {
        ApiError::new(
            StatusCode::GONE,
            CHARGE_PRUNED,
            format!(
                "the charge of decision `{decision_id}` was pruned: its run's leases are gone \
                 and the charge is older than [leases] run_state_retention_seconds, so it can \
                 no longer be refunded (its audit record keeps what it charged)"
            ),
        )
    } else if decided && record.usage.is_some_and(|u| u.user_window.is_some()) {
        // Per-user windows are kept apart from the run and pruned only after their window
        // ended (`[leases] user_window_retention_seconds`), never at revocation.
        ApiError::new(
            StatusCode::GONE,
            CHARGE_PRUNED,
            format!(
                "the per-user window charge of decision `{decision_id}` was pruned: its window \
                 ended longer ago than [leases] user_window_retention_seconds, so it can no \
                 longer be refunded (its audit record keeps what the windows held)"
            ),
        )
    } else if decided && record.usage.is_some() {
        ApiError::not_found(format!(
            "decision `{decision_id}` charged no run limit, only run usage, which is no longer \
             recorded (dropped when its run was revoked, or pruned past [leases] \
             run_state_retention_seconds); nothing to refund"
        ))
    } else {
        ApiError::not_found(format!(
            "decision `{decision_id}` charged nothing: its audit record shows no run limit or \
             run usage charged; nothing to refund"
        ))
    }
}

/// `error` of a refund whose charge was pruned from the charge log (410).
pub const CHARGE_PRUNED: &str = "charge_pruned";

/// `GET /admin/leases/{lease_id}`: the lease's registry row and whether it is active now.
///
/// # Errors
///
/// 404 `not_found` when the registry has no such lease, and 500 `server_error` when the lease store
/// fails.
pub async fn lease_status(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let lease_id = param(&mut params, "lease_id")?;
    let lease = LeaseId::new(lease_id);
    tenant
        .blocking(&state, move |state, tenant| {
            let row = tenant
                .stores
                .leases
                .get(&lease)?
                .ok_or_else(|| AuditError::UnknownLease(lease.0.clone()))?;
            let fmt = |t: time::OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
            // The store's answer, and the hold this server keeps after an undo that failed
            // (`authz::quarantine`): together they are what the lease check sees.
            let now = state.now();
            let held = tenant.pipeline.quarantine().lease_held(&lease, now);
            let active = tenant.stores.leases.is_active(&lease, now)? && !held;
            Ok(Json(json!({
                "lease_id": lease,
                "active": active,
                "held": held,
                "parent": row.parent,
                "expires_at": fmt(row.expires_at),
                "revoked_at": row.revoked_at.map(fmt),
                "revoke_reason": shown_reason(row.revoke_reason.as_deref()),
            })))
        })
        .await
}

/// Leases `GET /admin/leases/{id}/tree` lists when the request names no `max_nodes`.
pub const DEFAULT_TREE_NODES: usize = 1000;
/// Most leases `GET /admin/leases/{id}/tree` lists, whatever `max_nodes` asks for. Bounds the
/// response and the issuance lookup; `would_revoke` still counts the whole subtree.
pub const MAX_TREE_NODES: usize = 10_000;

/// Query of `GET /admin/leases/{lease_id}/tree`.
#[derive(Debug, Deserialize)]
pub struct TreeQuery {
    /// Most nodes to list (default [`DEFAULT_TREE_NODES`], clamped to 1..=[`MAX_TREE_NODES`]).
    pub max_nodes: Option<usize>,
}

/// The parts of a view that can be sealed (ADR-0040): once a key for one cannot be used, the
/// others are left out too and no key is asked for again, so that the view is answered, and
/// waits for the key service once.
struct SealedParts {
    keys_unavailable: bool,
}

impl SealedParts {
    /// What `read` answers, or `None` while a key it needs cannot be used.
    fn read<T>(
        &mut self,
        read: impl FnOnce() -> Result<T, AuditError>,
    ) -> Result<Option<T>, AuditError> {
        if self.keys_unavailable {
            return Ok(None);
        }
        match read() {
            Err(e) if e.is_key_unusable() => {
                tracing::warn!(error = %e, "a lease tree is shown without its sealed values");
                self.keys_unavailable = true;
                Ok(None)
            }
            done => done.map(Some),
        }
    }
}

/// `GET /admin/leases/{lease_id}/tree?max_nodes=`: a dry-run revocation. Answers
/// `{root, ancestors, nodes, would_revoke, truncated, user_windows}`:
///
/// - `nodes`: the lease, then everything delegated from it, breadth-first, at most
///   `max_nodes`; `truncated` says the cap cut the list short.
/// - `ancestors`: the leases it was delegated from, nearest first, ending at `root`, the
///   chain's first hop (also the audit `chain_id`).
/// - `would_revoke`: how many leases `POST /admin/leases/{lease_id}/revoke` would revoke if
///   sent now, counted over the whole subtree with the same query the revocation runs.
/// - `user_windows`: the run's originating user's per-user windows (run limits phase 3) for
///   the tools the run used, read at `root` (see `run_user_windows`); null for a run whose
///   root lease has no recorded issuer (issued before schema version 4).
///
/// Each node carries its registry row, whether it is active now, `chain_id` (the chain's
/// first-hop lease, the same as `root`; the selector `POST /admin/leases/revoke` takes),
/// `subject` (the originating user recorded at issue,
/// [`LeaseRegistry::subject`], read for all nodes in
/// one store call; null for a lease registered before subjects were recorded),
/// `agent`, `issued_at` and `issued_seq` from the audit record that issued it (null when none
/// is found), and `budget`, the hop's run limits and what is left of them (see `hop_budget`;
/// null when the hop has no limits and nothing was charged under its lease). Nothing is
/// written, not even an audit record: this is a read like `GET /admin/leases/{id}`.
///
/// Where these values are sealed (ADR-0040) and a key cannot be used now, the tree is answered
/// all the same, since it is how an operator sees what is revoked: `keys_unavailable` is then
/// `true` (the member is absent otherwise), a sealed reason is
/// [`REASON_KEY_UNAVAILABLE`](attenuo_audit::value_seal::REASON_KEY_UNAVAILABLE), and a
/// `subject`, an `agent`, a `budget` and `user_windows` may be null although there is one.
///
/// An issuance record whose own key was withdrawn, or that does not open, leaves only its hop's
/// `agent` null. `agents_unopened` then lists it as `{lease_id, unopened}`, with `unopened` as in
/// an opened copy: `key_withdrawn` or `not_opened`. The member is absent when there is none.
///
/// # Errors
///
/// 404 `not_found` when the registry has no such lease, and 500 `server_error` when the lease store
/// or the audit log fails.
pub async fn lease_tree(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    Query(q): Query<TreeQuery>,
) -> Result<Json<Value>, ApiError> {
    let lease_id = param(&mut params, "lease_id")?;
    let max_nodes = q
        .max_nodes
        .unwrap_or(DEFAULT_TREE_NODES)
        .clamp(1, MAX_TREE_NODES);
    let lease = LeaseId::new(lease_id);
    tenant
        .blocking(&state, move |state, tenant| {
            let tree = tenant
                .stores
                .leases
                .subtree(&lease, max_nodes)?
                .ok_or_else(|| AuditError::UnknownLease(lease.0.clone()))?;
            let root = tree.root().clone();
            // Every lease here descends from `root`, so one indexed lookup by `chain_id`
            // finds all their issuance records.
            let wanted: Vec<&LeaseId> = tree
                .ancestors
                .iter()
                .chain(&tree.nodes)
                .map(|n| &n.id)
                .collect();
            let issued: BTreeMap<LeaseId, AuditEntry> = tenant
                .stores
                .audit
                .issuance_records(&root.0, &wanted)?
                .into_iter()
                .filter_map(|e| Some((e.record.leases.last()?.clone(), e)))
                .collect();
            // The originating user of every listed lease, in one store call however long
            // the list is. Leases registered before subjects were recorded have none.
            let mut sealed = SealedParts {
                keys_unavailable: tree.keys_unavailable,
            };
            let subjects = sealed
                .read(|| tenant.stores.leases.subjects(&wanted))?
                .unwrap_or_default();
            let now = state.now();
            let fmt = |t: time::OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
            let budgets: BTreeMap<&LeaseId, Value> = tree
                .ancestors
                .iter()
                .chain(&tree.nodes)
                .map(|n| {
                    let budget =
                        sealed.read(|| hop_budget(tenant.stores.leases.as_ref(), &n.id))?;
                    Ok((&n.id, budget.unwrap_or_default()))
                })
                .collect::<Result<_, AuditError>>()?;
            let engine = tenant.pipeline.policy_snapshot();
            let user_windows = sealed
                .read(|| {
                    run_user_windows(
                        tenant.stores.leases.as_ref(),
                        engine.user_window_kinds(),
                        &root,
                        now,
                        MAX_TREE_WINDOWS,
                    )
                })?
                .unwrap_or_default();
            // The clear header of a sealed record has the lease and the time. Its agents are
            // tags there, so the record is opened for them. One that does not open leaves out
            // its own agent only: the tree says what a revocation reaches.
            let mut opener = Opener::new(&*tenant.stores.audit);
            let mut agents: BTreeMap<&LeaseId, AgentId> = BTreeMap::new();
            let mut agents_unopened: Vec<Value> = Vec::new();
            for (lease, e) in &issued {
                match sealed.read(|| opener.open(e))? {
                    Some(Ok(mut record)) => agents.extend(record.agents.pop().map(|a| (lease, a))),
                    Some(Err(why)) => {
                        agents_unopened.push(json!({"lease_id": lease, "unopened": why.as_str()}));
                    }
                    None => {}
                }
            }
            if let Some(first) = agents_unopened.first() {
                tracing::warn!(
                    leases = agents_unopened.len(),
                    %first,
                    "a lease tree is shown without agents: the records that issued the leases \
                     do not open"
                );
            }
            let node = |n: &LeaseNode| {
                let issuance = issued.get(&n.id);
                let held = tenant.pipeline.quarantine().lease_held(&n.id, now);
                json!({
                    "budget": budgets.get(&n.id).cloned().unwrap_or(Value::Null),
                    "lease_id": n.id,
                    "chain_id": root,
                    "subject": subjects.get(&n.id),
                    "parent": n.row.parent,
                    "expires_at": fmt(n.row.expires_at),
                    "revoked_at": n.row.revoked_at.map(fmt),
                    "revoke_reason": shown_reason(n.row.revoke_reason.as_deref()),
                    "active": n.row.is_active(now) && !held,
                    "held": held,
                    "agent": agents.get(&n.id),
                    "issued_at": issuance.map(|e| fmt(e.record.at)),
                    "issued_seq": issuance.map(|e| e.seq),
                })
            };
            let mut answer = json!({
                "root": root,
                "ancestors": tree.ancestors.iter().map(node).collect::<Vec<_>>(),
                "nodes": tree.nodes.iter().map(node).collect::<Vec<_>>(),
                "would_revoke": tree.would_revoke,
                "truncated": tree.truncated,
                "user_windows": user_windows,
            });
            if sealed.keys_unavailable {
                answer["keys_unavailable"] = json!(true);
            }
            if !agents_unopened.is_empty() {
                answer["agents_unopened"] = json!(agents_unopened);
            }
            Ok(Json(answer))
        })
        .await
}

/// Most entries `user_windows.windows` of `GET /admin/leases/{id}/tree` lists: the tree's own
/// cap, [`MAX_TREE_NODES`]. A run that used more tools than that (times the kinds kept) gets
/// the first ones by tool and `truncated` set.
pub const MAX_TREE_WINDOWS: usize = MAX_TREE_NODES;

/// The `user_windows` member of a lease tree (run limits phase 3, step 2): the per-user
/// windows of the run whose first-hop lease is `root`, as policies read them now. `null` when
/// the store has no issuer for `root` (a lease issued before schema version 4, or by a store
/// that keeps none): the windows are keyed by issuer and subject, and the issuer is never
/// guessed. Else `{windows: [..], truncated}`:
///
/// - `windows`: for each tool the run has run usage of (the `usage` of its root lease's
///   budget, so the tools of destructive calls it was allowed), and each window kind a loaded
///   policy reads (`kinds`, hour before day), the window holding `now`: `{tool, kind, start,
///   calls, amount}`. `start` is the window's start in UTC (RFC 3339); `calls` and `amount`
///   are what the window holds for every run of the user, this one and others. Ordered by
///   tool, then kind. Empty when the run has no usage (none yet, or it was revoked, which
///   deletes run usage but never a window) or no policy reads a window.
/// - `truncated`: the list stopped at `max` ([`MAX_TREE_WINDOWS`]).
///
/// Read only. The user's digest is never shown, and neither is the issuer: the user is the
/// `subject` the tree's nodes already carry.
fn run_user_windows(
    leases: &dyn attenuo_audit::TenantLeaseStore,
    kinds: &[attenuo_core::WindowKind],
    root: &LeaseId,
    now: OffsetDateTime,
    max: usize,
) -> Result<Value, AuditError> {
    let Some((issuer, subject)) = leases.originating_user(root)? else {
        return Ok(Value::Null);
    };
    let tools: std::collections::BTreeSet<String> = leases
        .budget_summary(root)?
        .into_iter()
        .filter(|c| c.kind.starts_with("usage_"))
        .map(|c| c.arg)
        .collect();
    let mut kinds = kinds.to_vec();
    kinds.sort();
    let mut shown: Vec<(&str, attenuo_core::WindowKind)> = Vec::new();
    let mut truncated = false;
    'tools: for tool in &tools {
        for &kind in &kinds {
            if shown.len() == max {
                truncated = true;
                break 'tools;
            }
            shown.push((tool, kind));
        }
    }
    let charges: Vec<attenuo_core::WindowCharge> = shown
        .iter()
        .flat_map(|&(tool, kind)| {
            [
                attenuo_core::WindowMeasure::Calls,
                attenuo_core::WindowMeasure::Amount,
            ]
            .map(|measure| attenuo_core::WindowCharge {
                issuer: issuer.clone(),
                subject: subject.clone(),
                kind,
                start: kind.start_of(now),
                tool: tool.to_owned(),
                measure,
                amount: 0,
            })
        })
        .collect();
    let used = if charges.is_empty() {
        Vec::new()
    } else {
        leases.window_used(&charges)?
    };
    let windows: Vec<Value> = shown
        .iter()
        .zip(used.chunks(2))
        .map(|(&(tool, kind), u)| {
            let start = OffsetDateTime::from_unix_timestamp(kind.start_of(now))
                .ok()
                .and_then(|t| t.format(&Rfc3339).ok());
            json!({
                "tool": tool,
                "kind": kind.as_str(),
                "start": start,
                "calls": u.first().copied().unwrap_or(0),
                "amount": u.get(1).copied().unwrap_or(0),
            })
        })
        .collect();
    Ok(json!({"windows": windows, "truncated": truncated}))
}

/// The `budget` member of a lease tree node (run limits, ADR-0010): `null` when the hop has no
/// recorded limits and nothing was charged under its lease, else
/// `{recorded, limits: [..], usage: [..]}`:
///
/// - `recorded`: the server kept the hop's limits when it issued the token (leases issued by
///   an older version have counters but no recorded limits, so their `max` is null).
/// - `limits`: one entry per limit, `{cap, server, tool, kind, arg, max, used, remaining,
///   values}`. `arg` is null for `calls` and `arg#host` for a derived value. `used` is what
///   the counter holds: calls, the sum, for `distinct` how many values were seen, and for
///   `calls_per` the most calls any one value has had (`values` says how many values were
///   seen). `remaining` is `max - used` (for `calls_per`, what the most used value has left).
/// - `usage`: on a run's root lease, the run's usage per destructive tool, `{tool, calls,
///   amount, destinations}`.
///
/// Read only; value hashes are never shown.
fn hop_budget(leases: &dyn RunLimits, lease: &LeaseId) -> Result<Value, AuditError> {
    let recorded = leases.hop_limits(lease)?;
    let counters = leases.budget_summary(lease)?;
    if recorded.is_none() && counters.is_empty() {
        return Ok(Value::Null);
    }
    let find = |cap: usize, kind: &str, arg: &str| {
        counters
            .iter()
            .find(|c| c.cap == cap && c.kind == kind && c.arg == arg)
    };
    let entry = |cap: usize,
                 server: Option<&str>,
                 tool: Option<&str>,
                 kind: &str,
                 arg: Option<String>,
                 max: Option<u64>| {
        let row = find(cap, kind, arg.as_deref().unwrap_or(""));
        let used = row.map_or(0, |r| r.used);
        let mut v = json!({
            "cap": cap,
            "server": server,
            "tool": tool,
            "kind": kind,
            "arg": arg,
            "max": max,
            "used": used,
            "remaining": max.map(|m| m.saturating_sub(used)),
        });
        if kind == "calls_per" {
            v["values"] = row.map_or(0, |r| r.values).into();
        }
        v
    };
    let mut limits = Vec::new();
    match &recorded {
        Some(hop) => {
            for h in hop {
                let (s, t, l) = (Some(h.server.as_str()), Some(h.tool.as_str()), &h.limits);
                if let Some(max) = l.calls {
                    limits.push(entry(h.cap, s, t, "calls", None, Some(max)));
                }
                for (kind, a) in [
                    ("sum", &l.sum),
                    ("calls_per", &l.calls_per),
                    ("distinct", &l.distinct),
                ] {
                    if let Some(a) = a {
                        limits.push(entry(h.cap, s, t, kind, Some(a.counted()), Some(a.max)));
                    }
                }
            }
        }
        None => {
            for c in counters.iter().filter(|c| !c.kind.starts_with("usage_")) {
                let arg = (!c.arg.is_empty()).then(|| c.arg.clone());
                limits.push(entry(c.cap, None, None, &c.kind, arg, None));
            }
        }
    }
    let mut usage: BTreeMap<&str, Value> = BTreeMap::new();
    for c in counters.iter().filter(|c| c.kind.starts_with("usage_")) {
        let u = usage
            .entry(c.arg.as_str())
            .or_insert_with(|| json!({"tool": c.arg, "calls": 0, "amount": 0, "destinations": 0}));
        match c.kind.as_str() {
            "usage_calls" => u["calls"] = c.used.into(),
            "usage_amount" => u["amount"] = c.used.into(),
            _ => u["destinations"] = c.values.into(),
        }
    }
    Ok(json!({
        "recorded": recorded.is_some(),
        "limits": limits,
        "usage": usage.into_values().collect::<Vec<_>>(),
    }))
}

/// Most seqs one filtered `GET /admin/audit` page reads. `agent`, `lease`, `since` and
/// `until` cannot use an index, so without a bound one request could read the whole log. A
/// page that reaches the bound before it fills comes back short (possibly empty) with
/// `next_cursor` set, and the client keeps paging. Unfiltered pages need no bound: they read
/// exactly the rows they return.
pub const MAX_AUDIT_SCAN: u64 = 50_000;

/// Query string of `GET /admin/audit`. Every field is optional.
#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    /// Lowest seq to return (default 1), as `from` of `GET /admin/audit/export`.
    pub from: Option<u64>,
    /// Highest seq to return (default: the head), as `to` of `GET /admin/audit/export`.
    pub to: Option<u64>,
    /// Removed: refused with a message pointing at `cursor` and `to`.
    pub before: Option<String>,
    /// The `next_cursor` of the previous page ([`super::page`]).
    pub cursor: Option<String>,
    /// Page size (default [`DEFAULT_AUDIT_PAGE`], at most [`MAX_AUDIT_PAGE`]).
    pub limit: Option<usize>,
    /// `asc` (oldest first, the default) or `desc` (newest first).
    pub order: Option<String>,
    /// Record kinds, comma-separated (`decision,exchange`).
    pub kind: Option<String>,
    /// `allow` or `deny`.
    pub decision: Option<String>,
    /// The record's `reason`.
    pub reason: Option<String>,
    /// The record's `originating_subject`.
    pub subject: Option<String>,
    /// An agent in the record's `agents`.
    pub agent: Option<String>,
    /// A lease in the record's `leases`.
    pub lease: Option<String>,
    /// The record's `server`.
    pub server: Option<String>,
    /// The record's `tool`.
    pub tool: Option<String>,
    /// The record's `chain_id`.
    pub chain_id: Option<String>,
    /// The record's `arguments_digest`: 64 hex digits in lower case.
    pub arguments_digest: Option<String>,
    /// Records at or after this RFC 3339 time.
    pub since: Option<String>,
    /// Records strictly before this RFC 3339 time.
    pub until: Option<String>,
}

/// The filter part of an [`AuditQuery`]. 400 `invalid_request` for an unknown kind or
/// decision, a time that is not RFC 3339, or an empty value.
fn entry_filter(q: &AuditQuery) -> Result<EntryFilter, ApiError> {
    let text = |name: &str, v: &Option<String>| -> Result<Option<String>, ApiError> {
        match v.as_deref() {
            Some("") => Err(ApiError::bad_request(
                "invalid_request",
                format!("`{name}` must not be empty"),
            )),
            other => Ok(other.map(str::to_string)),
        }
    };
    let time = |name: &str, v: &Option<String>| -> Result<Option<OffsetDateTime>, ApiError> {
        text(name, v)?
            .map(|s| {
                OffsetDateTime::parse(&s, &Rfc3339).map_err(|_| {
                    ApiError::bad_request(
                        "invalid_request",
                        format!("`{name}` must be an RFC 3339 time"),
                    )
                })
            })
            .transpose()
    };
    let kinds = match text("kind", &q.kind)? {
        None => Vec::new(),
        Some(list) => list
            .split(',')
            .map(|k| k.trim().parse::<RecordKind>())
            .collect::<Result<_, String>>()
            .map_err(|e| ApiError::bad_request("invalid_request", e))?,
    };
    let decision = match text("decision", &q.decision)?.as_deref() {
        None => None,
        Some("allow") => Some(Decision::Allow),
        Some("deny") => Some(Decision::Deny),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "`decision` must be `allow` or `deny`",
            ))
        }
    };
    Ok(EntryFilter {
        kinds,
        decision,
        reason: text("reason", &q.reason)?,
        subject: text("subject", &q.subject)?,
        agent: text("agent", &q.agent)?.map(AgentId::new),
        lease: text("lease", &q.lease)?.map(LeaseId::new),
        server: text("server", &q.server)?,
        tool: text("tool", &q.tool)?,
        chain_id: text("chain_id", &q.chain_id)?,
        arguments_digest: text("arguments_digest", &q.arguments_digest)?,
        since: time("since", &q.since)?,
        until: time("until", &q.until)?,
    })
}

/// `GET /admin/audit`: a page of audit entries, oldest first by default, as
/// `{entries, next_cursor, head}`. Paging is the one style of [`super::page`].
///
/// - `from` and `to` (inclusive seqs, default the whole log) select a range, as on
///   `GET /admin/audit/export`; they are filters, not page links.
/// - `order=asc` (default) returns the range oldest first, `order=desc` newest first.
/// - `cursor` continues where the previous page's `next_cursor` points; `next_cursor` is null
///   once the range has been read (oldest first: up to the head as it was when the page was
///   read; a later request with `from` just above the last seq reads what was appended since).
/// - Filters (`kind`, `decision`, `reason`, `subject`, `agent`, `lease`, `server`, `tool`,
///   `chain_id`, `arguments_digest`, `since`, `until`) keep only matching entries; all are
///   exact matches. A filtered page reads at most [`MAX_AUDIT_SCAN`] seqs, so it can come back
///   short, even empty, with `next_cursor` set: keep paging until it is null.
///
/// The cursor's position is a seq, so entries appended while a client pages never shift the
/// ones it has not read: each is returned once. `head` is the newest seq (0 for an empty log);
/// reading it signs nothing, unlike `/admin/audit/checkpoint`. `first` is the first retained
/// seq: 1, or one above the boundary of a prune (`[audit.retention]`). A range or a cursor
/// below it is not refused: oldest first it starts at `first`, newest first it ends there.
///
/// A sealed entry (ADR-0040) is shown opened, or with its clear header when its key cannot be
/// used, and says which in its member `content` (the module `routes::shown_entry`). A page asks
/// for a bounded number of keys: when some of its entries are `not_asked`, `not_asked_cursor` is
/// the cursor of a page that starts at the first of them.
///
/// # Errors
///
/// 400 `invalid_cursor` for a cursor that is malformed, of another route or of the other
/// `order`; 400 `invalid_request` for an `order` other than `asc` or `desc`, a `limit` of 0 or
/// above [`MAX_AUDIT_PAGE`], `from` or `to` of 0, `to < from`, the removed `before`, or a
/// filter that is empty or does not parse (an unknown `kind`, a `decision` other than `allow`
/// or `deny`, a `since` or `until` that is not RFC 3339); 503 `overloaded` for a search by a
/// member that is stored sealed when too many other reads are asking for keys; 500 `server_error`
/// when the audit log fails.
pub async fn audit_range(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    audit_range_in(&state, ChainView::of_tenant(&tenant), q).await
}

/// [`audit_range`] on the chain `view`: the tenant's, or the platform's
/// (`GET /admin/platform/audit`).
pub(crate) async fn audit_range_in(
    state: &Arc<AppState>,
    tenant: ChainView,
    q: AuditQuery,
) -> Result<Json<Value>, ApiError> {
    if q.before.is_some() {
        return Err(page::removed(
            "before",
            "page with `cursor` (the `next_cursor` of the previous page) and select a range \
             with `from` and `to`",
        ));
    }
    let order = match q.order.as_deref() {
        None | Some("asc") => Order::Ascending,
        Some("desc") => Order::Descending,
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "`order` must be `asc` or `desc`",
            ))
        }
    };
    let dir = match order {
        Order::Ascending => page::Direction::Ascending,
        Order::Descending => page::Direction::Descending,
    };
    let filter = entry_filter(&q)?;
    let limit = page::limit(q.limit, DEFAULT_AUDIT_PAGE, MAX_AUDIT_PAGE)?;
    let cursor = page::decode(q.cursor.as_deref(), page::List::Audit, dir)?;
    let (lo, hi) = seq_range(q.from, q.to)?;
    // How many seqs a page may read past where it starts (see MAX_AUDIT_SCAN).
    let span = if filter.is_empty() {
        u64::MAX
    } else {
        MAX_AUDIT_SCAN - 1
    };
    // A search by a sealed member needs index keys, which may have to be asked for: it takes its
    // place before it reads. Any other page takes one when it has read a sealed entry.
    let readers = &state.encryption().readers;
    let by_tag = [&q.subject, &q.agent, &q.server, &q.tool];
    let by_tag = by_tag.iter().any(|f| f.is_some());
    let whose = tenant.tenant().map(|t| t.id().clone());
    let place = if by_tag {
        shown_entry::place_for_keys(state, &tenant).await?
    } else {
        None
    };
    let (entries, place, next, head, first) = tenant
        .blocking(state, move |_, tenant| {
            // Read before the entries: entries appended after it are outside this page.
            let head = tenant.audit.head()?.map_or(0, |h| h.seq);
            let end = hi.min(head);
            // Nothing below the first retained seq is read: a range or cursor below a prune
            // boundary starts there (ascending) or ends there (descending).
            let first = tenant.audit.first_retained_seq()?;
            let lo = lo.max(first);
            // One more than the page, to tell whether anything follows it.
            let fetch = limit + 1;
            let (mut entries, next) = match order {
                Order::Ascending => {
                    // The cursor is the first seq of this page.
                    let start = cursor.map_or(lo, |c| c.max(lo));
                    if start > end {
                        (Vec::new(), None)
                    } else {
                        let stop = start.saturating_add(span).min(end);
                        let entries = tenant
                            .audit
                            .entries_matching(start, stop, &filter, order, fetch)?;
                        let next = match entries.get(limit) {
                            Some(_) => Some(entries[limit - 1].seq + 1),
                            None => (stop < end).then_some(stop + 1),
                        };
                        (entries, next)
                    }
                }
                Order::Descending => {
                    // The cursor is the seq every entry of this page is below.
                    let top = cursor.map_or(end, |c| (c - 1).min(end));
                    if top < lo || top == 0 {
                        (Vec::new(), None)
                    } else {
                        let bottom = top.saturating_sub(span).max(lo);
                        let entries = tenant
                            .audit
                            .entries_matching(bottom, top, &filter, order, fetch)?;
                        let next = match entries.get(limit) {
                            Some(_) => Some(entries[limit - 1].seq),
                            None => (bottom > lo).then_some(bottom),
                        };
                        (entries, next)
                    }
                }
            };
            entries.truncate(limit);
            Ok::<_, attenuo_audit::AuditError>((entries, place, next, head, first))
        })
        .await?;
    let place = match place {
        None if entries.iter().any(AuditEntry::is_sealed) => readers.place(whose.as_ref()).await,
        place => place,
    };
    // Every read of the page is over: a key may have to come from a key service. The place is
    // the closure's, which runs on when the request is given up.
    let shown = tenant
        .blocking(state, move |_, tenant| {
            shown_entry::shown(&*tenant.audit, &entries, place.as_ref())
        })
        .await?;
    let mut body = json!({
        "entries": shown.entries,
        "next_cursor": next.map(|p| page::encode(page::List::Audit, dir, p)),
        "head": head,
        "first": first,
    });
    if let Some(seq) = shown.not_asked {
        // A cursor names the first seq of an ascending page, and the seq that every entry of a
        // descending one is below.
        let at = match order {
            Order::Ascending => seq,
            Order::Descending => seq + 1,
        };
        body["not_asked_cursor"] = json!(page::encode(page::List::Audit, dir, at));
    }
    Ok(Json(body))
}

/// `from` and `to` of `GET /admin/audit`, as an inclusive range (`to` defaults to the
/// largest seq).
fn seq_range(from: Option<u64>, to: Option<u64>) -> Result<(u64, u64), ApiError> {
    let bad = |m: &str| Err(ApiError::bad_request("invalid_request", m.to_string()));
    let lo = from.unwrap_or(1);
    let hi = to.unwrap_or(u64::MAX);
    if lo == 0 {
        return bad("`from` must be at least 1");
    }
    if hi == 0 {
        return bad("`to` must be at least 1");
    }
    if hi < lo {
        return bad("`to` must not be below `from`");
    }
    Ok((lo, hi))
}

/// The answer of `GET /admin/audit/verify`: the signed chain report, and the runs whose span
/// count differs from their span index.
#[derive(Debug, serde::Serialize)]
pub struct VerifyAnswer {
    /// The chain, checkpoint and anchor report. Its `ok` says whether the audit chain
    /// verifies, and nothing else: a wrong span count does not change it.
    #[serde(flatten)]
    pub report: SignedVerifyReport,
    /// Whether every run's recorded span count equals the rows of its span index
    /// (`span_count_mismatches` is empty).
    pub span_counts_ok: bool,
    /// Every run whose recorded span count (`run_span_counts`) differs from the rows of its
    /// span index, ordered by run; empty when they all agree. The next start of the server
    /// recounts them.
    pub span_count_mismatches: Vec<attenuo_audit::SpanCountMismatch>,
    /// This server's `[audit] checkpoint_every`: the interval of count checkpoints it signs
    /// now (0 when they are off), to compare `widest_checkpoint_gap` with. Stretches signed
    /// under an earlier setting may differ.
    pub checkpoint_every: u64,
}

/// `GET /admin/audit/verify`: walk the whole chain and verify every stored checkpoint
/// signature against the JWKS keys. Besides `entries`, `ok` and `first_bad_seq` the report has
/// `checkpoints`, `last_signed_seq`, `unsigned_tail`, `bad_checkpoints` and
/// `widest_checkpoint_gap` with this server's `checkpoint_every`, and, apart from the chain,
/// `span_counts_ok` and `span_count_mismatches`: the runs whose span count disagrees with
/// their span index. A wrong span count leaves `ok` as the chain has it, and so does a wide
/// stretch between checkpoints.
///
/// # Errors
///
/// 500 `server_error` when the audit log or the lease store cannot be read (a store fault, not
/// a broken chain: a break, a bad checkpoint or a wrong span count is reported in the answer).
pub async fn audit_verify(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<Json<VerifyAnswer>, ApiError> {
    audit_verify_in(&state, ChainView::of_tenant(&tenant)).await
}

/// [`audit_verify`] on the chain `view`. The platform chain is verified under the platform
/// key this node installed; it has no runs, so its span counts are always in agreement.
pub(crate) async fn audit_verify_in(
    state: &Arc<AppState>,
    view: ChainView,
) -> Result<Json<VerifyAnswer>, ApiError> {
    let answer = view
        .blocking(state, move |s, view| {
            let (keys, generation) = view.checkpoint_keys(s);
            #[cfg(test)]
            if view.tenant().is_none() {
                let hook = s
                    .platform_chain()
                    .after_verify_keys
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(h) = hook {
                    h();
                }
            }
            let mut report = view.audit.verify_chain_signed(&keys)?;
            // A key reload between taking the keys and reading the log can leave a checkpoint
            // signed by a key the snapshot does not hold yet: check once more with the keys
            // in force. A tenant's reload swaps the keys here before the chain's signer, so a
            // new generation says so. The platform key's reload puts the signer on the store
            // first and its keys here right after: a store whose signer the keys here lack
            // is in that moment, and the check waits for the reload to end.
            let (mut now, now_generation) = view.checkpoint_keys(s);
            let behind = view.tenant().is_none()
                && view
                    .audit
                    .checkpoint_signer_kid()
                    .is_some_and(|kid| !now.contains(&kid));
            if !report.ok && (now_generation != generation || behind) {
                if behind {
                    now = s.platform_chain().checkpoint_keys_settled().0;
                }
                report = view.audit.verify_chain_signed(&now)?;
            }
            let span_count_mismatches = match view.tenant() {
                Some(tenant) => tenant.stores.leases.span_count_mismatches()?,
                None => Vec::new(),
            };
            Ok::<_, attenuo_audit::AuditError>(VerifyAnswer {
                report,
                span_counts_ok: span_count_mismatches.is_empty(),
                span_count_mismatches,
                checkpoint_every: s.checkpoint_every,
            })
        })
        .await?;
    Ok(Json(answer))
}

/// `GET /admin/audit/checkpoint`: the signed checkpoint of the current head,
/// `{seq, head_hash, at, kid, signature}`. When the head has none yet, the audit log's signer
/// is asked for one and the request waits for it, at most `SIGNING_BUDGET` (2.5 s), so the
/// answer can be kept off-host and checked later with only the JWKS. When entries were
/// appended meanwhile, the answer may be a checkpoint of a later head, which covers this one.
/// `hash` repeats `head_hash` for clients written against the unsigned v0 response.
///
/// # Errors
///
/// 503 `signer_unavailable` when the signer gave no usable signature, or none within the
/// budget (nothing was signed; retry later). 500 `server_error` when the audit log cannot be
/// read or written, or when a stored checkpoint disagrees with the log at the head. (The audit
/// crate's `NoCheckpointSigner` maps there too, but the server always builds its sink with a
/// signer, so it cannot arise in practice.)
pub async fn audit_checkpoint(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<Json<Value>, ApiError> {
    audit_checkpoint_in(&state, ChainView::of_tenant(&tenant)).await
}

/// [`audit_checkpoint`] on the chain `view`.
pub(crate) async fn audit_checkpoint_in(
    state: &Arc<AppState>,
    view: ChainView,
) -> Result<Json<Value>, ApiError> {
    let cp = view
        .blocking(state, |s, view| view.audit.checkpoint_signed(s.now()))
        .await?;
    let mut v = serde_json::to_value(&cp).map_err(ApiError::internal)?;
    v["hash"] = Value::String(cp.head_hash.clone());
    Ok(Json(v))
}

/// The tool name `POST /admin/policies/reload` records ([`audit_admin`]).
const POLICY_RELOAD_TOOL: &str = "admin.policies.reload";

/// The body of the single-entry routes; the shape is described on [`audit_entry`].
fn entry_view(state: &AppState, view: &ChainView, entry: AuditEntry) -> Result<Value, ApiError> {
    let fmt = |t: time::OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
    let now = state.now();
    let mut lease_states = Vec::with_capacity(entry.record.leases.len());
    // The platform chain's records name no lease of any tenant: no lease store is read for
    // them, and `lease_states` stays empty.
    // Read together, so that a key that cannot be used is asked for once.
    let leases: Vec<&LeaseId> = entry.record.leases.iter().collect();
    let rows = match view.tenant() {
        Some(t) => t.stores.leases.rows(&leases)?,
        None => BTreeMap::new(),
    };
    let leases = view
        .tenant()
        .into_iter()
        .flat_map(|t| leases.iter().map(move |l| (t, *l)));
    for (tenant, lease) in leases {
        let state_of = match rows.get(lease) {
            None => json!({
                "lease_id": lease,
                "known": false,
                "active": false,
                "held": false,
                "parent": null,
                "expires_at": null,
                "revoked_at": null,
                "revoke_reason": null,
            }),
            Some(row) => json!({
                "lease_id": lease,
                "known": true,
                "active": tenant.stores.leases.is_active(lease, now)?
                    && !tenant.pipeline.quarantine().lease_held(lease, now),
                "held": tenant.pipeline.quarantine().lease_held(lease, now),
                "parent": row.parent,
                "expires_at": fmt(row.expires_at),
                "revoked_at": row.revoked_at.map(fmt),
                "revoke_reason": shown_reason(row.revoke_reason.as_deref()),
            }),
        };
        lease_states.push(state_of);
    }
    let covered = view.audit.checkpoint_covering(entry.seq)?;
    let shown = shown_entry::shown_alone(&*view.audit, &entry)?;
    let mut answer = json!({
        "entry": shown.entry,
        "lease_states": lease_states,
        "covered_by_checkpoint": covered,
    });
    // Left out, not null, when nobody can say: null says that there was no reload.
    if let Some(reloaded) = policy_reloaded_after(view, entry.seq, shown.keys_unavailable)? {
        answer["policy_reloaded_after"] = json!(reloaded);
    }
    Ok(answer)
}

/// The seq of the first successful policy reload after `seq` (`None` when there was none), or
/// `None` when that cannot be answered for want of a key: a sealed record is found by the tag of
/// its tool, which only the index key gives. With `keys_unavailable` no key is asked for again.
fn policy_reloaded_after(
    view: &ChainView,
    seq: u64,
    keys_unavailable: bool,
) -> Result<Option<Option<u64>>, AuditError> {
    if keys_unavailable {
        return Ok(None);
    }
    // A log with no keys looks at its clear records only, and would miss a sealed one.
    if !view.audit.seals_records() && view.audit.holds_sealed(seq, u64::MAX)? {
        return Ok(None);
    }
    let reload =
        view.audit
            .first_entry_after(seq, RecordKind::Admin, POLICY_RELOAD_TOOL, &Decision::Allow);
    match reload {
        Ok(found) => Ok(Some(found.map(|e| e.seq))),
        Err(AuditError::Sealing { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `GET /admin/audit/entries/{seq}`: one entry and its context, as
/// `{entry, lease_states, covered_by_checkpoint, policy_reloaded_after}`.
///
/// - `entry`: as `routes::shown_entry` shows it. A sealed entry is opened, and its member `content` says
///   so, or why it is not; `record` is then its clear header alone.
/// - `lease_states`: one object per lease in the record's chain, root first, as the lease
///   registry sees it now: `{lease_id, known, active, parent, expires_at, revoked_at,
///   revoke_reason}`. A lease the registry does not hold is `known: false, active: false`.
/// - `covered_by_checkpoint`: the oldest stored checkpoint at or after the entry's seq
///   (`{seq, head_hash, at, kid, signature}`), whose signature covers the entry through the
///   hash chain; null when the entry is newer than every checkpoint. It is read as stored:
///   `GET /admin/audit/verify` checks the signatures.
/// - `policy_reloaded_after`: the seq of the first successful policy reload recorded after
///   the entry, or null. When set, the policy in force now may not be the one that made the
///   decision. Left out when the log holds sealed records and a key to search them cannot be
///   used.
///
/// # Errors
///
/// 404 `not_found` when there is no entry at `seq`, 410 `audit_pruned` when `seq` is at or
/// below the boundary of a prune (the body adds `pruned_through`, `prune_seq` and `first`),
/// 503 `overloaded` when the records are stored sealed and too many other reads are asking for
/// keys (the module `routes::shown_entry`), and 500 `server_error` when the audit log or the lease
/// store fails.
pub async fn audit_entry(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    audit_entry_in(&state, ChainView::of_tenant(&tenant), params).await
}

/// [`audit_entry`] on the chain `view`.
pub(crate) async fn audit_entry_in(
    state: &Arc<AppState>,
    tenant: ChainView,
    mut params: HashMap<String, String>,
) -> Result<Json<Value>, ApiError> {
    let seq: u64 = param(&mut params, "seq")?.parse().map_err(|_| {
        ApiError::bad_request(
            "invalid_request",
            "the path parameter `seq` is not a valid u64",
        )
    })?;
    let place = shown_entry::place_for_keys(state, &tenant).await?;
    tenant
        .blocking(state, move |s, tenant| {
            // The closure's, which runs on when the request is given up.
            let _place = place;
            let Some(entry) = tenant.audit.entry_at(seq)? else {
                return Err(match tenant.audit.newest_anchor()? {
                    Some(a) if seq <= a.anchor.through_seq => ApiError::audit_pruned(
                        format!(
                            "the audit entry at seq {seq} was pruned: the log starts at seq {} \
                             (pruned through {} by the record at seq {})",
                            a.anchor.through_seq + 1,
                            a.anchor.through_seq,
                            a.anchor.prune_seq
                        ),
                        &a.anchor,
                    ),
                    _ => ApiError::not_found(format!("no audit entry at seq {seq}")),
                });
            };
            entry_view(s, tenant, entry).map(Json)
        })
        .await
}

/// `GET /admin/audit/records/{id}`: the entry whose record id is `id`, the UUID that proxy
/// denials and AuthZEN answers return as `decision_id` (shape as for
/// `/admin/audit/entries/{seq}`).
///
/// # Errors
///
/// 400 `invalid_request` when `id` is not a UUID, 404 `not_found` when no record has it (the
/// message names the prune boundary when the log was pruned: ids carry no time, so a pruned
/// id is not told apart), and 503 and 500 as on [`audit_entry`].
pub async fn audit_record(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    audit_record_in(&state, ChainView::of_tenant(&tenant), params).await
}

/// [`audit_record`] on the chain `view`.
pub(crate) async fn audit_record_in(
    state: &Arc<AppState>,
    tenant: ChainView,
    mut params: HashMap<String, String>,
) -> Result<Json<Value>, ApiError> {
    let id = param(&mut params, "id")?;
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ApiError::bad_request("invalid_request", "the record id must be a UUID"))?;
    let place = shown_entry::place_for_keys(state, &tenant).await?;
    tenant
        .blocking(state, move |s, tenant| {
            // As in `audit_entry_in`.
            let _place = place;
            // Records store the hyphenated lower-case form.
            let Some(entry) = tenant.audit.entry_by_record_id(&id.to_string())? else {
                // A record id carries no time, so a pruned id cannot be told from an unknown one.
                return Err(match tenant.audit.newest_anchor()? {
                    Some(a) => ApiError::not_found(format!(
                        "no audit record with id {id}; the log was pruned through seq {} at {}: \
                         a record written before then is not in the log and may be in the \
                         prune's archive",
                        a.anchor.through_seq, a.anchor.at
                    )),
                    None => ApiError::not_found(format!("no audit record with id {id}")),
                });
            };
            entry_view(s, tenant, entry).map(Json)
        })
        .await
}

/// Query string of `GET /admin/audit/checkpoints`.
#[derive(Debug, Default, Deserialize)]
pub struct CheckpointsQuery {
    /// Removed: refused with a message pointing at `cursor`.
    pub before: Option<String>,
    /// The `next_cursor` of the previous page ([`super::page`]).
    pub cursor: Option<String>,
    /// Page size (default [`DEFAULT_AUDIT_PAGE`], at most [`MAX_AUDIT_PAGE`]).
    pub limit: Option<usize>,
}

/// `GET /admin/audit/checkpoints?cursor=&limit=`: stored checkpoints, newest first, as
/// `{checkpoints, next_cursor}`; `next_cursor` fetches the next (older) page and is null after
/// the oldest. The cursor's position is a checkpoint seq, so checkpoints signed while a client
/// pages do not shift the older ones. Read-only: unlike `GET /admin/audit/checkpoint` it never
/// signs a new checkpoint.
///
/// # Errors
///
/// 400 `invalid_cursor` for a cursor that is malformed or of another route, 400
/// `invalid_request` for a `limit` of 0 or above [`MAX_AUDIT_PAGE`] or the removed `before`,
/// and 500 `server_error` when the audit log fails.
pub async fn audit_checkpoints(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Query(q): Query<CheckpointsQuery>,
) -> Result<Json<Value>, ApiError> {
    audit_checkpoints_in(&state, ChainView::of_tenant(&tenant), q).await
}

/// [`audit_checkpoints`] on the chain `view`.
pub(crate) async fn audit_checkpoints_in(
    state: &Arc<AppState>,
    tenant: ChainView,
    q: CheckpointsQuery,
) -> Result<Json<Value>, ApiError> {
    if q.before.is_some() {
        return Err(page::removed(
            "before",
            "page with `cursor` (the `next_cursor` of the previous page)",
        ));
    }
    let dir = page::Direction::Descending;
    let limit = page::limit(q.limit, DEFAULT_AUDIT_PAGE, MAX_AUDIT_PAGE)?;
    let before = page::decode(q.cursor.as_deref(), page::List::Checkpoints, dir)?;
    let mut checkpoints = tenant
        .blocking(state, move |_, tenant| {
            tenant
                .audit
                .checkpoints_before(before.unwrap_or(u64::MAX), limit + 1)
        })
        .await?;
    let next = (checkpoints.len() > limit).then(|| checkpoints[limit - 1].seq);
    checkpoints.truncate(limit);
    Ok(Json(json!({
        "checkpoints": checkpoints,
        "next_cursor": next.map(|p| page::encode(page::List::Checkpoints, dir, p)),
    })))
}

/// Middleware on every `/admin/*` route: `Cache-Control: no-store` (unless the handler chose
/// a cache policy itself) and `X-Content-Type-Options: nosniff`, so an admin answer is never
/// kept by a browser or proxy cache and a browser never renders one as anything but its
/// declared type. It wraps [`require_admin`], so the 401 and 403 answers carry them too.
pub async fn admin_response_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Entries read per blocking-pool hop while streaming an export.
const EXPORT_PAGE: usize = 500;

/// Query of `GET /admin/audit/export`: the range and the optional filters.
#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    /// First sequence number (default 1, or one above the boundary of a prune).
    pub from: Option<u64>,
    /// Last sequence number, inclusive (default: the head when the export starts).
    pub to: Option<u64>,
    /// Only records of this kind (`decision`, `tool_result`, `exchange`, `root_token`,
    /// `lease_renew`, `lease_revoke`, `admin`).
    pub kind: Option<String>,
    /// Only records of this delegation chain (the `chain_id` field).
    pub chain_id: Option<String>,
    /// Only records for this tool (the `tool` field, for example `token.exchange`).
    pub tool: Option<String>,
    /// Only records with this decision (`allow` or `deny`).
    pub decision: Option<String>,
    /// `true`: an opened copy, with the records of sealed entries in the clear
    /// (`routes::opened_export`).
    pub open: Option<bool>,
}

/// What an export holds: the seqs `from..=to`, and of those the entries `filter` keeps.
#[derive(Clone)]
pub(super) struct ExportRange {
    pub(super) from: u64,
    pub(super) to: u64,
    filter: attenuo_audit::RecordFilter,
    /// Where the log was pruned through as the export began.
    floor: Option<u64>,
}

impl ExportRange {
    /// The next entries from `next` on, at most [`EXPORT_PAGE`] of them, in one short read; none
    /// when there is no more.
    ///
    /// # Errors
    ///
    /// Why the export cannot go on: a fault of the store, or a prune that committed during the
    /// export and hides the rows it covers. The body then ends with an error rather than ship a
    /// file with a gap.
    pub(super) async fn page(
        &self,
        state: &Arc<AppState>,
        view: &ChainView,
        next: u64,
    ) -> Result<Vec<AuditEntry>, String> {
        let want = usize::try_from(self.to - next + 1)
            .unwrap_or(EXPORT_PAGE)
            .min(EXPORT_PAGE);
        let (to, filter) = (self.to, self.filter.clone());
        let (mut entries, pruned) = view
            .blocking(state, move |_, view| {
                let entries = view.audit.range_filtered(next, to, &filter, want)?;
                Ok::<_, AuditError>((entries, view.audit.pruned_through()?))
            })
            .await
            .map_err(|e| e.to_string())?;
        if let Some(b) = pruned.filter(|b| *b >= next && Some(*b) != self.floor) {
            let why = format!(
                "the log was pruned through seq {b} during the export; export again from seq {}",
                b + 1
            );
            tracing::warn!("audit export ended early: {why}");
            return Err(why);
        }
        entries.retain(|e| e.seq <= to);
        Ok(entries)
    }
}

/// Where a streaming export is.
enum ExportPhase {
    Entries { next: u64 },
    Checkpoints,
    Done,
}

/// `GET /admin/audit/export?from=&to=`: entries `from..=to` and the checkpoints inside that
/// range, as `application/x-ndjson` (one JSON object per line, see
/// `attenuo_audit::export`), streamed a page at a time so a large range never sits in memory.
/// Verify the result offline with `attenuo audit verify --file`.
///
/// After a prune (`[audit.retention]`) `from` defaults to the first retained seq, and an export
/// from there carries the signed anchor in its header (`anchor`), so that `attenuo audit verify
/// --file` checks the file continues the pruned prefix (`from_anchor`).
///
/// `kind`, `chain_id`, `tool` and `decision` keep only the matching entries. The header then
/// carries a `filter` member and the file cannot be verified (its chain has gaps); verify an
/// unfiltered export.
///
/// `open=true` gives an opened copy instead (`attenuo_audit::OPENED_FORMAT`): the records of
/// sealed entries in the clear, no checkpoint and no anchor, and a last line that counts the
/// entries. No verifier and no import takes it. See `routes::opened_export`.
///
/// # Errors
///
/// 400 `invalid_request` when `open` is neither `true` nor `false`, or is `true` on a chain with
/// no keys; 503 `overloaded` when as many opened copies are being written as may be at once; 400
/// `invalid_request` too when `from` is 0, `to` is smaller than `from`, a filter does not parse (as
/// for `GET /admin/audit`) or `kind` names more than one kind; 410 `audit_pruned` when `from` or
/// `to` is at or below the boundary of a prune; and 500 `server_error` when the head
/// cannot be read. A read failure once the stream has started ends the stream with an error
/// instead.
pub async fn audit_export(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Query(q): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    audit_export_in(state, ChainView::of_tenant(&tenant), q).await
}

/// [`audit_export`] on the chain `view`. The default chain's export is format
/// `attenuo-audit-export-v2`, byte for byte as before tenants; the export of any other chain
/// (a tenant's, or the platform's at `GET /admin/platform/audit/export`) is format
/// `attenuo-audit-export-v3`, whose header names the chain and its form as the store holds it
/// (`chain`: `tenant`, `genesis_version`, `base_seq`, `v2_from_seq`), read with the head. An
/// export of any chain whose range `from..=to` holds a sealed entry is format
/// `attenuo-audit-export-v4`, filtered or not.
pub(crate) async fn audit_export_in(
    state: Arc<AppState>,
    tenant: ChainView,
    q: ExportQuery,
) -> Result<Response, ApiError> {
    use futures_util::stream;

    if q.from == Some(0) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "`from` must be at least 1",
        ));
    }
    let copy = if q.open == Some(true) {
        super::opened_export::refuse_without_keys(&tenant)?;
        let of = tenant.tenant().map(|t| t.id());
        Some(state.limits.start_opened_copy(of)?)
    } else {
        None
    };
    let (head, anchor, chain) = tenant
        .blocking(&state, move |_, tenant| {
            Ok::<_, AuditError>((
                tenant.audit.head()?,
                tenant.audit.newest_anchor()?,
                tenant.audit.chain()?,
            ))
        })
        .await?;
    let head = head.map_or(0, |h| h.seq);
    let anchor = anchor.map(|a| a.anchor);
    let first = anchor.as_ref().map_or(1, |a| a.through_seq + 1);
    let header_anchor_floor = anchor.as_ref().map(|a| a.through_seq);
    let from = q.from.unwrap_or(first);
    // An export never claims a range it cannot hold.
    if let Some(a) = anchor.as_ref() {
        for (name, v) in [("from", q.from), ("to", q.to)] {
            if let Some(v) = v.filter(|v| *v <= a.through_seq) {
                return Err(ApiError::audit_pruned(
                    format!(
                        "`{name}` = {v} is pruned: the log was pruned through seq {} and starts \
                         at seq {first}; export from {first}, and find older entries in the \
                         prune's archive",
                        a.through_seq
                    ),
                    a,
                ));
            }
        }
    }
    let to = q.to.map_or(head, |t| t.min(head));
    if q.to.is_some_and(|t| t < from) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "`to` must not be smaller than `from`",
        ));
    }
    // Same parsing (and the same 400s) as `GET /admin/audit`'s filters of the same names.
    let parsed = entry_filter(&AuditQuery {
        kind: q.kind.clone(),
        chain_id: q.chain_id.clone(),
        tool: q.tool.clone(),
        decision: q.decision.clone(),
        ..AuditQuery::default()
    })?;
    if parsed.kinds.len() > 1 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "`kind` takes a single kind on an export",
        ));
    }
    let filter = attenuo_audit::RecordFilter {
        kind: parsed.kinds.first().copied(),
        chain_id: parsed.chain_id,
        tool: parsed.tool,
        decision: parsed.decision,
    };
    let exported_at = state.now().format(&Rfc3339).map_err(ApiError::internal)?;
    let range = ExportRange {
        from,
        to,
        filter: filter.clone(),
        floor: header_anchor_floor,
    };
    if let Some(place) = copy {
        let header = attenuo_audit::OpenedHeader::new(&chain, from, to, exported_at, filter);
        let body = super::opened_export::body(state, tenant, range, header.line(), place);
        return Ok(ndjson(body));
    }
    // From the first retained seq, the header carries the anchor that seq continues from.
    let header_anchor = anchor.filter(|a| from == a.through_seq + 1);
    // The format goes by the stored rows of the range, whatever the filter leaves of them. The
    // header goes out first, so they are asked before a line is sent.
    let sealed = tenant
        .blocking(&state, move |_, tenant| tenant.audit.holds_sealed(from, to))
        .await?;
    let header = attenuo_audit::ExportHeader::new_in(&chain, from, to, exported_at)
        .with_sealed(sealed)
        .with_filter(filter)
        .with_anchor(header_anchor);
    let line = attenuo_audit::header_line(&header);

    let first = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(line)) });
    let rest = stream::unfold(
        (state, ExportPhase::Entries { next: from }),
        move |(state, phase)| {
            let range = range.clone();
            let tenant = tenant.clone();
            let header = header.clone();
            async move {
                match phase {
                    ExportPhase::Done => None,
                    ExportPhase::Entries { next } if next > to => {
                        Some((Ok(Bytes::new()), (state, ExportPhase::Checkpoints)))
                    }
                    ExportPhase::Entries { next } => {
                        let page = range.page(&state, &tenant, next).await;
                        // Never a file whose header does not say what its lines are.
                        let page = page.and_then(|entries| {
                            header.admits(&entries).map_err(|e| e.to_string())?;
                            Ok(entries)
                        });
                        match page {
                            Err(e) => {
                                Some((Err(std::io::Error::other(e)), (state, ExportPhase::Done)))
                            }
                            Ok(entries) if entries.is_empty() => {
                                Some((Ok(Bytes::new()), (state, ExportPhase::Checkpoints)))
                            }
                            Ok(entries) => {
                                let last = entries.last().map_or(next, |e| e.seq);
                                let mut out = String::new();
                                for e in &entries {
                                    out.push_str(&attenuo_audit::entry_line(e));
                                }
                                Some((
                                    Ok(Bytes::from(out)),
                                    (state, ExportPhase::Entries { next: last + 1 }),
                                ))
                            }
                        }
                    }
                    ExportPhase::Checkpoints => {
                        let cps = tenant
                            .blocking(&state, move |_, tenant| {
                                tenant.audit.checkpoints_between(from, to)
                            })
                            .await;
                        let item = cps
                            .map(|cps| {
                                let out: String =
                                    cps.iter().map(attenuo_audit::checkpoint_line).collect();
                                Bytes::from(out)
                            })
                            .map_err(|e| std::io::Error::other(e.to_string()));
                        Some((item, (state, ExportPhase::Done)))
                    }
                }
            }
        },
    );
    let body = axum::body::Body::from_stream(futures_util::StreamExt::chain(first, rest));
    Ok(ndjson(body))
}

/// The answer whose body is an export.
fn ndjson(body: axum::body::Body) -> Response {
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Read the default tenant's policy file at `path`: its text, or why it is not read whole.
///
/// With tenancy on it has the bound of every tenant's policy file (plan PR 9): one open handle,
/// its size checked before anything is read, and a read that stops one byte past the bound, so
/// the file is never read whole when it is too large. Without tenancy there is no bound.
///
/// # Errors
///
/// 500 `server_error` when the file cannot be read, or not in time.
pub(super) async fn read_default_policies(
    state: &Arc<AppState>,
    path: &std::path::Path,
) -> Result<Result<String, anyhow::Error>, ApiError> {
    let bounds = crate::state::PolicyBounds::of_default(state);
    let reading = path.to_owned();
    let what = path.display().to_string();
    let reader = Arc::clone(state);
    let read = state
        .reload_reads
        .within(&what, crate::reload_reads::READ_LIMIT, async move {
            reader
                .blocking(move |_| match bounds.max_bytes {
                    None => std::fs::read_to_string(&reading).map(crate::state::BoundedRead::Text),
                    Some(max) => crate::state::read_policy_bounded(&reading, max),
                })
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .and_then(|read| read)
        .map_err(|e| ApiError::internal(format!("reading {what}: {e}")))?;
    let len = match read {
        crate::state::BoundedRead::Text(text) => return Ok(Ok(text)),
        crate::state::BoundedRead::TooLarge(len) => len,
    };
    let bounds = crate::state::PolicyBounds::of_default(state);
    let why = bounds.check_size("[policy] policies_path", len).err();
    Ok(Err(why.unwrap_or_else(|| {
        anyhow::anyhow!("[policy] policies_path is above max_policy_bytes")
    })))
}

/// `POST /admin/policies/reload`: re-read `policy.policies_path` and swap the policy set if it
/// parses and validates.
///
/// With tenancy on (plan PR 9) the default tenant is bounded as every tenant is: a file larger
/// than `[tenancy] max_policy_bytes` is refused before it is read whole, from one open handle
/// whose read stops one byte past the bound (`422 policy_too_large`),
/// a `platform:` policy id is refused, and so is a set that takes more checks than `[tenancy]
/// max_policy_checks`, and the platform guard stays with the new set
/// (`PolicyEngine::with_policies_reloaded` keeps it). Without tenancy nothing of this applies.
///
/// # Errors
///
/// 409 `reload_unavailable` when `policy.policies_path` is not configured, 500 `server_error` when
/// the file cannot be read or the loaded policy info lock is poisoned, 422 `policy_too_large`
/// with tenancy on and a file above `[tenancy] max_policy_bytes`, and 422 `policy_invalid` when
/// the file does not parse or validate (the previous set stays in force).
pub async fn reload_policies(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let path = tenant.policies_path.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "policy.policies_path is not configured; there is nothing to reload",
        )
    })?;
    // One reload at a time, from reading the file to the swap. The guard is handed to the
    // blocking task that records and swaps, so a reload whose client went away still ends
    // before the next one starts.
    let reloading = Arc::clone(&tenant.policy_reload).lock_owned().await;
    let now = state.now();
    let text = match read_default_policies(&state, path).await? {
        Ok(text) => text,
        Err(e) => return Err(policy_too_large(&state, &tenant, who, path, e, now).await),
    };
    let digest = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    // Compile the new set on the blocking pool from a snapshot of the engine in force, with no
    // lock held: decisions go on with the old engine meanwhile (A-7). Then swap it in whole.
    let compiling = tenant.clone();
    let compiled = state
        .blocking(move |_| {
            compiling
                .pipeline
                .policy_snapshot()
                .with_policies_reloaded(&text)
        })
        .await;
    let reloaded = match compiled {
        Err(e) => Err(e.to_string()),
        Ok(engine) => {
            let engine = Arc::new(engine);
            let (p, d, pids, e, by) = (
                path.clone(),
                digest.clone(),
                engine.policy_ids(),
                Arc::clone(&engine),
                who.clone(),
            );
            // The audit record first, then the swap, in one task on the blocking pool that
            // owns the reload lock: once started it runs to its end even when this handler is
            // dropped (the client went away), so a recorded reload is always applied, and a
            // reload whose record cannot be written changes nothing (fail closed). The
            // loaded-policy info's write lock is taken only for the swap, after the append, so
            // that readers do not wait on the signer: `GET /admin/policies` still never pairs
            // the new policies with the old digest. A failed reload leaves both as they were.
            let swapping = tenant.clone();
            let audit_id = state
                .blocking(move |state| {
                    let _reloading = reloading;
                    // No record for work whose term is not the one served (see
                    // `Leadership::may_change`); checked again at the swap.
                    state.leadership.may_change()?;
                    // The record; on a leader on Postgres the digests in force with it, in
                    // one transaction (see `crate::cluster_status::record_reload`).
                    let (in_force, audit_id) = crate::cluster_status::record_reload(
                        state,
                        "policies",
                        d.clone(),
                        None,
                        None,
                        crate::cluster_status::ReloadRecord {
                            actor: by,
                            tool: "admin.policies.reload",
                            arguments: json!({ "path": p, "sha256": d, "policy_ids": pids }),
                            now,
                            taken: None,
                            chain: crate::routes::RecordChain::Default,
                        },
                    )?;
                    // Only while the request's term is the one served (see `change_memory`).
                    state.leadership.change_memory(|c| {
                        // The engine is swapped while the loaded-policy info is held, so
                        // `GET /admin/policies` never pairs one with the other's set.
                        swapping.loaded_policies.update(c, |loaded| {
                            swapping.pipeline.policy().swap(e, c);
                            *loaded = Arc::new(crate::state::LoadedPolicies {
                                sha256: Some(d),
                                loaded_at: now,
                            });
                        });
                    })?;
                    if let Some(w) = in_force {
                        w.done();
                    }
                    Ok::<_, ApiError>(audit_id)
                })
                .await?;
            tracing::info!(
                run_usage = ?engine.usage_tracking_reasons(),
                "policies reloaded; run usage kept for these reasons (none: not kept)"
            );
            if engine.asks_for_approval() && tenant.approvals_client_id.is_none() {
                tracing::warn!("{}", crate::config::UNSET_APPROVAL_CLIENT_ID);
            }
            Ok((
                engine.policy_ids(),
                engine.validation_warnings().to_vec(),
                audit_id,
            ))
        }
    };
    let (ids, warnings, audit_id) = match reloaded {
        Ok(ok) => ok,
        Err(detail) => {
            let (p, d) = (path.clone(), digest.clone());
            let _ = tenant
                .blocking(&state, move |state, tenant| {
                    audit_admin(
                        state,
                        tenant,
                        &who,
                        "admin.policies.reload",
                        Decision::Deny,
                        "policy_invalid",
                        Vec::new(),
                        json!({ "path": p, "sha256": d }),
                        now,
                    )
                })
                .await
                .inspect_err(
                    |e| tracing::error!(error = ?e.detail, "failed reload was not audited"),
                );
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "policy_invalid",
                detail,
            ));
        }
    };
    tracing::info!(policies = ?ids, "policies reloaded");
    Ok(Json(json!({
        "policy_ids": ids,
        "warnings": warnings,
        "sha256": digest,
        "audit_id": audit_id,
    })))
}

/// A default tenant's policy reload refused for its size (`422 policy_too_large`, plan PR 9),
/// recorded as a `deny`.
async fn policy_too_large(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    who: AdminIdentity,
    path: &std::path::Path,
    e: anyhow::Error,
    now: OffsetDateTime,
) -> ApiError {
    let refusal = ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "policy_too_large",
        format!("{e}; the previous set stays in force"),
    );
    audited_refusal(state, tenant, who, POLICY_RELOAD_TOOL, path, refusal, now).await
}

/// Audit a refused reload (`tool` is `admin.operators.reload`, `admin.agents.reload` or
/// `admin.keys.reload`) as a `deny` whose reason is the refusal's code, then hand the refusal
/// back: in the platform's chain for the operators reload, in the tenant's for the others. A
/// failure to audit is logged; the refusal is answered either way.
pub(super) async fn audited_refusal(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    who: AdminIdentity,
    tool: &'static str,
    path: &std::path::Path,
    refusal: ApiError,
    now: OffsetDateTime,
) -> ApiError {
    audited_refusal_with(state, tenant, who, tool, path, json!({}), refusal, now).await
}

/// [`audited_refusal`], with `args` (an object of names, ids and paths, never a secret or a
/// file's content) added to the record's arguments beside `path`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn audited_refusal_with(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    who: AdminIdentity,
    tool: &'static str,
    path: &std::path::Path,
    mut args: Value,
    refusal: ApiError,
    now: OffsetDateTime,
) -> ApiError {
    args["path"] = json!(path);
    let reason = refusal.stable_code().to_string();
    let _ = tenant
        .blocking(state, move |state, tenant| {
            // A platform record (the operators reload's) to the platform's chain; the default
            // tenant's (its keys, policies and agents reloads) to its own.
            if super::is_platform_tool(tool) {
                return super::audit_platform(
                    state,
                    &who,
                    tool,
                    Decision::Deny,
                    &reason,
                    Vec::new(),
                    args,
                    now,
                );
            }
            audit_admin(
                state,
                tenant,
                &who,
                tool,
                Decision::Deny,
                &reason,
                Vec::new(),
                args,
                now,
            )
        })
        .await
        .inspect_err(|e| tracing::error!(error = ?e.detail, "failed reload was not audited"));
    refusal
}

/// `POST /admin/operators/reload`: re-read the `[[admin.operators]]` array from the config file
/// the server was started with, check it as at startup (against the `[admin] token` in force,
/// which is not reloaded) and swap the operators in force for it in one step. Answers the
/// names of the operators `added`, `removed` and `changed` (role, `token_sha256` or
/// `expires_at`), never a digest, and the id of the audit record.
///
/// With console sign-in on, the same reload re-reads `[[admin_ui.oidc.roles]]` (and no other key
/// of the section) and puts the mappings in force in the same step: from the next request on,
/// every live session's role is worked out from the claims kept with it, and a session that
/// maps to no role ends. `console_roles` in the answer and the record is `changed` or
/// `unchanged`, or `restart_needed` when the file has no `[admin_ui.oidc]` (turning sign-in on
/// or off takes a restart; the mappings in force stay). Absent without sign-in.
///
/// With `[admin_ui.scim]` on, `[[admin_ui.scim.tokens]]` is read again in the same step, and
/// `console_scim_tokens` in the answer and the record says the same of it. No entry may be the
/// token of an operator, in either direction.
///
/// A reload may remove or demote the operator who sent it; that request still completes, and
/// the next one is checked against the new set. Requests admitted before the swap complete as
/// they were admitted. A reload that would leave no unexpired credential with role `admin`
/// (no `[admin] token` and no such operator) is refused, so that a typo cannot lock everyone
/// out until a restart.
///
/// # Errors
///
/// Nothing changes on any error. 409 `reload_unavailable` when the server was not started
/// from a config file; 503 `not_leader` when the node may not change anything now, or not any
/// more once the reload has its locks; 500 `config_unreadable` when the file cannot be read (the
/// cause is in the log); 422 `operators_invalid` when the file is not TOML or the list breaks a startup
/// rule, or its `[[admin_ui.oidc.roles]]` break a startup rule; 422 `operators_no_admin` for
/// the lock-out above. The two 422s are audited as a `deny`.
///
/// Its records go to the chain of `tenant`, the default tenant: with tenancy off, platform
/// records stay in the default chain (ADR-0039 section 6).
pub async fn reload_operators(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    reload_operators_with(state, tenant, who, TenantClash::Refuse).await
}

/// Whether an operators reload refuses a new set that holds the token of a loaded tenant's
/// operator ([`reload_operators_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TenantClash {
    /// `POST /admin/operators/reload`: refused (`422 operators_invalid`).
    Refuse,
    /// The takeover's reload: not checked. The tenants it would compare with are the ones
    /// this node loaded before, which may be older than the files on its disk; the tenants
    /// reload that follows in the takeover refuses a tenant whose files really share a token
    /// with the new set, and until it runs a token that matches both authenticates nobody.
    /// So no takeover fails on this check.
    Ignore,
}

/// What an operators reload changes, as far as it decides whether it only takes access away.
#[derive(Debug, Clone, Copy)]
struct OperatorsReload {
    /// An operator was added, removed or changed.
    operators_changed: bool,
    /// No operator gets more than before ([`crate::operators::AdminCredentials::only_narrows`]).
    operators_narrow: bool,
    /// The console's role mappings changed.
    roles_changed: bool,
    /// The identity provider's tokens changed.
    tokens_changed: bool,
    /// No token of the provider is new or lives longer than before.
    tokens_narrow: bool,
}

impl OperatorsReload {
    /// Whether the reload changes something and only takes away. Other role mappings never
    /// count as that; a provider's token that was removed, or ends earlier, does.
    fn only_takes_away(self) -> bool {
        (self.operators_changed || self.tokens_changed)
            && self.operators_narrow
            && self.tokens_narrow
            && !self.roles_changed
    }
}

/// [`reload_operators`], checking the tenants' operators or not (`clash`).
pub(crate) async fn reload_operators_with(
    state: Arc<AppState>,
    tenant: TenantCtx,
    who: AdminIdentity,
    clash: TenantClash,
) -> Result<Json<Value>, ApiError> {
    let path = state.config_path.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "the server was not started from a config file; there is nothing to reload",
        )
    })?;
    // One reload at a time, from reading the file to the swap. The guard is handed to the
    // blocking task that records and swaps (below).
    let reloading = Arc::clone(&state.operators_reload).lock_owned().await;
    // With tenancy on, the tenants reload's lock too: the tenants' operators checked below
    // stay those in force until the swap.
    let tenants_reloading = crate::tenancy::lock_tenants_reload(&state).await;
    // Before the file is read: a takeover may wait behind this reload.
    crate::tenancy::key_reload::may_still_change(&state)?;
    let text = state
        .reload_reads
        .text(&path)
        .await
        .map_err(|e| ApiError::internal(e).with_code("config_unreadable"))?;
    let now = state.now();
    let current = state.admin_credentials.snapshot();
    // With console sign-in on: the role mappings of the file and, with `[admin_ui.scim]` on,
    // the provider's tokens, checked as at start.
    let console = match state.console_oidc() {
        None => Ok(None),
        Some(oidc) => crate::console_oidc::reload::ReadAgain::from_toml(oidc, &text)
            .map(|read| Some((oidc.clone(), read))),
    };
    let checked = console.and_then(|console| {
        crate::operators::operators_from_toml(&text)
            .and_then(|ops| current.with_operators(&ops))
            .and_then(|new| {
                // A token is never both a platform credential and a tenant's operator.
                let apart = |creds: &crate::operators::AdminCredentials, what: &str| {
                    let taken = match clash {
                        TenantClash::Refuse => crate::tenancy::tenant_operators_in(&state, creds),
                        TenantClash::Ignore => Vec::new(),
                    };
                    if taken.is_empty() {
                        return Ok(());
                    }
                    let names: Vec<String> = taken
                        .iter()
                        .map(|(t, op)| format!("tenant `{t}` operator `{op}`"))
                        .collect();
                    Err(anyhow::anyhow!(
                        "the list gives {what} the token of a tenant's operator ({}); {what} may \
                         not share a token with a tenant's operator",
                        names.join(", ")
                    ))
                };
                apart(&new, "a platform credential")?;
                // Nor is the identity provider's token an operator's of either kind.
                if let Some((oidc, read)) = &console {
                    read.check_apart(oidc, &new)?;
                    if let Some(tokens) = read.tokens(oidc) {
                        apart(&tokens.as_credentials()?, "the identity provider")?;
                    }
                }
                Ok(new)
            })
            .map(|new| (new, console))
    });
    let (new, console) = match checked {
        Ok(new) => new,
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "operators_invalid",
                format!("{e:#}; the operators in force are unchanged"),
            );
            return Err(audited_refusal(
                &state,
                &tenant,
                who,
                "admin.operators.reload",
                &path,
                refusal,
                now,
            )
            .await);
        }
    };
    use crate::console_oidc::reload::Note;
    let roles_note = console.as_ref().map(|(oidc, r)| r.roles_note(oidc));
    let tokens_note = console.as_ref().and_then(|(oidc, r)| r.tokens_note(oidc));
    if roles_note == Some(Note::RestartNeeded) {
        tracing::warn!(
            "operators reload: the config file has no [admin_ui.oidc] while console sign-in is \
             on; the role mappings in force stay, and turning sign-in off takes a restart"
        );
    }
    if tokens_note == Some(Note::RestartNeeded) {
        tracing::warn!(
            "operators reload: the config file has no [admin_ui.scim] while it is on; the \
             tokens in force stay, and turning it off takes a restart"
        );
    }
    let roles_changed = roles_note == Some(Note::Changed);
    let tokens_changed = tokens_note == Some(Note::Changed);
    let tokens_narrow = console
        .as_ref()
        .is_none_or(|(oidc, read)| read.tokens_narrow(oidc));
    if !new.has_live_admin(now) {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "operators_no_admin",
            "the reloaded list leaves no unexpired credential with role `admin` (no [admin] \
             token and no such operator); the operators in force are unchanged",
        );
        return Err(audited_refusal(
            &state,
            &tenant,
            who,
            "admin.operators.reload",
            &path,
            refusal,
            now,
        )
        .await);
    }
    let changes = current.changes_to(&new);
    let mut args = json!({
        "path": path,
        "added": changes.added,
        "removed": changes.removed,
        "changed": changes.changed,
    });
    if let Some(note) = roles_note {
        args["console_roles"] = json!(note.as_str());
    }
    if let Some(note) = tokens_note {
        args["console_scim_tokens"] = json!(note.as_str());
    }
    // A reload that only takes away (removes operators, lowers a role, brings an expiry
    // forward) is a defensive action, as a revocation is: it is applied, and its record uses
    // the checkpoint slack, so a leaked credential can be removed while the external signer
    // is down. Any other reload is applied only once its record is written (fail closed).
    // A reload that changes nothing is not one: it is not applied without its record.
    let narrows = OperatorsReload {
        operators_changed: !(changes.added.is_empty()
            && changes.removed.is_empty()
            && changes.changed.is_empty()),
        operators_narrow: current.only_narrows(&new),
        roles_changed,
        tokens_changed,
        tokens_narrow,
    }
    .only_takes_away();
    let new = Arc::new(new);
    let digest = new.fingerprint();
    // The console's role mappings and the provider's tokens are a set of the cluster's digests:
    // the reload that puts new ones in force records their digest in force with its own (none
    // for a file without the sections: those in force stay).
    let console_digest = console.as_ref().and_then(|(oidc, r)| r.digest(oidc));
    // The record and the swap are one task on the blocking pool that owns the reload lock:
    // once started it runs to its end even when this handler is dropped (the client went
    // away), so a recorded reload is always applied. Under the lock the operators in force
    // are still `current`.
    let audit_id = state
        .blocking(move |state| {
            let _reloading = reloading;
            let _tenants_reloading = tenants_reloading;
            // No record for work whose term is not the one served (see
            // `Leadership::may_change`); checked again at the swap.
            state.leadership.may_change()?;
            // The record; on a leader on Postgres the digests in force with it.
            let (in_force, audit_id) = crate::cluster_status::record_reload_with(
                state,
                "operators",
                move |d| {
                    d.0.insert("operators".to_owned(), digest);
                    if let Some(r) = console_digest {
                        d.0.insert(crate::cluster_status::CONSOLE_ROLES.to_owned(), r);
                    }
                },
                None,
                None,
                crate::cluster_status::ReloadRecord {
                    actor: who,
                    tool: "admin.operators.reload",
                    arguments: args,
                    now,
                    taken: narrows.then_some(Slack::Use),
                    chain: crate::routes::RecordChain::Platform,
                },
            )?;
            // Only while the request's term is the one served (see `change_memory`).
            let in_force_now = Arc::clone(&new);
            state.leadership.change_memory(|c| {
                new.warn_expired(now, "by the reload");
                state.admin_credentials.swap(new, c);
                // A grant of a tenant's access is held by a platform admin's credential: it
                // ends when the reload removes the credential, changes its token or name, or
                // takes away its role `admin` or its platform scope.
                state
                    .admin_access
                    .retain(|c, subject| in_force_now.holds_platform_admin(c, subject));
                if let Some((oidc, read)) = console {
                    let (roles, tokens) = read.into_parts();
                    if let Some(roles) = roles {
                        oidc.set_roles(roles);
                    }
                    if let (Some(tokens), Some(scim)) = (tokens, oidc.scim()) {
                        tokens.warn_expired(now, "by the reload");
                        scim.swap(tokens, c);
                    }
                }
            })?;
            if let Some(w) = in_force {
                w.done();
            }
            Ok::<_, ApiError>(audit_id)
        })
        .await?;
    tracing::info!(
        added = ?changes.added,
        removed = ?changes.removed,
        changed = ?changes.changed,
        "admin operators reloaded"
    );
    let mut answer = json!({
        "added": changes.added,
        "removed": changes.removed,
        "changed": changes.changed,
        "audit_id": audit_id,
    });
    if let Some(note) = roles_note {
        answer["console_roles"] = json!(note.as_str());
    }
    if let Some(note) = tokens_note {
        answer["console_scim_tokens"] = json!(note.as_str());
    }
    Ok(Json(answer))
}

/// One list's part of the answer and of the audit record of an agents reload: how many
/// entries are in force now, the SHA-256 of the list's canonical form
/// ([`crate::clientauth::list_sha256`]), and the ids added, removed and changed.
fn client_changes_json(count: usize, sha256: &str, c: &crate::clientauth::ClientChanges) -> Value {
    json!({
        "count": count,
        "sha256": sha256,
        "added": c.added,
        "removed": c.removed,
        "changed": c.changed,
    })
}

/// The body of `POST /admin/agents/reload`: empty, or overrides of two refusals.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsReloadBody {
    /// Accept a file that leaves `[[agents]]` or `[[peps]]` empty when the list in force is
    /// not: without it that is refused (`agents_reload_empties`), since an empty or cut-off
    /// file parses with no entries.
    #[serde(default)]
    pub allow_empty: bool,
    /// Accept a file whose `[issuer]` or `[audit]` differs from the config in force: without
    /// it that is refused (`config_file_mismatch`), since it is most likely another server's
    /// file.
    #[serde(default)]
    pub allow_mismatch: bool,
}

/// The two sections whose difference makes a file look like another server's.
pub(crate) const IDENTITY_SECTIONS: [&str; 2] = ["[audit]", "[issuer]"];

/// `POST /admin/agents/reload`: re-read `[[agents]]` and `[[peps]]` from the config file the
/// server was started with, check them as startup does (the same function, against the other
/// settings in force, which are not reloaded) and swap both lists in one step. Answers, for
/// each list, the number of entries now in force, the SHA-256 of its canonical form and the
/// ids `added`, `removed` and `changed` (`secret_sha256` or `jwks`), never a secret digest or a
/// key; `restart_needed`, the other sections of the file that differ from the ones in force
/// (applied only by a restart); the startup `warnings` the new lists raise, and those for a
/// removed agent that can still get tokens another way, and one when the file's key files
/// differ from the ones in force (a keys reload applies them); `restart_warnings`, what the file's
/// own settings would refuse after a restart; and the id of the audit record.
///
/// Each HTTP request authenticates against one snapshot: it sees both old lists or both new
/// ones. A removed agent, or an old secret or key, is refused from the next request on.
/// Tokens and leases already issued are not touched: revoking them is
/// `POST /admin/leases/{id}/revoke` or `/admin/leases/revoke`.
///
/// # Errors
///
/// Nothing changes on any error. 409 `reload_unavailable` when the server was not started
/// from a config file; 500 `config_unreadable` when the file cannot be read (the cause is in
/// the log); 400 `invalid_request` for a body that is not the expected JSON; 422
/// `agents_invalid` when the file does not parse as the server's config or the lists break a
/// startup rule, with the message startup would give (a TOML error names its line and never
/// quotes a value); 422 `config_file_mismatch` when the file's `[issuer]` or `[audit]` differs
/// from the running config, without `allow_mismatch`; 422 `agents_reload_empties` when the
/// file leaves a list empty that is not empty now, without `allow_empty`; 500 `server_error`
/// when the file cannot be compared with the config in force (not expected). The 422s are
/// audited as a `deny`; the 400, 409 and 500s are not.
pub async fn reload_agents(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    const TOOL: &str = "admin.agents.reload";
    let opts: AgentsReloadBody = if body.is_empty() {
        AgentsReloadBody::default()
    } else {
        super::parse_json(&body)?
    };
    let path = state.config_path.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "the server was not started from a config file; there is nothing to reload",
        )
    })?;
    // One reload at a time, from reading the file to the swap. The guard is handed to the
    // blocking task that records and swaps (below).
    let reloading = Arc::clone(&tenant.agents_reload).lock_owned().await;
    let text = state
        .reload_reads
        .text(&path)
        .await
        .map_err(|e| ApiError::internal(e).with_code("config_unreadable"))?;
    let now = state.now();
    let unchanged = "the agents and peps in force are unchanged";
    let file = match crate::config::Config::reparse(&text, std::env::vars_os()) {
        Ok(file) => file,
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "agents_invalid",
                format!("{e:#}; {unchanged}"),
            );
            return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    // An empty or cut-off file parses, with no entries: refuse emptying a list unasked.
    let current = tenant.clients.snapshot();
    if !opts.allow_empty {
        let emptied: Vec<&str> = [
            (
                "[[agents]]",
                current.agents.is_empty(),
                file.agents.is_empty(),
            ),
            ("[[peps]]", current.peps.is_empty(), file.peps.is_empty()),
        ]
        .into_iter()
        .filter(|(_, was_empty, now_empty)| !was_empty && *now_empty)
        .map(|(name, _, _)| name)
        .collect();
        if !emptied.is_empty() {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "agents_reload_empties",
                format!(
                    "the file has no {} entries, and the server has some in force: an empty or \
                     cut-off file reads that way. Send {{\"allow_empty\": true}} (attenuo admin \
                     agent reload --allow-empty) to empty them; {unchanged}",
                    emptied.join(" and no ")
                ),
            );
            return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
        }
    }
    // Not expected to fail: the config serialized at startup. Without the comparison the
    // mismatch check cannot be made, so nothing is applied.
    let sections = file.section_digests().map_err(|e| {
        ApiError::internal(format!(
            "the file could not be compared with the config in force ({e:#}); {unchanged}"
        ))
    })?;
    let restart_needed = state.config_sections.differing(&sections);
    let foreign: Vec<&str> = IDENTITY_SECTIONS
        .into_iter()
        .filter(|s| restart_needed.iter().any(|r| r == s))
        .collect();
    if !foreign.is_empty() && !opts.allow_mismatch {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "config_file_mismatch",
            format!(
                "the file's {} differs from the running config: it may be another server's \
                 file. Send {{\"allow_mismatch\": true}} (attenuo admin agent reload \
                 --allow-mismatch) to reload its lists anyway; {unchanged}",
                foreign.join(" and ")
            ),
        );
        return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
    }
    // The file's lists under its own settings: would they be accepted after a restart? Both
    // checks read each `ca_pem_path` file, so they run off the async workers.
    let own_rules = crate::clientauth::ClientRules::from_config(&file);
    let (agents_in, peps_in) = (file.agents.clone(), file.peps.clone());
    let rules = tenant.clone();
    let checker = Arc::clone(&state);
    let checks = crate::reload_reads::of_file("[[agents]] and [[peps]]", &text);
    let checked = state
        .reload_reads
        .within(&checks, crate::reload_reads::CHECK_LIMIT, async move {
            checker
                .blocking(move |s| {
                    let now = s.now();
                    let own_check = (own_rules != rules.client_rules)
                        .then(|| own_rules.check(&agents_in, &peps_in, now).map(|_| ()));
                    (
                        own_check,
                        rules.client_rules.check(&agents_in, &peps_in, now),
                    )
                })
                .await
        })
        .await;
    let (own_check, checked) = match checked {
        Ok(checks) => checks,
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "agents_invalid",
                format!("reading the files that [[agents]] and [[peps]] name: {e}; {unchanged}"),
            );
            return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    let (new, mut warnings) = match checked {
        Ok(checked) => checked,
        Err(e) => {
            // A rule in force that the file changes: say so, as only a restart applies it.
            let note = if matches!(own_check, Some(Ok(()))) {
                " (a rule in force; the file changes it, which needs a restart)"
            } else {
                ""
            };
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "agents_invalid",
                format!("{e:#}{note}; {unchanged}"),
            );
            return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    let restart_warnings: Vec<String> = match own_check {
        Some(Err(e)) => vec![format!(
            "after a restart with this file, its settings would refuse these lists: {e:#}"
        )],
        _ => Vec::new(),
    };
    // A CRL never goes back: the reload is refused when it would put an older CRL of a CA
    // in force than the one in force now (`crate::client_crl::check_not_older`).
    if let Err(e) = crate::client_crl::check_not_older(current.crl_sets(), new.crl_sets()) {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "client_crl_older",
            format!("{e}; {unchanged}"),
        );
        return Err(audited_refusal(&state, &tenant, who, TOOL, &path, refusal, now).await);
    }
    crate::client_crl::log_in_force(new.crl_sets());
    // A SPIFFE bundle in force stays in force across the reload, with its age.
    new.inherit_bundles(&current);
    let new = Arc::new(new);
    // Under the reload lock, the lists in force are still `current`.
    let (agents_c, peps_c) = current.changes_to(&new);
    warnings.extend(
        tenant
            .client_rules
            .removed_agent_warnings(&agents_c.removed),
    );
    // `restart_needed` leaves the key files out, as a keys reload applies them.
    let (in_file, in_force) = (
        crate::issuer_keys::KeyPaths::of(&file.issuer),
        tenant.keys(),
    );
    let in_force = in_force.paths();
    if (&in_file.signing, &in_file.previous) != (&in_force.signing, &in_force.previous) {
        warnings.push(
            "the file's [issuer] private_key_pem_path or previous_key_paths differ from the \
             key files in force: run a keys reload (POST /admin/keys/reload, attenuo admin \
             key reload) to apply them"
                .to_string(),
        );
    }
    if in_file.previous_audit != in_force.previous_audit {
        warnings.push(
            "the file's [issuer] previous_audit_key_paths differs from the key files in force: \
             run a keys reload (POST /admin/keys/reload, attenuo admin key reload) to apply it"
                .to_string(),
        );
    }
    if in_file.vault != in_force.vault {
        warnings.push(
            "the file's [issuer.vault] differs from the one in force: run a keys reload \
             (POST /admin/keys/reload, attenuo admin key reload) to apply it"
                .to_string(),
        );
    }
    if in_file.gcp_kms != in_force.gcp_kms {
        warnings.push(
            "the file's [issuer.gcp_kms] differs from the one in force: run a keys reload \
             (POST /admin/keys/reload, attenuo admin key reload) to apply it"
                .to_string(),
        );
    }
    if in_file.pkcs11 != in_force.pkcs11 {
        warnings.push(
            "the file's [issuer.pkcs11] differs from the one in force: run a keys reload \
             (POST /admin/keys/reload, attenuo admin key reload) to apply it"
                .to_string(),
        );
    }
    for w in warnings.iter().chain(&restart_warnings) {
        tracing::warn!(warning = ?w, "agents reload");
    }
    let (agents_sha256, peps_sha256) = new.sha256();
    let agents = client_changes_json(new.agents.iter().count(), agents_sha256, &agents_c);
    let peps = client_changes_json(new.peps.iter().count(), peps_sha256, &peps_c);
    let args = json!({
        "path": path,
        "agents": agents,
        "peps": peps,
        "restart_needed": restart_needed,
    });
    // A reload that only removes entries is a defensive action, as a revocation is: it is
    // applied, and its record uses the checkpoint slack, so a leaked agent credential can be
    // removed while the external signer is down. Any other reload is applied only once its
    // record is written (fail closed). The record and the swap are one task on the blocking
    // pool that owns the reload lock: once started it runs to its end even when this handler
    // is dropped (the client went away), so a recorded reload is always applied.
    // A reload that changes nothing is not one: it is not applied without its record.
    let removes_only =
        current.only_removes(&new) && !(agents_c.removed.is_empty() && peps_c.removed.is_empty());
    let swapped = Arc::clone(&new);
    let digest = crate::cluster_status::agents_digest(&new);
    let swapping = tenant.clone();
    let audit_id = state
        .blocking(move |state| {
            let _reloading = reloading;
            // No record for work whose term is not the one served (see
            // `Leadership::may_change`); checked again at the swap.
            state.leadership.may_change()?;
            // The record; on a leader on Postgres the digests in force with it.
            let (in_force, audit_id) = crate::cluster_status::record_reload(
                state,
                "agents",
                digest,
                None,
                None,
                crate::cluster_status::ReloadRecord {
                    actor: who,
                    tool: TOOL,
                    arguments: args,
                    now,
                    taken: removes_only.then_some(Slack::Use),
                    chain: crate::routes::RecordChain::Default,
                },
            )?;
            // Only while the request's term is the one served (see `change_memory`).
            state
                .leadership
                .change_memory(|c| swapping.clients.swap(swapped, c))?;
            if let Some(w) = in_force {
                w.done();
            }
            Ok::<_, ApiError>(audit_id)
        })
        .await?;
    tracing::info!(
        agents = new.agents.iter().count(),
        peps = new.peps.iter().count(),
        agents_added = ?agents_c.added,
        agents_removed = ?agents_c.removed,
        agents_changed = ?agents_c.changed,
        peps_added = ?peps_c.added,
        peps_removed = ?peps_c.removed,
        peps_changed = ?peps_c.changed,
        agents_sha256,
        peps_sha256,
        restart_needed = ?restart_needed,
        "agents and peps reloaded"
    );
    Ok(Json(json!({
        "agents": agents,
        "peps": peps,
        "restart_needed": restart_needed,
        "warnings": warnings,
        "restart_warnings": restart_warnings,
        "audit_id": audit_id,
    })))
}

/// `GET /admin/audit/export/sinks` (role `viewer`, ADR-0036): each configured
/// `[[audit.export]]` sink, with its cursor row (how far it has delivered, what a prune
/// dropped, a batch left in flight by a stop) and what its thread reports (state, lag, last
/// error), and the cursor rows of sinks no longer configured (`inactive`, which hold back no
/// prune). `head_seq` is the newest record. No secret and no URL beyond its host is shown.
///
/// # Errors
///
/// 500 `server_error` when the cursors or the head cannot be read.
pub async fn audit_export_sinks(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<Json<Value>, ApiError> {
    let (head, cursors) = tenant
        .blocking(&state, move |_, tenant| {
            Ok::<_, AuditError>((
                tenant.stores.audit.export_head()?,
                tenant.stores.audit.export_cursors()?,
            ))
        })
        .await?;
    let live = tenant
        .audit_export
        .as_ref()
        .map(|e| e.status())
        .unwrap_or_default();
    let sinks: Vec<Value> = live
        .iter()
        .map(|st| {
            let cursor = cursors.iter().find(|c| c.name == st.name);
            json!({
                "name": st.name,
                "format": st.format,
                "host": st.host,
                "state": st.state,
                "degraded": st.degraded,
                "lag_records": st.lag_records,
                "lag_seconds": st.lag_seconds,
                "consecutive_failures": st.consecutive_failures,
                "last_error": st.last_error,
                "delivered_since_start": st.delivered_since_start,
                "possible_duplicates_through": st.possible_duplicates_through,
                "prune_held_at": st.prune_held_at,
                // How far this sink lets a prune go now: its cursor, or with
                // `max_lag_records` the head minus that when it is further.
                "prune_allowed_through": cursor.map(|c| match c.max_lag_records {
                    Some(lag) => c.delivered_seq.max(head.saturating_sub(lag)),
                    None => c.delivered_seq,
                }),
                "cursor": cursor,
            })
        })
        .collect();
    let inactive: Vec<&attenuo_audit::ExportCursor> =
        cursors.iter().filter(|c| !c.active).collect();
    Ok(Json(json!({
        "head_seq": head,
        "sinks": sinks,
        "inactive": inactive,
    })))
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, run_user_windows, OperatorsReload};
    use attenuo_audit::{LeaseRegistry, MemoryLeaseStore, RunLimits};
    use attenuo_core::{LeaseId, WindowCharge, WindowKind, WindowMeasure};
    use serde_json::json;
    use time::macros::datetime;

    /// An operators reload may use the checkpoint slack only when it changes something and gives
    /// nobody more: a new token of the identity provider is more, one taken away is less.
    #[test]
    fn an_operators_reload_that_gives_anything_does_not_only_take_away() {
        let less = OperatorsReload {
            operators_changed: true,
            operators_narrow: true,
            roles_changed: false,
            tokens_changed: false,
            tokens_narrow: true,
        };
        assert!(less.only_takes_away());
        let token_removed = OperatorsReload {
            operators_changed: false,
            tokens_changed: true,
            ..less
        };
        assert!(token_removed.only_takes_away());
        for not in [
            OperatorsReload {
                operators_changed: false,
                ..less
            },
            OperatorsReload {
                operators_narrow: false,
                ..less
            },
            OperatorsReload {
                roles_changed: true,
                ..less
            },
            OperatorsReload {
                tokens_changed: true,
                tokens_narrow: false,
                ..less
            },
        ] {
            assert!(!not.only_takes_away(), "{not:?}");
        }
    }

    /// Tools by name, then hour before day; the cap cuts the list and says so; the window
    /// figures are the user's, read at the window holding `now`.
    #[test]
    fn run_user_windows_are_ordered_and_capped() {
        let store = MemoryLeaseStore::new();
        let root = LeaseId::new("r");
        let now = datetime!(2026-11-14 09:30 UTC);
        store
            .register(&root, None, now + time::Duration::hours(1))
            .unwrap();
        // No issuer recorded: null, whatever else is there.
        assert!(run_user_windows(&store, &WindowKind::ALL, &root, now, 10)
            .unwrap()
            .is_null());
        store
            .record_originating_user(&root, "https://idp.example", "alice")
            .unwrap();
        let mut charges = Vec::new();
        let mut windows = Vec::new();
        for (i, tool) in ["bank/pay", "bank/refund"].into_iter().enumerate() {
            let (server, name) = tool.split_once('/').unwrap();
            let call = attenuo_core::ToolCall::new(server, name, json!({"amount": 7}));
            charges.extend(attenuo_core::limits::usage_charges(
                &root,
                &call,
                Some("amount"),
                None,
            ));
            for kind in WindowKind::ALL {
                for (measure, amount) in [(WindowMeasure::Calls, 1), (WindowMeasure::Amount, 7)] {
                    windows.push(WindowCharge {
                        issuer: "https://idp.example".into(),
                        subject: "alice".into(),
                        kind,
                        start: kind.start_of(now),
                        tool: tool.into(),
                        measure,
                        amount: amount * (i as u64 + 1),
                    });
                }
            }
        }
        store
            .charge_windowed("d1", &charges, &windows, now, false)
            .unwrap();
        let all =
            run_user_windows(&store, &[WindowKind::Day, WindowKind::Hour], &root, now, 10).unwrap();
        assert_eq!(
            all,
            json!({"truncated": false, "windows": [
                {"tool": "bank/pay", "kind": "hour", "start": "2026-11-14T09:00:00Z",
                 "calls": 1, "amount": 7},
                {"tool": "bank/pay", "kind": "day", "start": "2026-11-14T00:00:00Z",
                 "calls": 1, "amount": 7},
                {"tool": "bank/refund", "kind": "hour", "start": "2026-11-14T09:00:00Z",
                 "calls": 2, "amount": 14},
                {"tool": "bank/refund", "kind": "day", "start": "2026-11-14T00:00:00Z",
                 "calls": 2, "amount": 14},
            ]})
        );
        let cut = run_user_windows(&store, &WindowKind::ALL, &root, now, 3).unwrap();
        assert_eq!(cut["truncated"], true);
        assert_eq!(cut["windows"].as_array().unwrap().len(), 3);
        let exact = run_user_windows(&store, &WindowKind::ALL, &root, now, 4).unwrap();
        assert_eq!(exact["truncated"], false);
        // An hour later the hour window is a new one, empty; the day still holds the calls.
        let later = run_user_windows(
            &store,
            &[WindowKind::Hour],
            &root,
            now + time::Duration::hours(1),
            10,
        )
        .unwrap();
        assert_eq!(later["windows"][0]["start"], "2026-11-14T10:00:00Z");
        assert_eq!(later["windows"][0]["calls"], 0);
        // No kind kept: nothing listed.
        assert_eq!(
            run_user_windows(&store, &[], &root, now, 10).unwrap(),
            json!({"windows": [], "truncated": false})
        );
    }

    #[test]
    fn ct_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
