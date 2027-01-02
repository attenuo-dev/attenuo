//! The routes of the tenants other than the default on the main listener (ADR-0039 section 3,
//! "W1: a path prefix"; plan PR 8).
//!
//! | Route | The tenant's |
//! |---|---|
//! | `POST /t/{tenant}/token`, `POST /t/{tenant}/token/renew` | token endpoint and renewal |
//! | `POST /t/{tenant}/access/v1/evaluation`, `/evaluations`, `/search/action` | AuthZEN endpoints |
//! | `GET`, `POST /t/{tenant}/approvals/{id}` | approval page |
//! | `GET /t/{tenant}/connect`, `/sign-in`, `/signed-in/{name}`, `/callback/{provider}`, `/style.css`, `GET`, `POST .../to/{provider}`, `POST .../disconnect/{provider}`, `.../sign-out` | the pages of the users' sign-ins ([`crate::connect`]); not mounted while `[connect]` is refused at start |
//! | `GET /t/{tenant}/.well-known/jwks.json` | keys |
//! | `GET /t/{tenant}/.well-known/attenuo-key-certificates.json` | keys |
//! | `GET /t/{tenant}/.well-known/attenuo-audit-keys.json` | keys |
//! | `GET /.well-known/authzen-configuration/t/{tenant}` | AuthZEN metadata |
//! | `GET /.well-known/oauth-protected-resource/t/{tenant}` and `.../t/{tenant}/mcp/{server}` | RFC 9728 metadata |
//! | `GET /.well-known/oauth-authorization-server/t/{tenant}` | RFC 8414 metadata |
//! | `POST`, `GET`, `DELETE /t/{tenant}/mcp/{server}` | MCP proxy ([`crate::tenancy::proxy`]) |
//! | `POST`, `GET`, `DELETE /t/{tenant}/ext-authz/v1/mcp/{server}` | gateway check, for its `[[ext_authz]]` entries |
//! | `GET`, `POST /t/{tenant}` and `/t/{tenant}/{*rest}` | anything else under the prefix: `404` |
//!
//! They are mounted only with tenancy on: without it `/t/...` is a path like any other the
//! server does not know. The default tenant keeps its routes without a prefix, and only those.
//!
//! **The tenant comes from the path, and is resolved before anything else.** Each route goes
//! to [`dispatch`], which reads the tenant segment from the raw path (never a decoded one, so
//! `%2F` is not a separator), checks it is a tenant name ([`TenantId::parse`]: length,
//! characters, reserved names, so `default`, upper case, dots, `..` and an encoded slash are
//! refused without a lookup), and looks it up in the registry. A name that is not a tenant
//! name, a tenant that is not registered, never loaded, disabled or has no keys, and a tenant
//! whose state cannot be built all answer the same `404` with code `tenant_unknown` and the
//! same body ([`tenant_unknown`]), before any header, credential or body is read. The time of
//! that answer is a parse and a map lookup either way; only a tenant with routes goes further.
//!
//! **Then the tenant's own handlers.** The request goes on, with its path made the
//! unprefixed one (`/t/acme/token` is `/token`) and the tenant's [`TenantState`] in its
//! extensions, to a router of the same handlers as the default tenant's. Their
//! [`crate::tenant::TenantCtx`] is that tenant, so every key, verifier, client list, IdP,
//! store handle, policy engine and document they use is the tenant's. A handler that names
//! its own URL (a DPoP proof's `htu`) does so through [`TenantState::path`], with the prefix.
//!
//! **Anything else under the prefix** goes to the two catch-all routes, which serve nothing:
//! an unknown tenant is `404 tenant_unknown`, a tenant with routes `404` with an empty body, as
//! a path the server does not know. So `/t/acme/.well-known/oauth-authorization-server` is not
//! the tenant's metadata (that is `/.well-known/oauth-authorization-server/t/acme`). A method a
//! route does not serve is `405` from the router, before [`dispatch`]: the same answer for every
//! segment.
//!
//! **Building a tenant's state.** [`resolve_for`] builds it in a task of its own, holding the
//! tenant's build lock, which the requests wait on: a requester that goes away neither cancels
//! nor repeats the build. A build that fails or panics is kept as failed: the tenant answers
//! `tenant_unknown` until its wait has run out (5 s, doubling to 60 s, on the server's clock)
//! or the tenants or keys were reloaded, so whatever the rate of requests a failing tenant is
//! built at most once per wait. A build that a change overtook is not kept and answers nobody
//! ([`crate::tenancy::taken_out`]).
//!
//! **The MCP proxy and the gateway check** go, the same way, to the proxy router of the
//! tenant's state ([`crate::tenancy::proxy`]): its own session table, upstreams, credentials,
//! authorizer and egress-bound client, never the default tenant's proxy. A tenant with no
//! `[[ext_authz]]` entry answers its gateway route `404` with an empty body, as the default
//! tenant's path is unknown without one.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::TenantId;
use axum::extract::{MatchedPath, Request, State};
use axum::http::uri::PathAndQuery;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tower::ServiceExt as _;

use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::keys::TenantKeys;
use crate::tenancy::spec::TenantSpec;
use crate::tenancy::taken_out;
use crate::tenant::{Kept, RoutedTenant, TenantState};

/// The catch-all routes of the prefix, as [`routes`] mounts them: they serve nothing
/// ([`dispatch`]).
const CATCH_ALL: &str = "/t/{tenant}";
/// See [`CATCH_ALL`].
const CATCH_ALL_REST: &str = "/t/{tenant}/{*rest}";

/// The code of the answer for a tenant that has no routes here.
pub(crate) const TENANT_UNKNOWN: &str = "tenant_unknown";

/// The `detail` of [`tenant_unknown`]: the same for every such answer, naming nothing of the
/// request.
const TENANT_UNKNOWN_DETAIL: &str = "no such tenant here";

/// The discovery paths whose tenant comes after the well-known part (RFC 8414 §3.1,
/// RFC 9728 §3.1, and AuthZEN's PDP metadata the same way).
const WELL_KNOWN: [&str; 3] = [
    "/.well-known/authzen-configuration",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
];

/// The answer for a tenant that has no routes here: `404 tenant_unknown`. The same for a name
/// that is not a tenant name, a tenant that is not registered, a disabled one, one with no
/// keys, and one whose credential belongs elsewhere.
pub(crate) fn tenant_unknown() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, TENANT_UNKNOWN, TENANT_UNKNOWN_DETAIL)
}

/// The tenant segment of `path` and the path the tenant's router serves, when `path` is a
/// tenant route's: `/t/<segment>/<rest>` is `/<rest>`, and
/// `/.well-known/<doc>/t/<segment>/<rest>` is `/.well-known/<doc>/<rest>` (without the last
/// `/` when there is no rest). The segment is as sent, not decoded.
pub(crate) fn split(path: &str) -> Option<(&str, String)> {
    let (rest, base) = match path.strip_prefix("/t/") {
        Some(rest) => (rest, ""),
        None => WELL_KNOWN.iter().find_map(|w| {
            path.strip_prefix(w)
                .and_then(|r| r.strip_prefix("/t/"))
                .map(|r| (r, *w))
        })?,
    };
    let (segment, after) = rest.split_once('/').unwrap_or((rest, ""));
    let inner = match (base, after) {
        ("", a) => format!("/{a}"),
        (b, "") => b.to_owned(),
        (b, a) => format!("{b}/{a}"),
    };
    Some((segment, inner))
}

/// Whether `path` is under a tenant's prefix: a request there is the tenant's, never the
/// default tenant's.
pub(crate) fn names_a_tenant(path: &str) -> bool {
    split(path).is_some()
}

/// The routes of the tenants, for the main router (mounted only with tenancy on; see the
/// module docs). Each goes to [`dispatch`] with the router of the tenants' handlers.
pub(crate) fn routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    let inner = Inner::Handlers(handlers(state));
    let to = |inner: &Inner| {
        let inner = inner.clone();
        move |State(state): State<Arc<AppState>>, req: Request| {
            let inner = inner.clone();
            async move { dispatch(state, inner, req).await }
        }
    };
    let proxy = Inner::Proxy;
    // In no released server, as `[connect]` is refused at start.
    let connect = match &state.connect {
        Some(_) => Router::new()
            .route("/t/{tenant}/connect", get(to(&inner)))
            .route(
                "/t/{tenant}/connect/sign-in",
                get(to(&inner)).fallback(crate::connect::only_get),
            )
            .route(
                "/t/{tenant}/connect/signed-in/{name}",
                get(to(&inner)).fallback(crate::connect::only_get),
            )
            .route(
                "/t/{tenant}/connect/to/{provider}",
                get(to(&inner)).post(to(&inner)),
            )
            .route(
                "/t/{tenant}/connect/callback/{provider}",
                get(to(&inner)).fallback(crate::connect::only_get),
            )
            .route(
                "/t/{tenant}/connect/disconnect/{provider}",
                post(to(&inner)),
            )
            .route("/t/{tenant}/connect/sign-out", post(to(&inner)))
            .route("/t/{tenant}/connect/style.css", get(to(&inner))),
        None => Router::new(),
    };
    Router::new()
        .route(
            "/t/{tenant}/mcp/{server}",
            post(to(&proxy)).get(to(&proxy)).delete(to(&proxy)),
        )
        .route(
            "/t/{tenant}/ext-authz/v1/mcp/{server}",
            post(to(&proxy)).get(to(&proxy)).delete(to(&proxy)),
        )
        .route("/t/{tenant}/token", post(to(&inner)))
        .route("/t/{tenant}/token/renew", post(to(&inner)))
        .route("/t/{tenant}/access/v1/evaluation", post(to(&inner)))
        .route("/t/{tenant}/access/v1/evaluations", post(to(&inner)))
        .route("/t/{tenant}/access/v1/search/action", post(to(&inner)))
        .route(
            "/t/{tenant}/approvals/{id}",
            get(to(&inner)).post(to(&inner)),
        )
        .route("/t/{tenant}/.well-known/jwks.json", get(to(&inner)))
        .route(
            "/t/{tenant}/.well-known/attenuo-key-certificates.json",
            get(to(&inner)),
        )
        .route(
            "/t/{tenant}/.well-known/attenuo-audit-keys.json",
            get(to(&inner)),
        )
        .route(
            "/.well-known/authzen-configuration/t/{tenant}",
            get(to(&inner)),
        )
        .route(
            "/.well-known/oauth-protected-resource/t/{tenant}",
            get(to(&inner)),
        )
        .route(
            "/.well-known/oauth-protected-resource/t/{tenant}/mcp/{server}",
            get(to(&inner)),
        )
        .route(
            "/.well-known/oauth-authorization-server/t/{tenant}",
            get(to(&inner)),
        )
        // The catch-all routes ([`CATCH_ALL`], [`CATCH_ALL_REST`]).
        .route("/t/{tenant}", get(to(&inner)).post(to(&inner)))
        .route("/t/{tenant}/{*rest}", get(to(&inner)).post(to(&inner)))
        .merge(connect)
}

/// Where [`dispatch`] sends a tenant's request.
#[derive(Clone)]
pub(crate) enum Inner {
    /// The router of the tenants' handlers ([`handlers`]).
    Handlers(Router),
    /// The MCP proxy of the tenant's state ([`TenantState::proxy`]).
    Proxy,
}

/// The router of the tenants' handlers: the default tenant's handlers at their unprefixed
/// paths, which [`dispatch`] calls with the tenant in the request. Any other path is `404`
/// with an empty body.
fn handlers(state: &Arc<AppState>) -> Router {
    use crate::routes::{approvals, authzen, renew, token, wellknown};

    let mut authzen_routes = Router::new()
        .route("/access/v1/evaluation", post(authzen::evaluation))
        .route("/access/v1/evaluations", post(authzen::evaluations))
        .route("/access/v1/search/action", post(authzen::search_action))
        .route_layer(axum::middleware::from_fn(authzen::echo_request_id));
    let mut token_routes = Router::new()
        .route(
            "/token",
            post(token::exchange).layer(axum::middleware::from_fn_with_state(
                state.limits.clone(),
                crate::limits::token_peer_limit,
            )),
        )
        .route("/token/renew", post(renew::renew));
    if state.trace.is_some() {
        let layer =
            axum::middleware::from_fn_with_state(state.clone(), crate::telemetry::trace_route);
        token_routes = token_routes.route_layer(layer.clone());
        authzen_routes = authzen_routes.route_layer(layer);
    }
    let connect = match &state.connect {
        Some(_) => crate::connect::routes(),
        None => Router::new(),
    };
    Router::new()
        .route("/.well-known/jwks.json", get(wellknown::jwks))
        .route(
            "/.well-known/attenuo-key-certificates.json",
            get(wellknown::key_certificates),
        )
        .route(
            "/.well-known/attenuo-audit-keys.json",
            get(wellknown::audit_keys),
        )
        .route(
            "/.well-known/authzen-configuration",
            get(wellknown::authzen_configuration),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::discovery::protected_resource_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp/{server}",
            get(crate::discovery::protected_resource_server),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::discovery::authorization_server_metadata),
        )
        .merge(token_routes)
        .route(
            "/approvals/{id}",
            get(approvals::user_get).post(approvals::user_decide),
        )
        .merge(authzen_routes)
        .merge(connect)
        .with_state(state.clone())
}

/// A tenant route: resolve the tenant its path names, then serve the request with the
/// tenant's handlers (see the module docs). `404 tenant_unknown` when the path names no tenant
/// that has routes here, before anything of the request but its path is read.
pub(crate) async fn dispatch(state: Arc<AppState>, inner: Inner, mut req: Request) -> Response {
    // Which outer route was hit: a catch-all serves nothing, whatever the inner router knows.
    let catch_all = req
        .extensions()
        .get::<MatchedPath>()
        .is_none_or(|m| matches!(m.as_str(), CATCH_ALL | CATCH_ALL_REST));
    let Some((segment, path)) = split(req.uri().path()) else {
        return tenant_unknown().into_response();
    };
    let Ok(id) = TenantId::parse(segment) else {
        return tenant_unknown().into_response();
    };
    let revoke = crate::limits::is_tenant_revoke(&req);
    let (tenant, waited) = crate::place::waited(resolve_for(&state, &id, revoke)).await;
    if waited {
        crate::console_oidc::look_up_again(&mut req);
    }
    let tenant = match tenant {
        Ok(tenant) => tenant,
        Err(NoState::Unknown) => return tenant_unknown().into_response(),
        Err(NoState::Busy) => {
            let why = "as many of the tenant's revokes as may wait for its state to be built";
            return state.limits.refuse_of(id.as_str(), why, &req);
        }
    };
    if catch_all {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (inner, out_of_force) = match inner {
        Inner::Handlers(r) => (r, None),
        // The proxy of this very state: set before the state was kept, so always there.
        Inner::Proxy => match tenant.proxy() {
            Some(r) => (
                r.clone(),
                Some((tenant.id().clone(), tenant.when_taken_out())),
            ),
            None => return tenant_unknown().into_response(),
        },
    };
    let target = match req.uri().query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    let Ok(target) = PathAndQuery::try_from(target) else {
        return tenant_unknown().into_response();
    };
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(target);
    let Ok(uri) = Uri::from_parts(parts) else {
        return tenant_unknown().into_response();
    };
    // The inner routers see the unprefixed request only, its original URI included (the
    // proxy reads that one): every URL a handler compares with what a client signed (a DPoP
    // proof's `htu`) is made with the tenant's prefix explicitly (`TenantState::path`, the
    // proxy's `ServerAuthorizer::for_tenant`), never taken from the request.
    req.extensions_mut()
        .insert(axum::extract::OriginalUri(uri.clone()));
    *req.uri_mut() = uri;
    // The tenant's router matches the unprefixed path afresh.
    req.extensions_mut().remove::<axum::extract::MatchedPath>();
    req.extensions_mut().insert(RoutedTenant(tenant));
    let res = match inner.oneshot(req).await {
        Ok(res) => res,
        Err(never) => match never {},
    };
    match out_of_force {
        // A stream of the proxy ends with its state, whether its client reads it or not.
        Some((id, out)) => {
            let recheck = state
                .tenancy()
                .map_or(0, |t| t.platform().proxy.stream_recheck_seconds);
            let after = Duration::from_secs(recheck).saturating_add(taken_out::UNREAD_MARGIN);
            taken_out::bound(&id, out, after, res)
        }
        None => res,
    }
}

/// The state of the tenant `id` for its routes: built at its first request, and again once its
/// spec or keys entry changed (`crate::tenancy::runtime`). `None` when the tenant has no routes
/// (not registered, disabled, no keys) or its state could not be built and may not be tried
/// again yet ([`crate::tenant::TenantRegistry::built`]).
///
/// The build runs in a task of its own that holds the tenant's build lock until the result is
/// kept; this request waits on it. A request that goes away does not cancel it, and the
/// requests that wait for the lock meanwhile find its result. A panic in the build is a
/// failed build.
///
/// A build that is out of force when it ends (a reload landed meanwhile that changed the tenant,
/// its keys, its workers or the guard) is no answer, whether it gave a state or failed: the tenant
/// is looked at again as it is now, and built again when it still has routes. One tenants reload
/// can overtake two builds, since it puts the tenant's files in force and then its workers, so a
/// request builds up to three times. If the third build is out of force too, the request answers
/// `tenant_unknown` (fail closed), and no failure is kept, so the next request builds without a
/// wait (plan PR 9).
///
/// A `revoke` ([`crate::limits::is_tenant_revoke`]) holds none of its tenant's places yet, so
/// while it waits here it takes one of a small count of the tenant's own
/// ([`Limits::revoke_waits`](crate::limits::Limits::revoke_waits)), for each build anew.
async fn resolve_for(
    state: &Arc<AppState>,
    id: &TenantId,
    revoke: bool,
) -> Result<Arc<TenantState>, NoState> {
    for _ in 0..3 {
        match resolve_once(state, id, revoke).await? {
            Kept::Yes(answer) => return answer.ok_or(NoState::Unknown),
            Kept::OutOfForce => {}
        }
    }
    Err(NoState::Unknown)
}

/// Why [`resolve_for`] found no state for a request.
#[derive(Debug)]
enum NoState {
    /// The tenant has no routes, or its state cannot be built now.
    Unknown,
    /// The state is being built, and as many of the tenant's revokes as may wait for it do.
    Busy,
}

/// Tests: [`resolve_for`] a request that is no revoke.
#[cfg(test)]
pub(crate) async fn resolve(state: &Arc<AppState>, id: &TenantId) -> Option<Arc<TenantState>> {
    resolve_for(state, id, false).await.ok()
}

/// Build the state of the tenant of `spec`: its files read within the limit of a tenant's read
/// ([`crate::tenancy::reads`]), then the state built from them. Files that are late
/// fail the build, so no request waits for them longer. The outer error is a panic.
async fn build(
    app: &Arc<AppState>,
    spec: &Arc<TenantSpec>,
    keys: &Arc<TenantKeys>,
) -> std::thread::Result<anyhow::Result<Arc<TenantState>>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    #[cfg(test)]
    {
        let tenant = spec.id.clone();
        let hook = move |a: &AppState| {
            a.tenants()
                .builds
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            a.tenants().run_build_hook(tenant.as_str());
        };
        app.blocking(move |a| catch_unwind(AssertUnwindSafe(|| hook(a))))
            .await?;
    }
    let s = Arc::clone(spec);
    let what = crate::reload_reads::for_routes(spec.id.as_str(), app.tenants().others().scanned_at);
    let read = crate::tenancy::reads::one(app, &what, move |a| {
        catch_unwind(AssertUnwindSafe(|| crate::tenancy::runtime::read(a, &s)))
    });
    let files = match read.await {
        Ok(read) => match read? {
            Ok(files) => files,
            Err(e) => return Ok(Err(e)),
        },
        Err(late) => return Ok(Err(anyhow::anyhow!("reading its files: {late}"))),
    };
    let (s, k) = (Arc::clone(spec), Arc::clone(keys));
    let weak = Arc::downgrade(app);
    app.blocking(move |a| {
        catch_unwind(AssertUnwindSafe(|| {
            let built = Arc::new(crate::tenancy::runtime::build(a, &s, &k, files)?);
            // Its MCP proxy, before anyone can reach the state.
            crate::tenancy::proxy::mount(weak, a, &built, &s)?;
            Ok(built)
        }))
    })
    .await
}

/// One try of [`resolve_for`].
async fn resolve_once(state: &Arc<AppState>, id: &TenantId, revoke: bool) -> Result<Kept, NoState> {
    let registry = state.tenants();
    let Some((spec, keys)) = registry.routable(id) else {
        return Ok(Kept::Yes(None));
    };
    if let Some(built) = registry.built(id.as_str(), &spec, &keys, state.now()) {
        return Ok(Kept::Yes(built));
    }
    // Held until the state is there or this request goes away.
    let _waiting = if revoke {
        state
            .limits
            .revoke_waits(id.as_str())
            .map_err(|()| NoState::Busy)?
    } else {
        None
    };
    let building = registry.build_lock(id.as_str()).lock_owned().await;
    // The reloads as the build begins: a failure is stamped with this count, so a reload
    // made while it runs is not hidden behind its wait.
    let reloads = registry.reloads_now();
    // Built by the request that held the lock, or changed meanwhile.
    let Some((spec, keys)) = registry.routable(id) else {
        registry.release_build_lock(id.as_str(), building);
        return Ok(Kept::Yes(None));
    };
    if let Some(built) = registry.built(id.as_str(), &spec, &keys, state.now()) {
        return Ok(Kept::Yes(built));
    }
    let app = Arc::clone(state);
    let name = id.clone();
    // The task acts as this request was admitted to (`crate::cluster::Scope`), logs in its span
    // and holds its place (`crate::place`).
    let scope = crate::cluster::Scope::current();
    let span = tracing::Span::current();
    let task = tokio::spawn(crate::place::along(tracing::Instrument::instrument(
        crate::cluster::scoped(scope, async move {
            let built = match build(&app, &spec, &keys).await {
                Ok(Ok(t)) => Ok(t),
                Ok(Err(e)) => {
                    app.metrics.tenant_build_failed();
                    tracing::warn!(
                        tenant = %name,
                        error = %format!("{e:#}"),
                        "the tenant's routes cannot be built: it answers tenant_unknown until a \
                         retry or a reload builds them"
                    );
                    Err(())
                }
                Err(_) => {
                    app.metrics.tenant_build_failed();
                    tracing::error!(
                        tenant = %name,
                        "the build of the tenant's routes panicked: it answers tenant_unknown until \
                         a retry or a reload builds them"
                    );
                    Err(())
                }
            };
            let (kept, out) =
                app.tenants()
                    .keep_built(name.as_str(), spec, keys, built, reloads, app.now());
            out.let_go(app.tenants());
            app.tenants().release_build_lock(name.as_str(), building);
            kept
        }),
        span,
    )));
    Ok(task.await.unwrap_or(Kept::Yes(None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenant_path_splits_into_its_segment_and_the_unprefixed_path() {
        let cases = [
            ("/t/acme/token", Some(("acme", "/token"))),
            ("/t/acme/token/renew", Some(("acme", "/token/renew"))),
            ("/t/acme", Some(("acme", "/"))),
            ("/t/acme/", Some(("acme", "/"))),
            ("/t//token", Some(("", "/token"))),
            ("/t/a%2Fb/token", Some(("a%2Fb", "/token"))),
            ("/t/../token", Some(("..", "/token"))),
            (
                "/.well-known/oauth-authorization-server/t/acme",
                Some(("acme", "/.well-known/oauth-authorization-server")),
            ),
            (
                "/.well-known/oauth-protected-resource/t/acme/mcp/github",
                Some(("acme", "/.well-known/oauth-protected-resource/mcp/github")),
            ),
            (
                "/.well-known/authzen-configuration/t/acme",
                Some(("acme", "/.well-known/authzen-configuration")),
            ),
            ("/token", None),
            ("/tenants", None),
            ("/.well-known/jwks.json", None),
            ("/.well-known/oauth-authorization-server", None),
            ("/.well-known/oauth-authorization-serverx/t/acme", None),
            ("/admin/t/acme", None),
        ];
        for (path, want) in cases {
            let got = split(path);
            assert_eq!(got.as_ref().map(|(s, p)| (*s, p.as_str())), want, "{path}");
            assert_eq!(names_a_tenant(path), want.is_some(), "{path}");
        }
    }
}

#[cfg(test)]
#[path = "routes_tests.rs"]
pub(crate) mod routes_tests;
