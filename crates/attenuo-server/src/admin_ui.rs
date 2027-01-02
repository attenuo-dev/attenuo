//! The admin console listener (`[admin_ui]`): embedded console assets and the admin API, on a
//! port of their own.
//!
//! The console is not served on the main listener because that origin also serves
//! `/mcp/{server}`, where an upstream chooses the response `Content-Type`; a hostile upstream
//! answering `text/html` must never run script next to the admin token. On its own listener the
//! page and the API it calls are same-origin, so no CORS is needed and none is sent.
//!
//! What this router mounts:
//!
//! - `GET /admin/ui/` and `GET /admin/ui/{file}`: the files of `crates/attenuo-server/ui/`,
//!   compiled in with `include_bytes!` ([`ASSETS`]). `/` and `/admin/ui` redirect to
//!   `/admin/ui/`. Assets carry `Cache-Control: no-cache` and a SHA-256 `ETag`, and answer
//!   `If-None-Match` with 304, so a server upgrade never leaves a stale script running. With
//!   console sign-in on, `index.html` is served with one more element, [`SIGN_IN_META`];
//!   without it every file is served byte for byte as compiled in.
//! - `GET /favicon.svg`: the brand favicon (`ui/favicon.svg`, a copy of
//!   `assets/brand/favicon.svg` kept in the crate so it packages), the same asset as
//!   `/admin/ui/favicon.svg` with the same headers.
//! - The read-only admin routes ([`read_routes`]) behind [`require_admin`]: audit queries,
//!   entries and checkpoints, lease status and tree, the loaded policies, a lint of the policy
//!   file, the prune plan (`GET /admin/audit/prune/plan`, role `admin` as everywhere, for the
//!   state of the automatic prune), and the `POST /admin/policies/evaluate` dry run (JSON
//!   `Content-Type` required). One of them, `GET /admin/audit/checkpoint`, signs a checkpoint
//!   of the head when it has none; it is mounted as a read because it changes no recorded fact
//!   and the CLI treats it as one. `POST /admin/audit/prune` and `GET /admin/audit/anchors`
//!   are never mounted here.
//! - `GET /admin/whoami` answers here with one more member, `console`: `{"allow_write": bool,
//!   "audit_prune": "off" | "manual" | "auto"}` ([`ConsoleSettings`]), so the page knows at
//!   login whether to offer its write actions and whether there is an automatic prune to show.
//! - With `[admin_ui] allow_write = true` only, the routes that change state
//!   ([`write_routes`]), which also require `Content-Type: application/json`. Without it,
//!   `POST /admin/leases/revoke` is still mounted for its dry run (`?preview=true`, JSON
//!   `Content-Type` required) and answers a revocation with 404, and `POST
//!   /admin/approvals/{id}` answers 404 rather than the 405 its `GET` route would give.
//! - Never `POST /admin/root-token`, whatever `[dev] allow_root_mint` says.
//!
//! Every response, errors and 404s included, carries [`SECURITY_HEADERS`]; every response that
//! is not an asset also carries `Cache-Control: no-store`.
//!
//! With `[admin_ui.tls]` the listener speaks HTTPS only (`crate::run` serves it with the
//! section's certificate, which `POST /admin/tls/reload` swaps), and this router refuses with
//! `500` any request that did not come over TLS, as the main router does with `[server.tls]`.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use sha2::Digest;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::config::PruneMode;
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::routes::admin::{self, require_admin};
use crate::routes::extract::{Body, Path, Query};
use crate::routes::{approvals, keys, policies, retention, tls_reload};
use crate::state::AppState;

/// Where the console lives on its listener. Asset paths are relative to it.
pub const UI_PREFIX: &str = "/admin/ui/";

/// The `Content-Security-Policy` of every console-listener response: nothing but same-origin
/// scripts, styles, images and `fetch`, no inline script, no framing, no form posts, and
/// Trusted Types so that a DOM sink cannot take a plain string.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                       connect-src 'self'; form-action 'none'; frame-ancestors 'none'; \
                       base-uri 'none'; require-trusted-types-for 'script'";

/// Headers set on every response of the console listener, overriding any a handler set.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
];

/// One embedded console file.
#[derive(Debug, Clone, Copy)]
pub struct Asset {
    /// Path below [`UI_PREFIX`]; `index.html` is also served at the prefix itself.
    pub path: &'static str,
    /// The `Content-Type` it is served with.
    pub content_type: &'static str,
    /// The file, as compiled in.
    pub bytes: &'static [u8],
}

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const SVG: &str = "image/svg+xml";

/// The console files. A fixed table rather than a directory walk, so what ships is exactly
/// what is listed here and reviewed; a new file is one entry. Paths are flat (the asset route
/// takes one path segment), so the views are `view-*.js` rather than a `views/` directory.
pub const ASSETS: &[Asset] = &[
    Asset {
        path: "index.html",
        content_type: HTML,
        bytes: include_bytes!("../ui/index.html"),
    },
    Asset {
        path: "app.css",
        content_type: CSS,
        bytes: include_bytes!("../ui/app.css"),
    },
    Asset {
        path: "favicon.svg",
        content_type: SVG,
        bytes: include_bytes!("../ui/favicon.svg"),
    },
    Asset {
        path: "app.js",
        content_type: JS,
        bytes: include_bytes!("../ui/app.js"),
    },
    Asset {
        path: "api.js",
        content_type: JS,
        bytes: include_bytes!("../ui/api.js"),
    },
    Asset {
        path: "dom.js",
        content_type: JS,
        bytes: include_bytes!("../ui/dom.js"),
    },
    Asset {
        path: "view-approvals.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-approvals.js"),
    },
    Asset {
        path: "view-audit.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-audit.js"),
    },
    Asset {
        path: "view-entry.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-entry.js"),
    },
    Asset {
        path: "view-lease.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-lease.js"),
    },
    Asset {
        path: "view-policy.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-policy.js"),
    },
    Asset {
        path: "view-reload.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-reload.js"),
    },
    Asset {
        path: "view-platform.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-platform.js"),
    },
    Asset {
        path: "view-verify.js",
        content_type: JS,
        bytes: include_bytes!("../ui/view-verify.js"),
    },
];

/// Marks a response as a static asset, so [`security_headers`] leaves its `no-cache` alone.
#[derive(Debug, Clone, Copy)]
struct AssetResponse;

/// An asset as served: its bytes (for `index.html` with console sign-in, the page with
/// [`SIGN_IN_META`] added) and their precomputed strong `ETag`.
struct Served {
    path: &'static str,
    content_type: &'static str,
    bytes: axum::body::Bytes,
    etag: HeaderValue,
}

type AssetTable = Arc<Vec<Served>>;

/// The `name` of the `<meta>` element that tells the page console sign-in is on, before it
/// holds any credential. Its `content` is [`SIGN_IN_TOKEN_LOGIN_ALLOWED`] or
/// [`SIGN_IN_TOKEN_LOGIN_OFF`] (`[admin_ui.oidc] allow_token_login`). Without sign-in the page
/// has no such element and is served byte for byte as compiled in.
///
/// It is the smallest signal that lets the page choose between "Sign in" and the token form
/// without a credential, and it says nothing new: `GET /admin/ui/login` already tells anyone
/// whether sign-in is on (a redirect or 404), and any bearer on a console without token login
/// already gets 403 `console_token_login_disabled`. Both values are fixed text chosen by the
/// server; nothing from the provider, the config's strings or a request is put in the page.
/// A `<meta>` element, not an inline script, so the CSP stays as it is.
pub const SIGN_IN_META: &str = "attenuo-console-sign-in";
/// See [`SIGN_IN_META`]: sign-in is on and the token form is offered as break-glass.
pub const SIGN_IN_TOKEN_LOGIN_ALLOWED: &str = "token-login-allowed";
/// See [`SIGN_IN_META`]: sign-in is on and token login is off.
pub const SIGN_IN_TOKEN_LOGIN_OFF: &str = "token-login-off";

/// Where [`SIGN_IN_META`] goes in `index.html`: right after this line, which is there once.
const SIGN_IN_ANCHOR: &str = "<meta name=\"referrer\" content=\"no-referrer\">\n";

/// `index.html` with [`SIGN_IN_META`] for `allow_token_login`.
fn index_with_sign_in(page: &[u8], allow_token_login: bool) -> Vec<u8> {
    let text = std::str::from_utf8(page).expect("the console page is UTF-8");
    let at = text
        .find(SIGN_IN_ANCHOR)
        .expect("the console page has the referrer <meta> line")
        + SIGN_IN_ANCHOR.len();
    let value = if allow_token_login {
        SIGN_IN_TOKEN_LOGIN_ALLOWED
    } else {
        SIGN_IN_TOKEN_LOGIN_OFF
    };
    let meta = format!("<meta name=\"{SIGN_IN_META}\" content=\"{value}\">\n");
    let mut out = String::with_capacity(text.len() + meta.len());
    out.push_str(&text[..at]);
    out.push_str(&meta);
    out.push_str(&text[at..]);
    out.into_bytes()
}

/// The served assets. `sign_in` is `Some(allow_token_login)` with console sign-in on, which
/// changes `index.html` only ([`SIGN_IN_META`]); `None` serves every file as compiled in.
fn asset_table(sign_in: Option<bool>) -> AssetTable {
    Arc::new(
        ASSETS
            .iter()
            .map(|a| {
                let bytes = match (a.path, sign_in) {
                    ("index.html", Some(allow)) => {
                        axum::body::Bytes::from(index_with_sign_in(a.bytes, allow))
                    }
                    _ => axum::body::Bytes::from_static(a.bytes),
                };
                Served {
                    path: a.path,
                    content_type: a.content_type,
                    etag: HeaderValue::from_str(&format!(
                        "\"{}\"",
                        hex::encode(sha2::Sha256::digest(&bytes))
                    ))
                    .expect("hex is a valid header value"),
                    bytes,
                }
            })
            .collect(),
    )
}

/// What the console listener's `GET /admin/whoami` adds to the answer, as its `console`
/// member: whether this listener mounts the write routes (`[admin_ui] allow_write`) and
/// `[audit.retention] prune`. Both are settings, not data: the page uses them to hide the
/// write actions a read-only listener would refuse, and to ask for the prune plan only when
/// there is an automatic prune to show (the plan answers 409 otherwise, which the browser
/// would log on every visit).
#[derive(Debug, Clone, Copy)]
pub struct ConsoleSettings {
    /// `[admin_ui] allow_write`.
    pub allow_write: bool,
    /// With console sign-in (`[admin_ui.oidc]`): its `allow_token_login`. `None` without it.
    pub sso_allow_token_login: Option<bool>,
}

/// `GET /admin/whoami` on the console listener: [`admin::whoami`] (with tenancy on, its `roles`
/// member lists the tenants the caller has a role in, which the page's tenant picker is built
/// from) plus `"console": {"allow_write": bool, "audit_prune": "off" | "manual" | "auto"}`.
///
/// With console sign-in on, also `"auth": "token" | "session"` and `console.sso`
/// (`{"allow_token_login": bool}`); for a session, `"csrf_token"` (the token every other
/// request of the session must carry in `X-Attenuo-CSRF`) and `"sso": {"issuer", "sub",
/// "display", "auth_time", "acr"}`. A bearer never gets a CSRF token. Without sign-in the
/// answer is as it always was.
async fn console_whoami(
    State(state): State<Arc<AppState>>,
    axum::Extension(settings): axum::Extension<ConsoleSettings>,
    auth: Option<axum::Extension<crate::console_oidc::ConsoleAuth>>,
    session: Option<axum::Extension<Arc<crate::console_oidc::SessionRoles>>>,
    axum::Extension(who): axum::Extension<AdminIdentity>,
) -> axum::Json<serde_json::Value> {
    let sso = who.sso.clone();
    let mut body = admin::whoami_body(&state, &who, session.as_deref().map(AsRef::as_ref));
    let prune = match state.retention.prune {
        PruneMode::Off => "off",
        PruneMode::Manual => "manual",
        PruneMode::Auto => "auto",
    };
    body["console"] = serde_json::json!({
        "allow_write": settings.allow_write,
        "audit_prune": prune,
    });
    let Some(allow_token_login) = settings.sso_allow_token_login else {
        return axum::Json(body);
    };
    body["console"]["sso"] = serde_json::json!({ "allow_token_login": allow_token_login });
    match auth.map(|a| a.0) {
        Some(crate::console_oidc::ConsoleAuth::Session {
            csrf,
            auth_time,
            acr,
        }) => {
            body["auth"] = "session".into();
            body["csrf_token"] = csrf.into();
            if let Some(op) = sso {
                body["sso"] = serde_json::json!({
                    "issuer": op.issuer,
                    "sub": op.sub,
                    "display": op.display,
                    "auth_time": auth_time,
                    "acr": acr,
                });
            }
        }
        _ => body["auth"] = "token".into(),
    }
    axum::Json(body)
}

/// The admin routes the console listener always mounts: those without side effects on leases
/// or policy. `POST /admin/policies/evaluate` is a dry run (no lease check, no audit record),
/// so it is here too; being a `POST` it requires a JSON `Content-Type` like the write routes.
/// `GET /admin/audit/prune/plan` reads only (a plan and the automatic prune's state); it needs
/// the `admin` role here as on the admin API, and the prune itself is not mounted.
/// `GET /admin/console/accounts` and `GET /admin/console/groups` need the `admin` role too.
/// `GET /admin/whoami` needs the [`ConsoleSettings`] extension, which [`router`] adds.
pub fn read_routes() -> Router<Arc<AppState>> {
    let evaluate = Router::new()
        .route(
            "/admin/policies/evaluate",
            post(policies::evaluate_policies),
        )
        .route_layer(middleware::from_fn(require_json));
    Router::new()
        .route("/admin/whoami", get(console_whoami))
        .route("/admin/audit", get(admin::audit_range))
        .route("/admin/audit/verify", get(admin::audit_verify))
        // Signs a checkpoint of the head when it has none yet; a read for the CLI and here.
        .route("/admin/audit/checkpoint", get(admin::audit_checkpoint))
        .route("/admin/audit/checkpoints", get(admin::audit_checkpoints))
        .route("/admin/audit/entries/{seq}", get(admin::audit_entry))
        .route("/admin/audit/records/{id}", get(admin::audit_record))
        .route("/admin/audit/export", get(admin::audit_export))
        .route("/admin/audit/export/sinks", get(admin::audit_export_sinks))
        // Reads only; role `admin` (ROUTE_ROLES). `POST /admin/audit/prune` is never here.
        .route("/admin/audit/prune/plan", get(retention::prune_plan))
        // The accounts and groups of the identity provider: reads only, role `admin`.
        .route(
            "/admin/console/accounts",
            get(crate::scim::admin::list_accounts),
        )
        .route(
            "/admin/console/groups",
            get(crate::scim::admin::list_groups),
        )
        .route("/admin/leases/{lease_id}", get(admin::lease_status))
        .route("/admin/leases/{lease_id}/tree", get(admin::lease_tree))
        .route("/admin/policies", get(policies::get_policies))
        .route("/admin/policies/check", get(policies::check_policies))
        .route("/admin/approvals", get(approvals::admin_list))
        .route("/admin/approvals/{id}", get(approvals::admin_get))
        .merge(evaluate)
}

/// `POST /admin/leases/revoke` on a console listener without `allow_write`: only the dry run
/// (`?preview=true`) is served, so the lease page can show what revoking a chain or a user
/// would change. A revocation is answered 404, as the write routes are when not mounted.
pub(crate) async fn selector_preview_only(
    state: State<Arc<AppState>>,
    tenant: crate::tenant::TenantCtx,
    who: axum::Extension<crate::operators::AdminIdentity>,
    q: Query<admin::SelectorRevokeQuery>,
    Body(body): Body,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    if !q.preview {
        return Err(ApiError::not_found(
            "writes are disabled on the console listener; only `?preview=true` is served",
        ));
    }
    admin::revoke_by_selector(state, tenant, who, q, Body(body)).await
}

/// `POST /admin/approvals/{id}` on a console listener without `allow_write`: answered 404, as
/// the write routes are when not mounted, although `GET` on the same path is a read route.
pub(crate) async fn write_disabled() -> ApiError {
    ApiError::not_found("writes are disabled on the console listener")
}

/// The admin routes that change state, mounted on the console listener only with
/// `[admin_ui] allow_write = true`. Each requires a JSON `Content-Type` ([`require_json`]).
/// `POST /admin/root-token` is deliberately absent and must never be added.
pub fn write_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/leases/{lease_id}/revoke", post(admin::revoke_lease))
        .route("/admin/leases/revoke", post(admin::revoke_by_selector))
        .route("/admin/budgets/refund", post(admin::refund_budget))
        .route("/admin/policies/reload", post(admin::reload_policies))
        .route("/admin/operators/reload", post(admin::reload_operators))
        .route("/admin/agents/reload", post(admin::reload_agents))
        .route("/admin/keys/reload", post(keys::reload_keys))
        .route("/admin/tls/reload", post(tls_reload::reload_tls))
        .route("/admin/approvals/{id}", post(approvals::admin_decide))
        .route(
            "/admin/console/sessions/revoke",
            post(crate::console_oidc::revoke_sessions),
        )
        .route_layer(middleware::from_fn(require_json))
}

/// The platform's routes of the tenant views (ADR-0039 section 4), mounted on the console
/// listener with tenancy on only: the tenants as loaded (`GET /admin/tenants`, a read) and,
/// with `allow_write`, a platform admin's access to one tenant (`POST
/// /admin/tenants/{tenant}/access`, a step-up route for a console session). Both are platform
/// routes: a tenant's operator gets the unknown tenant's `404`.
pub fn tenancy_routes(allow_write: bool) -> Router<Arc<AppState>> {
    let reads = Router::new()
        .route("/admin/tenants", get(crate::tenancy::admin::list_tenants))
        .merge(crate::routes::platform_chain::reads());
    if !allow_write {
        return reads;
    }
    reads.merge(
        Router::new()
            .route(
                "/admin/tenants/{tenant}/access",
                post(crate::tenancy::access::grant_access),
            )
            .route_layer(middleware::from_fn(require_json)),
    )
}

/// The handlers of a tenant's admin routes on the console listener, at their unprefixed paths:
/// what `/t/{tenant}/admin/...` reaches after the dispatch of the tenant routes resolved the
/// tenant (`crate::tenancy::admin_routes::routes_to`). The same reads as [`read_routes`] that a
/// tenant has, and the same writes as [`write_routes`] with `allow_write` (or the dry run and
/// the 404s without it); behind `auth`, the console's gate ([`require_admin`], or with sign-in
/// `console_auth`, the CSRF and step-up rules included), which runs after the dispatch, so it
/// checks the scope against the tenant of the path.
pub(crate) fn tenant_handlers(
    state: &Arc<AppState>,
    oidc: Option<crate::console_oidc::Ctx>,
    allow_write: bool,
) -> Router {
    let api = tenant_reads().merge(tenant_posts(&state.limits, allow_write));
    let api = match oidc {
        Some(ctx) => api.route_layer(middleware::from_fn_with_state(
            ctx,
            crate::console_oidc::console_auth,
        )),
        None => api.route_layer(middleware::from_fn_with_state(state.clone(), require_admin)),
    };
    // Added last, so it wraps the gate and its 401/403/404 answers get the headers, as the
    // admin API's tenant routes do.
    api.route_layer(middleware::from_fn(admin::admin_response_headers))
        .with_state(state.clone())
}

/// The reads of [`tenant_handlers`]: those of [`read_routes`] that a tenant has, and the
/// tenant's readiness, which only a tenant has.
fn tenant_reads() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/whoami", get(admin::whoami))
        .route(
            "/admin/readyz",
            get(crate::tenancy::readiness::tenant_readyz),
        )
        .route("/admin/audit", get(admin::audit_range))
        .route("/admin/audit/verify", get(admin::audit_verify))
        .route("/admin/audit/checkpoint", get(admin::audit_checkpoint))
        .route("/admin/audit/checkpoints", get(admin::audit_checkpoints))
        .route("/admin/audit/entries/{seq}", get(admin::audit_entry))
        .route("/admin/audit/records/{id}", get(admin::audit_record))
        .route("/admin/audit/export", get(admin::audit_export))
        .route("/admin/audit/export/sinks", get(admin::audit_export_sinks))
        .route("/admin/leases/{lease_id}", get(admin::lease_status))
        .route("/admin/leases/{lease_id}/tree", get(admin::lease_tree))
        .route("/admin/policies", get(policies::get_policies))
        .route("/admin/approvals", get(approvals::admin_list))
}

/// The `POST`s of [`tenant_handlers`], each with a JSON `Content-Type`: the dry run always;
/// the tenant's writes with `allow_write`, else the selector dry run alone and a 404 for a
/// decision, as on the unprefixed routes. A revoke, the dry run too, takes its place here, after
/// the console's gate ([`crate::limits::revoke_place`]).
fn tenant_posts(limits: &Arc<crate::limits::Limits>, allow_write: bool) -> Router<Arc<AppState>> {
    use crate::tenancy::{key_reload, policy_reload};
    let place = || middleware::from_fn_with_state(Arc::clone(limits), crate::limits::revoke_place);
    if allow_write {
        Router::new()
            .route(
                "/admin/policies/evaluate",
                post(policies::evaluate_policies),
            )
            .route(
                "/admin/leases/{lease_id}/revoke",
                post(admin::revoke_lease).layer(place()),
            )
            .route(
                "/admin/leases/revoke",
                post(admin::revoke_by_selector).layer(place()),
            )
            .route("/admin/budgets/refund", post(admin::refund_budget))
            .route(
                "/admin/policies/reload",
                post(policy_reload::reload_own_policies),
            )
            .route("/admin/keys/reload", post(key_reload::reload_own_keys))
            .route(
                "/admin/approvals/{id}",
                get(approvals::admin_get).post(approvals::admin_decide),
            )
            .route_layer(middleware::from_fn(require_json))
    } else {
        Router::new()
            .route(
                "/admin/policies/evaluate",
                post(policies::evaluate_policies),
            )
            .route(
                "/admin/leases/revoke",
                post(selector_preview_only).layer(place()),
            )
            .route(
                "/admin/approvals/{id}",
                get(approvals::admin_get).post(write_disabled),
            )
            .route_layer(middleware::from_fn(require_json))
    }
}

/// The console listener's router over an existing state. See the module docs for what it
/// mounts; `config.admin_ui.allow_write` decides whether [`write_routes`] are included. With
/// `[admin_ui.oidc]` (the state's [`AppState::console_oidc`]), console sign-in is on.
pub fn router(state: Arc<AppState>, config: &Config) -> Router {
    let oidc = state.console_oidc().cloned();
    router_with(state, config, oidc)
}

fn router_with(
    state: Arc<AppState>,
    config: &Config,
    oidc: Option<Arc<crate::console_oidc::ConsoleOidc>>,
) -> Router {
    let mut api = read_routes();
    if config.admin_ui.allow_write {
        api = api.merge(write_routes());
    } else {
        api = api.merge(
            Router::new()
                .route("/admin/leases/revoke", post(selector_preview_only))
                // The path is mounted for its GET, so without this a decision would be 405,
                // which the console does not read as "writes are disabled".
                .route("/admin/approvals/{id}", post(write_disabled))
                .route_layer(middleware::from_fn(require_json)),
        );
    }
    // With tenancy on: the platform's tenant routes behind the console's gate below, and the
    // tenants' admin routes, whose gate runs after their dispatch (added after the gate).
    let tenancy = state.tenancy().is_some();
    if tenancy {
        api = api.merge(tenancy_routes(config.admin_ui.allow_write));
    }
    let forwarded = state.forwarded.as_ref().map(|f| f.pki.clone());
    // `require_admin` is added last so it runs first: no bearer is 401 before anything else.
    // With console sign-in, `console_auth` takes its place: the session cookie or a bearer.
    let api = api.layer(axum::Extension(ConsoleSettings {
        allow_write: config.admin_ui.allow_write,
        sso_allow_token_login: oidc.as_ref().map(|o| o.allow_token_login()),
    }));
    let api = match &oidc {
        Some(oidc) => {
            let ctx = crate::console_oidc::Ctx {
                state: state.clone(),
                oidc: oidc.clone(),
            };
            api.route_layer(middleware::from_fn_with_state(
                ctx.clone(),
                crate::console_oidc::console_auth,
            ))
            .with_state(state.clone())
            .merge(crate::console_oidc::routes(ctx))
        }
        None => api
            .route_layer(middleware::from_fn_with_state(state.clone(), require_admin))
            .with_state(state.clone())
            // Mounted without sign-in too, with the methods sign-in uses, so that the leadership gate classes them as it
            // does with sign-in (a standby answers 503) and they never reach the asset route.
            // No cookie is read or set.
            .merge(
                Router::new()
                    .route("/admin/ui/login", get(sign_in_off))
                    .route("/admin/ui/callback", get(sign_in_off))
                    .route("/admin/ui/logout", post(sign_in_off))
                    .route("/admin/ui/step-up", post(sign_in_off)),
            ),
    };

    let api = if tenancy {
        let ctx = oidc.as_ref().map(|oidc| crate::console_oidc::Ctx {
            state: state.clone(),
            oidc: oidc.clone(),
        });
        let handlers = tenant_handlers(&state, ctx.clone(), config.admin_ui.allow_write);
        let caps = Some(&state.limits);
        api.merge(
            crate::tenancy::admin_routes::routes_to(handlers, caps, ctx).with_state(state.clone()),
        )
    } else {
        api
    };

    let assets = Router::new()
        .route("/", get(redirect_to_ui))
        .route("/admin/ui", get(redirect_to_ui))
        .route("/favicon.svg", get(favicon))
        .route(UI_PREFIX, get(index))
        .route("/admin/ui/{file}", get(asset))
        .with_state(asset_table(oidc.as_ref().map(|o| o.allow_token_login())));

    // The self-fence ([`crate::cluster::gate`]): the static files are served on every node,
    // the admin routes only by the leader.
    let leadership = state.leadership.clone();
    let app = api
        .merge(assets)
        .fallback(not_found)
        // `[limits] request_body_timeout_seconds`, as on the other listeners.
        .layer(middleware::from_fn_with_state(
            state.limits.clone(),
            crate::limits::deadlines,
        ))
        .layer(middleware::from_fn_with_state(
            (leadership, crate::cluster::Listener::Console),
            crate::cluster::gate,
        ));
    crate::takeover::install(&state);
    // With `[server.forwarded_client_cert]`: a `Client-Cert` header here is refused (400).
    let app = match forwarded {
        Some(pki) => app.layer(middleware::from_fn_with_state(
            pki,
            crate::forwarded::headers,
        )),
        None => app,
    };
    // `[admin_ui.tls]`: nothing runs for a request that did not come over TLS (500), so the
    // router is never served in cleartext by something other than `crate::run`. Inside the
    // security headers, so that answer carries them too.
    let app = if state.console_tls.is_some() {
        app.layer(middleware::from_fn_with_state(
            crate::tls::ADMIN_UI_TLS,
            crate::listen::require_tls,
        ))
    } else {
        app
    };
    app.layer(middleware::from_fn(security_headers))
        // The span records the route template, never the URI (SR-90).
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(attenuo_proxy::http_trace::request_span)
                .on_failure(attenuo_proxy::http_trace::BoundedOnFailure),
        )
        .layer(middleware::from_fn(crate::early_close::mark_early_refusal))
}

async fn redirect_to_ui() -> Redirect {
    Redirect::to(UI_PREFIX)
}

async fn sign_in_off() -> ApiError {
    ApiError::not_found("console sign-in is not configured")
}

async fn not_found() -> ApiError {
    ApiError::not_found("no such route on the console listener")
}

async fn index(State(table): State<AssetTable>, headers: HeaderMap) -> Response {
    serve_asset(&table, "index.html", &headers)
}

async fn favicon(State(table): State<AssetTable>, headers: HeaderMap) -> Response {
    serve_asset(&table, "favicon.svg", &headers)
}

async fn asset(
    State(table): State<AssetTable>,
    Path(file): Path<String>,
    headers: HeaderMap,
) -> Response {
    serve_asset(&table, &file, &headers)
}

fn serve_asset(table: &[Served], path: &str, headers: &HeaderMap) -> Response {
    let Some(served) = table.iter().find(|s| s.path == path) else {
        return ApiError::not_found(format!("no console asset `{path}`")).into_response();
    };
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| etag_matches(v, &served.etag));
    let mut resp = if not_modified {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(served.content_type),
            )],
            served.bytes.clone(),
        )
            .into_response()
    };
    let h = resp.headers_mut();
    h.insert(header::ETAG, served.etag.clone());
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.extensions_mut().insert(AssetResponse);
    resp
}

/// `If-None-Match` (RFC 9110 §13.1.2): `*`, or a list of entity tags compared weakly.
fn etag_matches(if_none_match: &str, etag: &HeaderValue) -> bool {
    let ours = etag.as_bytes();
    if_none_match
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag).as_bytes() == ours)
}

/// Middleware on every console-listener response: [`SECURITY_HEADERS`], plus
/// `Cache-Control: no-store` on everything but static assets (API answers, redirects, 401,
/// 403 and 404 alike), so no admin data is kept in a browser or proxy cache.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let is_asset = resp.extensions().get::<AssetResponse>().is_some();
    let h = resp.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        h.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    if !is_asset {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    resp
}

/// Middleware on the console's write routes: a `POST` must say `Content-Type:
/// application/json` (parameters such as `charset` allowed), or it gets 415. A browser cannot
/// send that type cross-site without a CORS preflight, which this listener never grants, so a
/// form or `no-cors` request from another page never reaches a handler.
pub async fn require_json(req: Request, next: Next) -> Response {
    if req.method() == Method::POST && !is_json(req.headers()) {
        return not_json().into_response();
    }
    next.run(req).await
}

/// The 415 of a console request without a JSON `Content-Type`.
pub(crate) fn not_json() -> ApiError {
    ApiError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        "console requests must have Content-Type: application/json",
    )
}

/// Whether `headers` say `Content-Type: application/json` (parameters allowed).
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_comparison() {
        let etag = HeaderValue::from_static("\"abc\"");
        assert!(etag_matches("\"abc\"", &etag));
        assert!(etag_matches("W/\"abc\"", &etag));
        assert!(etag_matches("\"x\", \"abc\"", &etag));
        assert!(etag_matches("*", &etag));
        assert!(!etag_matches("\"abd\"", &etag));
        assert!(!etag_matches("abc", &etag));
    }

    #[test]
    fn json_content_type_check() {
        let with = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_str(v).unwrap());
            is_json(&h)
        };
        assert!(with("application/json"));
        assert!(with("Application/JSON; charset=utf-8"));
        assert!(!with("text/plain"));
        assert!(!with("application/x-www-form-urlencoded"));
        assert!(!with("application/jsonp"));
        assert!(!is_json(&HeaderMap::new()));
    }

    /// What [`unsafe_markup`] refuses in every script and page: the HTML-parsing sinks,
    /// string-to-code calls and `javascript:` URLs. The console builds every node with
    /// `createElement`/`textContent`, and the CSP's Trusted Types would throw on these anyway;
    /// this test keeps them out of the source so a regression fails CI rather than a browser.
    const FORBIDDEN: &[&str] = &[
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "javascript:",
    ];

    /// Every reason `text` (the asset at `path`) breaks the console's markup rules.
    fn unsafe_markup(path: &str, text: &str) -> Vec<String> {
        let mut found: Vec<String> = FORBIDDEN
            .iter()
            .filter(|f| text.contains(**f))
            .map(|f| format!("{path}: `{f}`"))
            .collect();
        if text.contains("style=") {
            found.push(format!("{path}: `style=`"));
        }
        if !path.ends_with(".html") && !path.ends_with(".svg") {
            return found;
        }
        let lower = text.to_ascii_lowercase();
        let b = lower.as_bytes();
        for (i, _) in lower.match_indices("on") {
            // An attribute starts after whitespace: ` onclick=`, `\nonload =`.
            if i == 0 || !b[i - 1].is_ascii_whitespace() {
                continue;
            }
            let name_end = i
                + 2
                + b[i + 2..]
                    .iter()
                    .take_while(|c| c.is_ascii_lowercase())
                    .count();
            let rest = lower[name_end..].trim_start();
            if name_end > i + 2 && rest.starts_with('=') {
                found.push(format!("{path}: inline handler `{}`", &lower[i..name_end]));
            }
        }
        for (i, _) in lower.match_indices("style") {
            let attr = i > 0 && b[i - 1].is_ascii_whitespace();
            if (attr && lower[i + 5..].trim_start().starts_with('=')) || (i > 0 && b[i - 1] == b'<')
            {
                found.push(format!("{path}: inline style at byte {i}"));
            }
        }
        for (i, _) in lower.match_indices("<script") {
            let Some(close) = lower[i..].find('>') else {
                found.push(format!("{path}: unterminated <script"));
                continue;
            };
            let tag = &lower[i..i + close];
            let body_starts = i + close + 1;
            if !tag.contains(" src=") || !lower[body_starts..].starts_with("</script>") {
                found.push(format!("{path}: inline <script> at byte {i}"));
            }
        }
        found
    }

    #[test]
    fn no_asset_contains_an_html_sink_or_inline_code() {
        let mut found = Vec::new();
        for a in ASSETS.iter().filter(|a| !a.path.ends_with(".css")) {
            let text = std::str::from_utf8(a.bytes).expect("console assets are UTF-8");
            found.extend(unsafe_markup(a.path, text));
        }
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn the_markup_scan_catches_each_rule() {
        let bad_js = [
            "el.innerHTML = x",
            "el.outerHTML = x",
            "el.insertAdjacentHTML('beforeend', x)",
            "document.write(x)",
            "eval(x)",
            "new Function('return 1')",
            "a.href = 'javascript:alert(1)'",
        ];
        for js in bad_js {
            assert!(!unsafe_markup("x.js", js).is_empty(), "{js}");
        }
        let bad_html = [
            "<img src=x onerror=alert(1)>",
            "<body\nonload = \"go()\">",
            "<div style=\"color:red\">",
            "<style>p{}</style>",
            "<script>alert(1)</script>",
            "<script src=\"a.js\">alert(1)</script>",
            "<script type=\"module\"></script>",
        ];
        for html in bad_html {
            assert!(!unsafe_markup("x.html", html).is_empty(), "{html}");
        }
        let fine = [
            ("x.html", "<script type=\"module\" src=\"app.js\"></script><button id=\"lock\" hidden>Lock</button>"),
            ("x.html", "<p>Questions on one line</p>"),
            ("x.js", "el.textContent = reason; const done = () => onChain(id);"),
        ];
        for (path, text) in fine {
            assert!(
                unsafe_markup(path, text).is_empty(),
                "{text}: {:?}",
                unsafe_markup(path, text)
            );
        }
    }

    /// With console sign-in the page gets one `<meta>` with a fixed value after the referrer
    /// line, and nothing else changes; without it every file is served as compiled in.
    #[test]
    fn the_sign_in_signal_is_one_meta_element_in_the_page_only() {
        let index = ASSETS.iter().find(|a| a.path == "index.html").unwrap();
        let text = std::str::from_utf8(index.bytes).unwrap();
        assert_eq!(text.matches(SIGN_IN_ANCHOR).count(), 1);
        assert!(!text.contains(SIGN_IN_META));
        let plain = asset_table(None);
        for (served, a) in plain.iter().zip(ASSETS) {
            assert_eq!(&served.bytes[..], a.bytes, "{}", a.path);
        }
        for (allow, value) in [
            (true, SIGN_IN_TOKEN_LOGIN_ALLOWED),
            (false, SIGN_IN_TOKEN_LOGIN_OFF),
        ] {
            let table = asset_table(Some(allow));
            for (served, a) in table.iter().zip(ASSETS) {
                if a.path != "index.html" {
                    assert_eq!(&served.bytes[..], a.bytes, "{}", a.path);
                    continue;
                }
                let page = std::str::from_utf8(&served.bytes).unwrap();
                let meta = format!("<meta name=\"{SIGN_IN_META}\" content=\"{value}\">\n");
                assert_eq!(page.matches(SIGN_IN_META).count(), 1, "{page}");
                assert!(page.contains(&format!("{SIGN_IN_ANCHOR}{meta}")), "{page}");
                assert_eq!(page.replacen(&meta, "", 1), text);
                assert!(unsafe_markup("index.html", page).is_empty());
                let plain_index = plain.iter().find(|s| s.path == "index.html").unwrap();
                assert_ne!(served.etag, plain_index.etag);
                assert_eq!(
                    served.etag.to_str().unwrap(),
                    format!("\"{}\"", hex::encode(sha2::Sha256::digest(&served.bytes)))
                );
            }
        }
    }

    /// No console script touches Web Storage, IndexedDB or `document.cookie`: the admin token
    /// and the session's CSRF token live in page memory only, and the session cookie is
    /// `HttpOnly` (the browser test checks that too). One exception, in `api.js` only: the
    /// action a step-up retries (method, path and JSON body, no credential) is kept in
    /// `sessionStorage` under one key for the trip to the provider, and taken out at the next
    /// load; the three calls on that key are the only Web Storage the scripts may name.
    #[test]
    fn no_asset_uses_browser_storage_or_reads_cookies() {
        const STEP_UP_CALLS: &[&str] = &[
            "sessionStorage.setItem(STEP_UP_KEY,",
            "sessionStorage.getItem(STEP_UP_KEY)",
            "sessionStorage.removeItem(STEP_UP_KEY)",
        ];
        const STORAGE: &[&str] = &[
            "localStorage.",
            "localStorage[",
            "sessionStorage.",
            "sessionStorage[",
            "indexedDB",
            "document.cookie",
            "cookieStore",
        ];
        let mut found = Vec::new();
        for a in ASSETS
            .iter()
            .filter(|a| a.path.ends_with(".js") || a.path.ends_with(".html"))
        {
            let mut text = std::str::from_utf8(a.bytes).unwrap().to_owned();
            if a.path == "api.js" {
                for call in STEP_UP_CALLS {
                    assert_eq!(text.matches(call).count(), 1, "api.js: {call}");
                    text = text.replace(call, "");
                }
            }
            found.extend(
                STORAGE
                    .iter()
                    .filter(|f| text.contains(**f))
                    .map(|f| format!("{}: `{f}`", a.path)),
            );
        }
        assert!(found.is_empty(), "{found:#?}");
    }

    /// The embedded favicon is the brand file, byte for byte (the crate keeps its own copy so
    /// that it packages), and the SVG markup scan above covers it: no script, no handler.
    #[test]
    fn favicon_is_the_brand_file() {
        let fav = ASSETS.iter().find(|a| a.path == "favicon.svg").unwrap();
        assert_eq!(
            fav.bytes,
            include_bytes!("../../../assets/brand/favicon.svg"),
            "crates/attenuo-server/ui/favicon.svg differs from assets/brand/favicon.svg"
        );
        assert_eq!(fav.content_type, "image/svg+xml");
        let text = std::str::from_utf8(fav.bytes).unwrap().to_ascii_lowercase();
        assert!(!text.contains("<script") && !text.contains("<foreignobject"));
        assert!(unsafe_markup("favicon.svg", &text).is_empty());
        assert!(!unsafe_markup("x.svg", "<svg onload=\"go()\"/>").is_empty());
    }

    /// The text of the console file `path`.
    fn asset_text(path: &str) -> &'static str {
        let a = ASSETS.iter().find(|a| a.path == path).unwrap();
        std::str::from_utf8(a.bytes).unwrap()
    }

    /// The platform's records panel (`view-platform.js`): every read of the platform chain
    /// goes with the platform flag (sent as it is, never to a tenant's prefix, and never with
    /// a tenant operator's token); the panel asks nothing without the platform's viewer role
    /// (the check comes before its first read and returns); and no console file asks
    /// `GET /admin/platform/audit/checkpoint`, which signs a checkpoint when the head has none.
    #[test]
    fn the_platform_records_are_read_with_the_platform_flag_behind_the_viewer_role() {
        let text = asset_text("view-platform.js");
        let mut reads = 0;
        for (i, _) in text.match_indices("api(") {
            let call = &text[i..i + text[i..].find(';').unwrap()];
            if call.contains("/admin/platform/") {
                reads += 1;
                assert!(call.contains("platform: true"), "{call}");
            }
        }
        assert_eq!(reads, 3, "the records, the checkpoints and the verify");
        let panel = &text[text.find("export function platformRecords").unwrap()..];
        let check = panel
            .find("if (!platformRoleAllows('viewer')) {")
            .expect("the role check");
        let returns = check + panel[check..].find("return panel;").unwrap();
        assert!(!panel[check..returns].contains("api(") && !panel[check..returns].contains("load"));
        for first_read in ["load('')", "loadCheckpoint("] {
            assert!(check < panel.find(first_read).unwrap(), "{first_read}");
        }
        for a in ASSETS.iter().filter(|a| a.path.ends_with(".js")) {
            let t = std::str::from_utf8(a.bytes).unwrap();
            for (i, m) in t.match_indices("/admin/platform/audit/checkpoint") {
                assert!(
                    t[i + m.len()..].starts_with('s'),
                    "{} asks the platform checkpoint route that signs",
                    a.path
                );
            }
        }
    }

    /// The tool groups of the platform records' filter are the platform's tools, each once:
    /// the tools whose records go to the platform chain, and a platform admin's access.
    #[test]
    fn the_platform_records_filter_names_every_platform_tool() {
        let text = asset_text("view-platform.js");
        let start = text.find("export const TOOL_GROUPS = [").unwrap();
        let list = &text[start..start + text[start..].find("];").unwrap()];
        let mut tools: Vec<&str> = list
            .split('\'')
            .skip(1)
            .step_by(2)
            .filter(|s| s.contains('.'))
            .collect();
        tools.sort_unstable();
        let mut want: Vec<&str> = crate::routes::PLATFORM_TOOLS.to_vec();
        want.push(crate::tenancy::access::TOOL);
        want.sort_unstable();
        assert_eq!(tools, want);
    }

    /// The tenant's audit page marks a platform admin's access, and the mark is the server's
    /// own admin record only: an agent's call to a tool of that name is a decision. Its
    /// details are made by `accessDetails`, which puts the reason in a text node.
    #[test]
    fn the_audit_page_marks_the_servers_access_records() {
        let audit = asset_text("view-audit.js");
        assert!(audit.contains("const access = held && isPlatformAccess(r);"));
        assert!(audit.contains(
            "access ? [' ', pill('platform access', 'warn'), accessDetails(r.access)] : null"
        ));
        let dom = asset_text("dom.js");
        assert!(dom.contains(&format!(
            "record.kind === 'admin' && record.server === '{}' && record.tool === '{}'",
            crate::routes::AUDIT_SERVER,
            crate::tenancy::access::TOOL
        )));
        assert!(dom.contains("h('span', { class: 'reason-text' }, reason)"));
    }

    #[test]
    fn every_asset_has_a_known_type_and_unique_path() {
        let mut paths: Vec<_> = ASSETS.iter().map(|a| a.path).collect();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), ASSETS.len());
        for a in ASSETS {
            let want = match a.path.rsplit_once('.').map(|(_, ext)| ext) {
                Some("html") => HTML,
                Some("js") => JS,
                Some("css") => CSS,
                Some("svg") => SVG,
                other => panic!("no content type for {other:?}"),
            };
            assert_eq!(a.content_type, want, "{}", a.path);
        }
    }
}
