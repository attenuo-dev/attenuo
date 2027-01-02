//! The admin routes of the tenants other than the default (ADR-0039 section 4; plan PR 10).
//!
//! A tenant's admin routes are the default tenant's, under `/t/{tenant}/admin/`. Each outer
//! template below goes to the dispatch of the tenant routes ([`super::routes::dispatch`]),
//! which resolves the tenant from the path before anything else is read (`404
//! tenant_unknown` for a segment that is no tenant served here), rewrites the path to the
//! unprefixed one and calls the router of the tenant's admin handlers ([`handlers`]): the same
//! handlers as the default tenant's, behind the same [`require_admin`] and response headers.
//! The handlers reach their tenant through `TenantCtx`, which is the tenant the dispatch
//! resolved; [`require_admin`] then checks that the credential's scope covers that tenant
//! (`crate::operators::reaches`), and answers the same `404 tenant_unknown` when it does not.
//!
//! Mounted only with tenancy on, where the admin routes are: on the main listener, or on
//! `[admin] listen` when that is set; and on the console listener (`[admin_ui]`), with the
//! console's own handlers and gate (`crate::admin_ui::tenant_handlers`). Never on the
//! forwarding listener.
//!
//! **What is mounted.** The routes that act only through the tenant's own context:
//! `whoami`, the tenant's readiness (`readyz`, [`crate::tenancy::readiness`], which has no
//! unprefixed form: `/readyz` is the platform's and the default tenant's), leases, budget refunds, the delete of a user's
//! connections to the tools, the audit log and its export, the wrapped
//! encryption keys, the policies and their dry
//! run, approvals; and the tenant's own policy reload and keys reload, which take the tenant
//! from the context and run the tenant's reloads
//! ([`crate::tenancy::policy_reload::reload_tenant_policies`],
//! [`crate::tenancy::key_reload::reload_tenant_keys`]). Not mounted: the routes that read the
//! platform's config file (`/admin/operators/reload`, `/admin/agents/reload`), the dev root
//! mint, the audit retention routes (a tenant has no `[audit.retention]` yet), the lint of the
//! policy file on disk (`/admin/policies/check`, which reads the file outside the tenant's
//! checked bytes), and every platform route. Under the prefix those paths are unknown paths.
//! A test (`operators::tests::every_mounted_admin_route_has_an_explicit_role`) holds the outer
//! templates and the handlers' routes to one list, each in `ROUTE_ROLES` with a scope kind
//! that may be served under a tenant.
//!
//! **Places.** A call takes a place of the tenant's admin share before its caller is known, on
//! every listener. Only a session on the console is looked up before. On the console and on
//! `[admin] listen`, a method that the route does not serve takes none. The two revoke routes
//! take none here either: once the gate has let the caller in, a revoke takes one of the places
//! kept for the tenant's revokes, or else one of the admin share ([`crate::limits::revoke_place`]).
//!
//! [`require_admin`]: crate::routes::admin::require_admin

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post, MethodRouter};
use axum::Router;

use super::routes::{dispatch, Inner};
use crate::limits::Limits;
use crate::state::AppState;

/// The outer templates of the tenants' admin routes, each to [`dispatch`] with [`handlers`].
/// `caps` as [`routes_to`] takes it.
pub(crate) fn routes(state: &Arc<AppState>, caps: Option<&Arc<Limits>>) -> Router<Arc<AppState>> {
    routes_to(handlers(state), caps, None)
}

/// The outer templates of the tenants' admin routes, each to [`dispatch`] with `handlers`, a
/// router of the handlers at their unprefixed paths behind their gate: [`handlers`] on the
/// admin API, `crate::admin_ui::tenant_handlers` on the console listener.
///
/// Every listener counts a call in the tenant's one admin share. The main listener does so with
/// its in-flight cap ([`crate::limits::shed`]) and passes no `caps`; a listener without that cap
/// passes the server's, and each of these routes takes its place there itself
/// ([`crate::limits::admin_place`]). Only these: no platform route goes through it.
///
/// The two revoke routes take no place of the admin share here or on the main listener. Their
/// handlers take one inside the gate ([`crate::limits::revoke_place`]), so `handlers` must carry
/// that layer on both.
///
/// The console passes `console`, its sign-in: requests with its session cookie are looked up and
/// take turns by account in front of the share ([`crate::console_oidc::admin_turn`]).
pub(crate) fn routes_to(
    handlers: Router,
    caps: Option<&Arc<Limits>>,
    console: Option<crate::console_oidc::Ctx>,
) -> Router<Arc<AppState>> {
    let inner = Inner::Handlers(handlers);
    let to = |inner: &Inner| {
        let inner = inner.clone();
        move |State(state): State<Arc<AppState>>, req: Request| {
            let inner = inner.clone();
            async move { dispatch(state, inner, req).await }
        }
    };
    // On the methods that a route serves, and not on its answer to any other, which is the same
    // for every segment.
    let placed = |methods: MethodRouter<Arc<AppState>>| {
        let methods = match caps {
            Some(limits) => methods.route_layer(from_fn_with_state(
                Arc::clone(limits),
                crate::limits::admin_place,
            )),
            None => methods,
        };
        match &console {
            Some(ctx) => methods.route_layer(from_fn_with_state(
                ctx.clone(),
                crate::console_oidc::admin_turn,
            )),
            None => methods,
        }
    };
    Router::new()
        .route("/t/{tenant}/admin/whoami", placed(get(to(&inner))))
        .route("/t/{tenant}/admin/readyz", placed(get(to(&inner))))
        .route("/t/{tenant}/admin/leases/revoke", placed(post(to(&inner))))
        .route(
            "/t/{tenant}/admin/leases/{lease_id}",
            placed(get(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/leases/{lease_id}/revoke",
            placed(post(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/leases/{lease_id}/tree",
            placed(get(to(&inner))),
        )
        .route("/t/{tenant}/admin/budgets/refund", placed(post(to(&inner))))
        .route(
            "/t/{tenant}/admin/connections/delete",
            placed(post(to(&inner))),
        )
        .route("/t/{tenant}/admin/audit", placed(get(to(&inner))))
        .route("/t/{tenant}/admin/audit/verify", placed(get(to(&inner))))
        .route(
            "/t/{tenant}/admin/audit/entries/{seq}",
            placed(get(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/audit/records/{id}",
            placed(get(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/audit/checkpoints",
            placed(get(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/audit/checkpoint",
            placed(get(to(&inner))),
        )
        .route("/t/{tenant}/admin/audit/export", placed(get(to(&inner))))
        .route(
            "/t/{tenant}/admin/audit/export/sinks",
            placed(get(to(&inner))),
        )
        .route("/t/{tenant}/admin/encryption/keys", placed(get(to(&inner))))
        .route("/t/{tenant}/admin/policies", placed(get(to(&inner))))
        .route(
            "/t/{tenant}/admin/policies/evaluate",
            placed(post(to(&inner))),
        )
        .route(
            "/t/{tenant}/admin/policies/reload",
            placed(post(to(&inner))),
        )
        .route("/t/{tenant}/admin/keys/reload", placed(post(to(&inner))))
        .route("/t/{tenant}/admin/approvals", placed(get(to(&inner))))
        .route(
            "/t/{tenant}/admin/approvals/{id}",
            placed(get(to(&inner)).post(to(&inner))),
        )
        // The admin headers on every answer, the dispatch's `404 tenant_unknown` for an
        // unknown tenant included: an out-of-scope answer (which `require_admin` gives inside,
        // with these headers) is then the same, headers and all, as an unknown tenant's.
        .route_layer(axum::middleware::from_fn(
            crate::routes::admin::admin_response_headers,
        ))
}

/// The router of the tenants' admin handlers at their unprefixed paths, which [`dispatch`]
/// calls with the tenant in the request. Any other path is `404` with an empty body.
fn handlers(state: &Arc<AppState>) -> Router {
    use crate::routes::{admin, approvals, encryption_keys, policies};
    use crate::tenancy::{key_reload, policy_reload, readiness};

    let place = || {
        axum::middleware::from_fn_with_state(Arc::clone(&state.limits), crate::limits::revoke_place)
    };
    Router::new()
        .route("/admin/whoami", get(admin::whoami))
        .route("/admin/readyz", get(readiness::tenant_readyz))
        .route(
            "/admin/leases/revoke",
            post(admin::revoke_by_selector).layer(place()),
        )
        .route("/admin/leases/{lease_id}", get(admin::lease_status))
        .route(
            "/admin/leases/{lease_id}/revoke",
            post(admin::revoke_lease).layer(place()),
        )
        .route("/admin/leases/{lease_id}/tree", get(admin::lease_tree))
        .route("/admin/budgets/refund", post(admin::refund_budget))
        .route(
            "/admin/connections/delete",
            post(crate::connect::deletion::delete_connections),
        )
        .route("/admin/audit", get(admin::audit_range))
        .route("/admin/audit/verify", get(admin::audit_verify))
        .route("/admin/audit/entries/{seq}", get(admin::audit_entry))
        .route("/admin/audit/records/{id}", get(admin::audit_record))
        .route("/admin/audit/checkpoints", get(admin::audit_checkpoints))
        .route("/admin/audit/checkpoint", get(admin::audit_checkpoint))
        .route("/admin/audit/export", get(admin::audit_export))
        .route("/admin/audit/export/sinks", get(admin::audit_export_sinks))
        .route("/admin/encryption/keys", get(encryption_keys::export_keys))
        .route("/admin/policies", get(policies::get_policies))
        .route(
            "/admin/policies/evaluate",
            post(policies::evaluate_policies),
        )
        .route(
            "/admin/policies/reload",
            post(policy_reload::reload_own_policies),
        )
        .route("/admin/keys/reload", post(key_reload::reload_own_keys))
        .route("/admin/approvals", get(approvals::admin_list))
        .route(
            "/admin/approvals/{id}",
            get(approvals::admin_get).post(approvals::admin_decide),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin::require_admin,
        ))
        // Added last, so it wraps `require_admin` and its 401/403/404 answers get the headers.
        .route_layer(axum::middleware::from_fn(admin::admin_response_headers))
        .with_state(state.clone())
}
