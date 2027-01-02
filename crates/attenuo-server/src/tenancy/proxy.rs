//! The MCP proxy of a tenant other than the default (plan PR 8): `/t/{tenant}/mcp/{server}`
//! and `/t/{tenant}/ext-authz/v1/mcp/{server}`, served by a proxy router of the tenant's own.
//!
//! **One proxy per state of a tenant.** [`mount`] builds it right after the tenant's state
//! ([`crate::tenancy::runtime::build`]) and before the state is kept for requests, and sets it
//! in the state ([`TenantState::proxy`]). Everything the proxy holds in memory is then the
//! tenant's alone: the session table (`Mcp-Session-Id` bindings and the per-principal caps;
//! its bindings count in the tenant's share of `[proxy] max_sessions`,
//! [`crate::session_shares`]),
//! the tool names each upstream listed, the answers awaited on listen streams with their
//! labels, the bounded record windows, and the upstreams themselves, by the tenant's server
//! names. Nothing is keyed by a server name or a session id across tenants, because no table
//! is shared: two tenants with the same server name and the same upstream URL have two
//! proxies.
//!
//! **What it is built from.** All the tenant's: its `[[upstreams]]` and `[[ext_authz]]` (from
//! its `tenant.toml`, as `crate::tenancy::spec::as_config` puts them in the config), the
//! upstream credentials its state read through the checked readers, the source of its users'
//! own tokens ([`crate::user_exchange::UserExchange`]), its resource indicators
//! and the URLs of its protected-resource metadata (so a `401`'s `resource_metadata` is
//! `/.well-known/oauth-protected-resource/t/<name>/mcp/<server>`, the document served for it),
//! and an authorizer ([`crate::authz::ServerAuthorizer`]) over its keys and its pipeline, so
//! its tokens verify under its issuer and keys only, its policy decides, and its records go
//! to its chain through its store handles. The DPoP proof of a request names the URL under the
//! tenant's prefix. The platform gives only what is platform-wide by design: `[proxy]` (limits
//! and timeouts), `[token] dpop` with the DPoP checker and its replay cache, `[limits]` (the
//! MCP bucket is keyed by the run's root lease, which the server makes and which is unique
//! across tenants), tracing, the clock and the leadership.
//!
//! **Egress.** Every upstream request of the tenant goes through one HTTP client made with
//! the platform's `[tenancy] egress_allow` and bound to the origins of the tenant's upstream
//! URLs ([`crate::tenancy::egress::Egress::for_urls`],
//! [`crate::tenancy::egress::ClientEgress::apply`]: names resolved through the allow list, no
//! connection to one of the server's own listeners, no redirect, no proxy from the
//! environment), with a credential or without. Every upstream URL is checked against the list
//! ([`crate::tenancy::egress::Egress::check_target`]) before the proxy is built, and a URL that
//! fails stops the build: the tenant answers `tenant_unknown`. A tenants reload checked the same
//! URLs already; an upstream's URL and the list cannot change while the proxy lives, so this
//! check holds for each of its requests, and a name that resolves outside the list, or to one
//! of the server's own listeners, at connect is refused by the client's resolver before any
//! connection.
//!
//! **When the state is rebuilt, its sessions end.** A new state (a tenants reload that changed
//! the tenant's files, a keys entry made anew) has a new proxy with an empty session table, so
//! a session id of the old state is unknown there (`404`, the MCP signal to start a new
//! session, which gets every check a first session gets). The old proxy serves no new request:
//! the dispatch always takes the proxy of the state in force. Its open streams (a listen
//! stream, a `POST` answered over SSE) end at their next re-check: the authorizer refuses
//! every request and lease check once its state is not the one in force
//! (`ServerAuthorizer::for_tenant`), with `503` `tenant_changed`. A stream that its client does not
//! read is checked by the proxy itself and closed ([`attenuo_proxy::relay`]). A call is checked before its
//! decision, right after it (where the pipeline checks the leases again) and before its
//! forward when other messages were screened after it; an allow found out of force is
//! stopped with a follow-up deny. So nothing of a session carries on against a state built
//! from other files. The same holds when the tenant is disabled or removed. What remains: a
//! reload that lands after the last check and before the request is written upstream does
//! not stop that call, which goes out with the old state's credential and client.

use std::sync::{Arc, Weak};

use crate::state::AppState;
use crate::tenancy::spec::TenantSpec;
use crate::tenant::TenantState;

/// Build the MCP proxy of `tenant`, the state just built from `spec`, and set it in the state.
/// `app` is the server's state, held weakly by the check of whether `tenant` is still in force.
/// Blocking: it builds HTTP clients. It reads no file: it runs with an empty set of checked
/// files, so a reader that asked for one would be refused.
///
/// # Errors
///
/// When tenancy is off, an upstream URL is refused by `[tenancy] egress_allow`, a metadata URL
/// cannot be put in a challenge, the client cannot be built, or the state has a proxy already.
pub(crate) fn mount(
    app: Weak<AppState>,
    state: &AppState,
    tenant: &Arc<TenantState>,
    spec: &TenantSpec,
) -> anyhow::Result<()> {
    crate::tenancy::files::with_checked(
        Arc::new(crate::tenancy::files::CheckedFiles::default()),
        || mount_checked(app, state, tenant, spec),
    )
}

/// The client of a tenant's upstreams, made under `egress`
/// ([`crate::tenancy::egress::ClientEgress::apply`]: its resolver, no redirect, no proxy from
/// the environment, no connection to this server).
pub(crate) fn upstream_client(
    egress: &crate::tenancy::egress::ClientEgress,
    connect_timeout: std::time::Duration,
) -> reqwest::Result<reqwest::Client> {
    egress
        .apply(
            attenuo_tls::http_client_builder(attenuo_tls::Peer::Upstream)
                .connect_timeout(connect_timeout),
        )
        .build()
}

fn mount_checked(
    app: Weak<AppState>,
    state: &AppState,
    tenant: &Arc<TenantState>,
    spec: &TenantSpec,
) -> anyhow::Result<()> {
    let tenancy = state
        .tenancy()
        .ok_or_else(|| anyhow::anyhow!("tenancy is off"))?;
    let c = crate::tenancy::runtime::tenant_config(tenancy.platform(), spec)?;
    let egress = tenancy.egress();
    let mut urls = Vec::with_capacity(c.upstreams.len());
    for u in &c.upstreams {
        let url = reqwest::Url::parse(&u.url)
            .map_err(|_| anyhow::anyhow!("[[upstreams]] `{}`: the URL does not parse", u.name))?;
        egress
            .check_target(&url)
            .map_err(|e| anyhow::anyhow!("[[upstreams]] `{}`: {e}: {}", u.name, e.detail()))?;
        urls.push(url);
    }
    // One client for the tenant's upstreams, bound to their origins.
    let egress = egress
        .for_urls(spec.id.as_str(), &urls)
        .map_err(|e| anyhow::anyhow!("[[upstreams]]: {e}: {}", e.detail()))?;
    let config = c
        .proxy
        .apply(attenuo_proxy::ProxyConfig::new(
            c.server.listen,
            c.upstreams.clone(),
        ))
        .with_ext_authz(c.ext_authz.clone());
    let client = upstream_client(&egress, config.upstream_connect_timeout)
        .map_err(|e| anyhow::anyhow!("the tenant's upstream client: {e}"))?;
    let config = config
        .with_challenges(
            tenant
                .oauth_discovery
                .as_ref()
                .map(|d| d.metadata_urls())
                .unwrap_or_default(),
            c.token.dpop != crate::config::DpopMode::Off,
        )?
        .with_resource_binding(tenant.resource_indicators.binding().clone())
        .with_credentials(tenant.upstream_credentials.clone())
        .with_upstream_client(attenuo_proxy::UpstreamClient::new(client));
    // The users' own tokens for its upstreams (ADR-0046), as on the default tenant's proxy.
    let config = match &tenant.user_exchange {
        Some(source) => crate::user_exchange::give_to_upstreams(source, config)
            .map_err(|e| anyhow::anyhow!("[[upstreams]]: {e}"))?,
        None => config,
    };
    // A tenant that a reload disabled or removed while this state was built gets no tables
    // and no proxy: the build fails, and the tenant answers as one not served.
    let tables = state
        .limits
        .tables_of(tenant.id())
        .ok_or_else(|| anyhow::anyhow!("the tenant is no longer served"))?;
    // The tenant's share of `[proxy] max_sessions`, inside what all tenants may hold
    // together, inside the whole ([`crate::session_shares`]). Kept by name, so a rebuilt
    // state's proxy counts in the same share as the one it replaces.
    // A share made here, before the shares are next set, is no larger than the tenant's own
    // cap.
    let config = config.with_session_pool(
        state
            .session_shares
            .share_of(tenant.id().as_str(), spec.caps.max_sessions),
    );
    // The room of its answers, and its share of the streams, by name too.
    let config = config.with_answer_room(
        state
            .answer_rooms
            .room_of(tenant.id().as_str(), spec.caps.max_streams),
    );
    // Its part of the room of long request bodies, by name too.
    let config = config
        .with_max_request_body_values(state.body_rooms.max_values())
        .with_body_room(state.body_rooms.known_of(Some(tenant.id().as_str())));
    let authorizer = crate::authz::ServerAuthorizer::new(
        tenant.keys.clone(),
        tenant.pipeline.clone(),
        tenant.id().clone(),
    )
    .with_dpop(state.dpop.clone())
    .with_trace(state.trace.clone())
    .with_limits(state.limits.clone(), tables)
    .with_leadership(state.leadership.clone())
    .with_clock(state.clock.clone())
    .for_tenant(tenant, in_force(app, tenant));
    let router =
        attenuo_proxy::router_with_clock(config, Arc::new(authorizer), state.clock.clone())
            // As on the default tenant's proxy: the request's client certificate as its
            // thumbprint only, for tokens bound to a certificate.
            .layer(axum::middleware::from_fn(
                crate::cert_binding::expose_to_proxy,
            ));
    anyhow::ensure!(tenant.set_proxy(router), "the tenant's state has a proxy");
    Ok(())
}

/// Whether `tenant` is the state its tenant is served from now: the tenant has routes (enabled,
/// with keys) and the state kept for its spec and keys entry in force is this one. `false` once
/// the server or the state is gone.
fn in_force(app: Weak<AppState>, tenant: &Arc<TenantState>) -> crate::authz::InForceCheck {
    let me = Arc::downgrade(tenant);
    Arc::new(move || {
        let (Some(app), Some(me)) = (app.upgrade(), me.upgrade()) else {
            return false;
        };
        crate::tenancy::in_force(&app, &me)
    })
}
