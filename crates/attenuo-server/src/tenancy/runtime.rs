//! The state a tenant other than the default serves its routes from (plan PR 8): a
//! [`TenantState`] built from its loaded [`TenantSpec`] and its keys entry
//! ([`TenantKeys`]), the way the default tenant's is built from the top-level config.
//!
//! **What a tenant's state holds, and from where.** Everything comes from the tenant's own
//! `tenant.toml` (with the platform's settings for what a tenant may not set), its own keys and
//! its own store handles; nothing is taken from the default tenant but the platform's subject
//! digest and log ([`crate::authz::Pipeline::with_subjects_of`]):
//!
//! - the issuer, verifier, approval-token signer and JWKS: its keys entry (plan PR 7), the same
//!   [`crate::issuer_keys::SharedKeys`], so a keys reload of the tenant reaches the routes at
//!   once;
//! - its `[[agents]]`, `[[peps]]`, `[[idps]]` (with its issuer URL as the ID-JAG audience),
//!   `[[actor_trust]]` and `[[root_grants]]`; a client assertion's audience is its issuer URL;
//! - a policy engine built from its own `[policy]`, whose `context.attenuo_tenant` is its name,
//!   with the platform guard in force (evaluated apart from its set, plan PR 9), its policy
//!   file bounded by its `max_policy_bytes` and the guard's `platform:` ids refused in its set.
//!   It is built once, with the state: a tenant's policy reload
//!   (`crate::tenancy::policy_reload`) puts a new spec in force, and a guard reload a new
//!   guard, and either makes the next request build the state again. A tenant with no
//!   `policies_path` denies every call, as the default tenant does;
//! - its discovery documents and RFC 8707 canonical URLs under `/t/<name>`
//!   ([`crate::discovery::Discovery::for_tenant`]);
//! - its `[issuer]` lifetimes and `[approvals]` settings;
//! - its notifiers and export sinks, the ones the registry runs for it now
//!   (`crate::tenancy::workers`): a state built with others is built again, so its routes
//!   store their notices through the ones that run;
//! - its handles on the stores ([`AppState::stores_of`]);
//! - the source of its users' own tokens, for its upstreams with `kind = "user_exchange"`
//!   ([`crate::user_exchange::UserExchange`]): its own `[[token_brokers]]` with the secrets in
//!   its own files, and statements with its own issuer, signed with its own key. The tokens are
//!   kept in the registry and not in the state ([`crate::tenancy::user_tokens`]).
//!
//! **Egress.** Every HTTP client the build makes (the key fetches of its IdPs, agents, PEPs and
//! actor trust, its SPIFFE bundle fetches, and the requests to its token brokers) is made under the platform's `[tenancy]
//! egress_allow` ([`crate::idp::jwks::with_egress`]), and every URL such a client fetches,
//! one learnt from a discovery document included, is checked against it first.
//!
//! **From which bytes.** Every file of the tenant is read once, through the path rule and
//! within [`crate::tenancy::reads::TENANT_READ_LIMIT`], so the requests that wait for the build
//! are answered also when the files hang, and
//! the digest of those bytes must be the spec's (`crate::tenancy::spec::read_checked`): the
//! build then reads those bytes only (`crate::tenancy::files`), so a file changed after the
//! tenants reload checked it is never served. Changed files fail the build until a tenants
//! reload checks them. The same files at another place (a mounted volume written again) are taken
//! there, and the spec stays as it is: each build looks for them anew.
//!
//! **Holds.** The pipeline takes the tenant's holds from the registry
//! (`crate::tenant::TenantRegistry::quarantine_of`), which keeps them for the process's
//! lifetime, so a rebuild never lets a held lease or approval through.
//!
//! **When it is built.** At the first request that names the tenant, and again at the first
//! request after its spec or its keys entry changed (`crate::tenant::TenantRegistry::built`),
//! in a task of its own that one request starts and every request waits on
//! (`crate::tenancy::routes`). A build that fails (a file that no longer loads or changed, a
//! panic) leaves the tenant without routes: it answers `404 tenant_unknown`, the failure is
//! logged and counted (`tenant_builds_failed_total`), and the build is tried again after 5 s,
//! doubling to 60 s, or at the first request after a tenants or keys reload.
//!
//! **When it goes.** With the change that takes it out of force, not with the next request
//! (`crate::tenancy::taken_out`).

use std::sync::Arc;

use crate::config::Config;
use crate::state::AppState;
use crate::tenancy::keys::TenantKeys;
use crate::tenancy::spec::TenantSpec;
use crate::tenant::{TenantParts, TenantState};

/// The platform config with the tenant's sections in place and the tenant's issuer URL as
/// `[issuer] issuer` and `audience`: what the tenant's state is built from.
///
/// # Errors
///
/// When the platform has no `[server] public_url` (refused when tenancy is on).
pub(crate) fn tenant_config(platform: &Config, spec: &TenantSpec) -> anyhow::Result<Config> {
    let public = platform
        .server
        .public_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("[tenancy] needs [server] public_url"))?;
    let url = crate::tenancy::keys::issuer_url(public, &spec.id);
    let mut c = crate::tenancy::spec::as_config(platform, &spec.file);
    c.issuer.issuer.clone_from(&url);
    c.issuer.audience = url;
    Ok(c)
}

/// The files of the tenant of `spec` for [`build`]: every one once, as the tenants reload
/// checked it. Blocking; the caller gives it a time limit.
///
/// # Errors
///
/// As [`crate::tenancy::spec::read_checked`].
pub(crate) fn read(
    state: &AppState,
    spec: &TenantSpec,
) -> anyhow::Result<crate::tenancy::files::CheckedFiles> {
    let tenancy = state
        .tenancy()
        .ok_or_else(|| anyhow::anyhow!("tenancy is off"))?;
    crate::tenancy::spec::read_checked(tenancy.directory(), spec).map_err(anyhow::Error::msg)
}

/// Build the state of the tenant of `spec` with its keys entry `keys` from `files` ([`read`])
/// and nothing else from the disk. Blocking: it builds the tenant's engine and client lists.
///
/// # Errors
///
/// When the tenant has no keys, or a part of its file no longer builds.
pub(crate) fn build(
    state: &AppState,
    spec: &TenantSpec,
    keys: &TenantKeys,
    files: crate::tenancy::files::CheckedFiles,
) -> anyhow::Result<TenantState> {
    #[cfg(test)]
    state
        .tenants()
        .run_build_hook(&format!("checked:{}", spec.id.as_str()));
    crate::tenancy::files::with_checked(Arc::new(files), || build_checked(state, spec, keys))
}

/// [`read`] and [`build`], for tests.
#[cfg(test)]
pub(crate) fn read_and_build(
    state: &AppState,
    spec: &TenantSpec,
    keys: &TenantKeys,
) -> anyhow::Result<TenantState> {
    build(state, spec, keys, read(state, spec)?)
}

/// Set aside the state files `clients` found stale
/// ([`crate::clientauth::ClientSets::set_aside_stale_states`]), on disk and so within the limit
/// of a tenant's read: late, the build goes on without it, and the file is judged again at the
/// next one.
fn set_aside_stale_states(state: &AppState, name: &str, clients: &crate::clientauth::ClientSets) {
    let stale = clients.stale_states();
    if stale.is_empty() {
        return;
    }
    let runtime = tokio::runtime::Handle::try_current().ok();
    let what = crate::reload_reads::for_routes(name, state.tenants().others().scanned_at);
    #[cfg(test)]
    let (hook, reading) = (
        state.tenancy().and_then(|t| {
            t.before_files_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }),
        format!("the state files of `{name}`"),
    );
    let done = state.reload_reads.within_blocking(
        &what,
        crate::tenancy::reads::TENANT_READ_LIMIT,
        move || {
            #[cfg(test)]
            if let Some(h) = hook {
                h(&reading);
            }
            let _runtime = runtime.as_ref().map(tokio::runtime::Handle::enter);
            for source in stale {
                source.set_aside_stale_state();
            }
        },
    );
    if let Err(late) = done {
        tracing::warn!(
            tenant = %name,
            reason = %late,
            "a SPIFFE state file that is not used was not set aside in time"
        );
    }
}

/// [`build`], with the tenant's checked files in place (`crate::tenancy::files`).
fn build_checked(
    state: &AppState,
    spec: &TenantSpec,
    keys: &TenantKeys,
) -> anyhow::Result<TenantState> {
    let tenancy = state
        .tenancy()
        .ok_or_else(|| anyhow::anyhow!("tenancy is off"))?;
    let shared = keys
        .shared()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("the tenant has no keys"))?;
    let c = tenant_config(tenancy.platform(), spec)?;
    let name = spec.id.as_str();
    let now = state.now();

    // With the tenant's `max_policy_bytes` and the platform guard in force now (plan PR 9):
    // a state built with a guard that is no longer in force is built again
    // (`TenantRegistry::built`).
    let bounds = crate::state::PolicyBounds::tenancy(&spec.caps, state.tenants());
    let (engine, policies_sha256) = crate::state::build_engine_for(&c, name, &bounds)?;
    // Tests: once the engine holds the guard it read (a guard reload may land after this).
    #[cfg(test)]
    state.tenants().run_build_hook(&format!("engine:{name}"));
    let loaded_policies = crate::in_force::InForce::new(Arc::new(crate::state::LoadedPolicies {
        sha256: policies_sha256,
        loaded_at: now,
    }));
    let policy = Arc::new(crate::authz::SharedPolicy::new(engine));

    // Every client of the tenant is made under the egress rule.
    let egress = tenancy.egress().clone();
    let (idps, wags, actor_trust, client_rules, clients, user_exchange, connect) =
        crate::idp::jwks::with_egress(&egress, name, || -> anyhow::Result<_> {
            let idps = crate::idp::IdpRegistry::from_config(&c.idps, &c.issuer.issuer)?;
            // Empty: a tenant file cannot hold `[[wag_issuers]]` yet (`spec::as_config`). Built
            // here so that a later change only has to fill it, with the tenant's issuer as the
            // `aud` and its egress rule around the key fetches.
            let wags = crate::idp::wag::WagRegistry::from_config(&c)?;
            let actor_trust = crate::actor::ActorTrustRegistry::from_config(&c.actor_trust)?
                .with_reserved_prefixes(wags.prefixes());
            let client_rules = crate::clientauth::ClientRules::from_config(&c)
                .with_metrics(state.metrics.clone())
                .with_clock(state.clock.clone());
            let (clients, _warnings) = client_rules.check(&c.agents, &c.peps, now)?;
            let user_exchange = user_exchange(state, spec, &c, &shared)?;
            let connect = match &state.connect {
                Some(shared) => {
                    let prefix = format!("/t/{name}");
                    let logins = Arc::clone(&spec.user_connection);
                    let pages =
                        crate::connect::Pages::from_config(&c, &spec.id, &prefix, shared, logins)?;
                    // This build may have made the tenant's place among the sessions, which has
                    // no settings of the tools in force yet.
                    state.tenants().follow_connect_sessions(&shared.sessions);
                    pages
                }
                None => None,
            };
            Ok((
                idps,
                wags,
                actor_trust,
                client_rules,
                clients,
                user_exchange,
                connect,
            ))
        })?;
    // Every key source, token broker and sign-in of the tenant is asked under its egress rule, bound to it: one made
    // outside `with_egress` (on another thread, or lazily later) would be the platform's,
    // with no egress rule, so the build fails rather than serve it.
    all_bound_to(
        name,
        idps.bound_to()
            .into_iter()
            .chain(wags.bound_to())
            .chain(actor_trust.bound_to())
            .chain(clients.bound_to())
            .chain(user_exchange.iter().flat_map(|source| source.bound_to()))
            .chain(connect.iter().flat_map(|pages| pages.bound_to())),
    )?;
    set_aside_stale_states(state, name, &clients);

    let stores = state.stores_of(spec.id.clone());
    let default = state.tenants().default_tenant();
    let workers = state.tenants().workers_of(name);
    let approval_notifier = workers
        .as_deref()
        .and_then(crate::tenancy::workers::TenantWorkers::approval_notifier);
    let mut pipeline =
        crate::authz::Pipeline::new(policy, stores.leases.clone(), stores.audit.clone())
            .with_recorded(stores.recorded.clone())
            .with_tenant(spec.id.clone())
            .with_turns(default.pipeline.turns().cloned())
            .with_nul_free_rejections(state.leadership.has_lease())
            .with_metrics(state.metrics.clone())
            .with_approval_ttl(c.approvals.ttl())
            .with_decline_block(c.approvals.decline_block())
            .with_approval_verifier(shared.clone())
            .with_decide_wait(state.append_timeout)
            // The tenant's holds outlive this state: a rebuild keeps them in force.
            .with_quarantine(state.tenants().quarantine_of(name, state.append_timeout))
            .with_subjects_of(&default.pipeline);
    if let Some(n) = &approval_notifier {
        pipeline = pipeline.with_approval_notifier(n.handle());
    }

    let prefix = format!("/t/{name}");
    let oauth_discovery = crate::discovery::Discovery::for_tenant(&c, &prefix).map(Arc::new);
    let resource_indicators =
        crate::resources::ResourceIndicators::from_config(&c, oauth_discovery.as_deref())?;
    // The secret files only, inside the tenant's directory: no variable of the platform.
    let upstream_credentials = crate::upstream_credentials::resolve(&c, |_| None)?;

    Ok(TenantState::new(TenantParts {
        stores,
        keys: shared,
        pipeline: Arc::new(pipeline),
        policies_path: c.policy.policies_path.clone(),
        policies_shown: c
            .policy
            .policies_path
            .as_deref()
            .and_then(|p| spec.name_of(p))
            .map(str::to_owned),
        loaded_policies,
        client_rules,
        root_grants: c.root_grants.clone(),
        idps,
        wags,
        clients: crate::clientauth::SharedClients::new(clients),
        actor_trust,
        oauth_discovery,
        resource_indicators,
        lease_interval: crate::state::lease_interval(&c)?,
        audit_export: workers
            .as_deref()
            .and_then(crate::tenancy::workers::TenantWorkers::audit_export),
        approvals_client_id: c.approvals.client_id.clone(),
        approval_notifier,
        lease_notifier: workers
            .as_deref()
            .and_then(crate::tenancy::workers::TenantWorkers::lease_notifier),
        upstream_credentials,
        user_exchange,
        connect,
    }))
}

/// The source of the users' own tokens for the upstreams of `c` (the tenant's [`tenant_config`])
/// with `kind = "user_exchange"`, or `None` when there is none. The statements are signed with
/// the tenant's `keys`. Called with the tenant's checked files in place and inside its egress
/// rule: the client secrets and the CAs are those that the tenants reload checked, and nothing
/// else can give one.
///
/// # Errors
///
/// When a check fails, a client cannot be made, or the tenant is no longer served.
fn user_exchange(
    state: &AppState,
    spec: &TenantSpec,
    c: &Config,
    keys: &crate::issuer_keys::SharedKeys,
) -> anyhow::Result<Option<Arc<crate::user_exchange::UserExchange>>> {
    if spec.user_exchange.routes.is_empty() {
        return Ok(None);
    }
    let secrets = c.check_token_brokers_of(Some(&spec.id), false)?;
    // This build may be the first to see the tenants in force. A tenant that was disabled or
    // removed since the build began has no place for tokens any more.
    drop(state.tenants().follow_user_tokens(&state.metrics));
    let kept = state
        .tenants()
        .user_tokens_of(spec.id.as_str())
        .ok_or_else(|| anyhow::anyhow!("the tenant is no longer served"))?;
    crate::user_exchange::UserExchange::with_tokens(
        c,
        secrets,
        &spec.user_exchange,
        kept.tokens,
        keys.clone(),
        state.clock.clone(),
        kept.counts,
    )
    // Tests: once the source is there, with the place of its tokens (the tenant may be disabled
    // or removed after this).
    .inspect(|_| {
        #[cfg(test)]
        state
            .tenants()
            .run_build_hook(&format!("user_exchange:{}", spec.id.as_str()));
    })
    .map(Some)
}

/// Refuse the build of the tenant `name`'s state unless every one of its key sources and token
/// brokers (`sources`: the tenant each is asked under, `None` for the platform's rule) is bound
/// to it.
///
/// # Errors
///
/// How many are not.
fn all_bound_to<'a>(
    name: &str,
    sources: impl IntoIterator<Item = Option<&'a str>>,
) -> anyhow::Result<()> {
    let unbound = sources.into_iter().filter(|b| *b != Some(name)).count();
    if unbound > 0 {
        anyhow::bail!(
            "{unbound} key source(s) or token broker(s) of the tenant are not bound to its \
             egress rule; refusing to serve them"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A state with a key source of the platform's rule, or of another tenant's, is not built.
    #[test]
    fn a_state_with_a_source_not_bound_to_its_tenant_is_refused() {
        assert!(super::all_bound_to("alpha", [Some("alpha"), Some("alpha")]).is_ok());
        assert!(super::all_bound_to("alpha", []).is_ok());
        for bad in [None, Some("beta")] {
            let e = super::all_bound_to("alpha", [Some("alpha"), bad]).unwrap_err();
            assert!(e.to_string().starts_with("1 key source(s)"), "{e}");
            assert!(e.to_string().contains("not bound to its egress"), "{e}");
        }
    }
}
