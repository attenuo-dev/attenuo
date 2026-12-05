//! Tenant state: what one tenant of the server holds in memory, apart from what the whole
//! process shares (ADR-0039, PR 1 of the multi-tenancy plan).
//!
//! [`AppState`] is the platform: listeners and TLS, the store, the leadership, metrics, the
//! DPoP nonce key and the subject digests, limits and the operators. Everything a tenant owns
//! (its keys, policy, agents and PEPs, IdPs, actor trust, root grants, upstream credentials,
//! notifiers, export sinks, approval settings, resource indicators and discovery documents)
//! is in a [`TenantState`], held by the [`TenantRegistry`] of the [`AppState`]. Today the
//! registry has one entry, [`DEFAULT_TENANT`], built from the top-level config as before.
//!
//! **One way in for requests.** A request handler reaches its tenant through the
//! [`TenantCtx`] extractor, which today always resolves to the default tenant. None of the
//! moved fields is on [`AppState`] any more, so the compiler refuses a handler that reads one
//! there. Platform jobs (the takeover, the cluster digests, start-up and shutdown) reach the
//! tenants through [`AppState::tenants`]; a test that reads the sources checks that no request
//! handler module does (`tests::no_handler_module_reaches_the_registry`).
//!
//! So neither of these builds:
//!
//! ```compile_fail
//! fn read(state: &attenuo_server::AppState) {
//!     let _keys = state.keys();
//! }
//! ```
//!
//! ```compile_fail
//! fn read(state: &attenuo_server::AppState) {
//!     let _pipeline = &state.pipeline;
//! }
//! ```
//!
//! while the same reads through the tenant do (a platform job's way; a handler gets the tenant
//! from its `TenantCtx`):
//!
//! ```
//! fn read(state: &attenuo_server::AppState) {
//!     let tenant = state.tenants().default_tenant();
//!     let _keys = tenant.keys();
//!     let _pipeline = &tenant.pipeline;
//! }
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use time::{Duration, OffsetDateTime};

use crate::actor::ActorTrustRegistry;
use crate::authz::Pipeline;
use crate::clientauth::{ClientRules, SharedClients};
use crate::config::RootGrant;
use crate::idp::IdpRegistry;
use crate::in_force::InForce;
use crate::issuer_keys::{IssuerKeys, SharedKeys};
use crate::state::{AppState, LoadedPolicies};

/// The name of the tenant built from the top-level config. Every deployment has it.
pub const DEFAULT_TENANT: &str = "default";

/// What one tenant holds in memory: its keys, policy, clients, IdPs and the rest that the
/// handlers of its routes read (ADR-0039 section 1, "What a tenant is").
pub struct TenantState {
    /// The tenant's name ([`DEFAULT_TENANT`] for now).
    name: String,
    /// The issuer's keys in force: the signing key, the verifier of the current and retired
    /// keys, the JWKS and the keys audit checkpoints are checked with. `POST /admin/keys/reload`
    /// swaps them in whole; a request takes one snapshot ([`TenantState::keys`]).
    pub keys: SharedKeys,
    /// Held by `POST /admin/keys/reload` from reading the files to the swap and its audit
    /// record, so two reloads cannot cross. Shared so that the reload can move its guard into
    /// the blocking task that swaps: a dropped request does not free it before that task ends.
    pub keys_reload: Arc<tokio::sync::Mutex<()>>,
    /// The decision pipeline the proxy and the AuthZEN endpoints share. It holds the tenant's
    /// policy engine, approval verifier and approval notifier.
    pub pipeline: Arc<Pipeline>,
    /// Policy file to re-read on reload; `None` when no policy file is configured.
    pub policies_path: Option<PathBuf>,
    /// Digest and load time of the policy set in force, for `GET /admin/policies`. The engine
    /// does not keep them, so they live here: set at startup and on every successful reload
    /// (the engine is swapped while this lock is held for writing, and `GET /admin/policies`
    /// takes its snapshot while holding it for reading, so the two never disagree), and left
    /// alone by a failed one.
    pub loaded_policies: InForce<LoadedPolicies>,
    /// Held by `POST /admin/policies/reload` from reading the file to the swap, so two
    /// reloads cannot cross (the one that read the older text swapping last). Taken owned and
    /// handed to the blocking task that records and swaps, so a reload whose client went away
    /// still ends before the next starts.
    pub policy_reload: Arc<tokio::sync::Mutex<()>>,
    /// Held by `POST /admin/agents/reload` from reading the file to the swap, so two reloads
    /// cannot cross. Taken owned, as `policy_reload`.
    pub agents_reload: Arc<tokio::sync::Mutex<()>>,
    /// What the check of `[[agents]]` and `[[peps]]` reads from the rest of the config in
    /// force: startup and `POST /admin/agents/reload` check the lists with it.
    pub(crate) client_rules: ClientRules,
    /// `[[root_grants]]`, the ceilings of root tokens.
    pub root_grants: Vec<RootGrant>,
    /// Trusted IdPs for hop-0 intake.
    pub idps: IdpRegistry,
    /// The agents allowed to authenticate at `POST /token` (`[[agents]]`) and the PEPs allowed
    /// to send unsigned chains or see diagnostics at AuthZEN (`[[peps]]`), validated, with
    /// their `private_key_jwt` keys. `POST /admin/agents/reload` swaps both at once; a request
    /// takes one snapshot.
    pub clients: SharedClients,
    /// Issuers of actor tokens (`[[actor_trust]]`).
    pub actor_trust: ActorTrustRegistry,
    /// `[oauth_discovery]`: the RFC 9728 and RFC 8414 documents, built at startup; `None`
    /// when off ([`crate::discovery`]).
    pub(crate) oauth_discovery: Option<Arc<crate::discovery::Discovery>>,
    /// `[token] resource_indicators` and each MCP endpoint's canonical URL (ADR-0032,
    /// [`crate::resources`]).
    pub(crate) resource_indicators: crate::resources::ResourceIndicators,
    /// `[issuer] lease_interval_seconds`: lifetime of a lease after issuance or renewal.
    pub lease_interval: Duration,
    /// `[[audit.export]]`: the sinks that stream records to a SIEM (ADR-0036); `None` when
    /// none is configured.
    pub audit_export: Option<crate::audit_export::AuditExport>,
    /// `[approvals] client_id`: the `aud` of approval ID tokens, when set.
    pub approvals_client_id: Option<String>,
    /// `[approvals.notify]`: the approval notifier; `None` when unset.
    pub approval_notifier: Option<crate::notify::ApprovalNotifier>,
    /// `[leases.notify]`: the revocation notifier; `None` when unset.
    pub lease_notifier: Option<crate::notify::LeaseNotifier>,
    /// `[upstreams.credential]`: the secret of each upstream that has one, read once at
    /// start ([`crate::upstream_credentials::resolve`], ADR-0030). The proxy adds it to the
    /// requests it sends to that upstream; nothing else reads it, and its `Debug` shows no
    /// value. A new secret takes a restart.
    pub(crate) upstream_credentials: attenuo_proxy::UpstreamCredentials,
}

/// The parts of a [`TenantState`], for [`TenantState::new`]: the one place that builds one.
pub(crate) struct TenantParts {
    pub(crate) keys: SharedKeys,
    pub(crate) pipeline: Arc<Pipeline>,
    pub(crate) policies_path: Option<PathBuf>,
    pub(crate) loaded_policies: InForce<LoadedPolicies>,
    pub(crate) client_rules: ClientRules,
    pub(crate) root_grants: Vec<RootGrant>,
    pub(crate) idps: IdpRegistry,
    pub(crate) clients: SharedClients,
    pub(crate) actor_trust: ActorTrustRegistry,
    pub(crate) oauth_discovery: Option<Arc<crate::discovery::Discovery>>,
    pub(crate) resource_indicators: crate::resources::ResourceIndicators,
    pub(crate) lease_interval: Duration,
    pub(crate) audit_export: Option<crate::audit_export::AuditExport>,
    pub(crate) approvals_client_id: Option<String>,
    pub(crate) approval_notifier: Option<crate::notify::ApprovalNotifier>,
    pub(crate) lease_notifier: Option<crate::notify::LeaseNotifier>,
    pub(crate) upstream_credentials: attenuo_proxy::UpstreamCredentials,
}

impl TenantState {
    /// A tenant named `name` from its parts, with fresh reload locks.
    pub(crate) fn new(name: &str, p: TenantParts) -> Self {
        Self {
            name: name.to_owned(),
            keys: p.keys,
            keys_reload: Arc::new(tokio::sync::Mutex::new(())),
            pipeline: p.pipeline,
            policies_path: p.policies_path,
            loaded_policies: p.loaded_policies,
            policy_reload: Arc::new(tokio::sync::Mutex::new(())),
            agents_reload: Arc::new(tokio::sync::Mutex::new(())),
            client_rules: p.client_rules,
            root_grants: p.root_grants,
            idps: p.idps,
            clients: p.clients,
            actor_trust: p.actor_trust,
            oauth_discovery: p.oauth_discovery,
            resource_indicators: p.resource_indicators,
            lease_interval: p.lease_interval,
            audit_export: p.audit_export,
            approvals_client_id: p.approvals_client_id,
            approval_notifier: p.approval_notifier,
            lease_notifier: p.lease_notifier,
            upstream_credentials: p.upstream_credentials,
        }
    }

    /// The tenant's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The issuer's keys in force now. A request takes them once and uses them throughout, so
    /// a key reload meanwhile does not split it between two sets.
    pub fn keys(&self) -> Arc<IssuerKeys> {
        self.keys.snapshot()
    }

    /// Expiry to register for a freshly issued lease: `min(now + lease_interval, token_exp)`.
    pub fn initial_lease_expiry(
        &self,
        now: OffsetDateTime,
        token_exp: OffsetDateTime,
    ) -> OffsetDateTime {
        (now + self.lease_interval).min(token_exp)
    }
}

/// The tenants, by name.
pub(crate) type Tenants = BTreeMap<String, Arc<TenantState>>;

/// The tenants a server holds. The default tenant lives as long as the server: it is built
/// from the top-level config, and its reloads change what it holds, never which tenant it is.
/// The others are a snapshot, read whole, that a later reload can swap (PR 6 of the plan);
/// today there are none.
pub struct TenantRegistry {
    default: Arc<TenantState>,
    others: InForce<Tenants>,
}

impl std::fmt::Debug for TenantRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantRegistry")
            .field(
                "tenants",
                &self
                    .all()
                    .iter()
                    .map(|t| t.name().to_owned())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl TenantRegistry {
    /// A registry with `default` as its only tenant.
    pub(crate) fn with_default(default: TenantState) -> Self {
        debug_assert_eq!(default.name(), DEFAULT_TENANT);
        Self {
            default: Arc::new(default),
            others: InForce::new(Arc::new(Tenants::new())),
        }
    }

    /// The default tenant, which every registry holds. For platform jobs (the takeover, the
    /// cluster digests, start-up and shutdown) and tests; a request handler takes a
    /// [`TenantCtx`] instead.
    pub fn default_tenant(&self) -> &Arc<TenantState> {
        &self.default
    }

    /// Every tenant, the default first: for platform jobs that act on each (shutdown).
    pub fn all(&self) -> Vec<Arc<TenantState>> {
        let mut all = vec![Arc::clone(&self.default)];
        all.extend(self.others.snapshot().values().cloned());
        all
    }
}

/// The tenant of a request: the only way a request handler reaches tenant state.
///
/// An axum extractor over the server's [`AppState`]. Today it always resolves to the default
/// tenant and never refuses; PR 8 of the plan resolves it from the `/t/{tenant}` prefix.
#[derive(Clone)]
pub struct TenantCtx(Arc<TenantState>);

impl TenantCtx {
    /// The context of `tenant`, for platform code that calls a handler itself (the takeover).
    pub(crate) fn of(tenant: Arc<TenantState>) -> Self {
        Self(tenant)
    }

    /// The tenant's state, shared: for a task that outlives the borrow.
    pub fn state(&self) -> &Arc<TenantState> {
        &self.0
    }
}

impl std::ops::Deref for TenantCtx {
    type Target = TenantState;

    fn deref(&self) -> &TenantState {
        &self.0
    }
}

impl FromRequestParts<Arc<AppState>> for TenantCtx {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(Arc::clone(state.tenants().default_tenant())))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// The fields that moved from `AppState` to [`super::TenantState`] (PR 1 of the
    /// multi-tenancy plan). None may be declared on `AppState` again.
    const MOVED: &[&str] = &[
        "keys",
        "keys_reload",
        "pipeline",
        "policies_path",
        "loaded_policies",
        "policy_reload",
        "agents_reload",
        "client_rules",
        "root_grants",
        "idps",
        "clients",
        "actor_trust",
        "oauth_discovery",
        "resource_indicators",
        "lease_interval",
        "audit_export",
        "approvals_client_id",
        "approval_notifier",
        "lease_notifier",
        "upstream_credentials",
    ];

    /// Modules outside `routes/` whose code runs for a request and reads tenant state: the
    /// discovery documents, the console's routes, the route span of `[telemetry]`, the hop-0
    /// intake of `POST /token` and the proxy's authorizer. Every file of `routes/` is a handler
    /// module too.
    const HANDLER_MODULES: &[&str] = &[
        "discovery.rs",
        "admin_ui.rs",
        "telemetry.rs",
        "idp/intake.rs",
        "authz/authorizer.rs",
    ];

    /// Modules that serve or call handlers but are platform code, and so may reach the
    /// registry: the router and shutdown, the takeover (which calls the reload handlers with
    /// the default tenant's context), the cluster digests and `GET /admin/cluster` (a platform
    /// route), the state itself and this module.
    const PLATFORM_MODULES: &[&str] = &[
        "lib.rs",
        "takeover.rs",
        "cluster_status.rs",
        "state.rs",
        "tenant.rs",
    ];

    /// What a handler module must not name: the registry, its default entry, or the
    /// constructor of a context that the extractor did not make.
    const REGISTRY_WAYS: &[&str] = &[
        ".tenants()",
        "default_tenant",
        "TenantRegistry",
        "TenantCtx::of",
        "tenant::Tenants",
    ];

    fn src() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
    }

    /// Every `.rs` file under `src/`, as a path relative to it with `/` separators.
    fn rust_files(dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("src/ is readable") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path.strip_prefix(src()).expect("under src/");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    /// The file's code without its unit tests (`#[cfg(test)] mod ...` to the end), which may
    /// reach the registry to look at what a handler did.
    fn code(rel: &str) -> String {
        let text = std::fs::read_to_string(src().join(rel)).expect("a source file");
        match text.find("#[cfg(test)]\nmod ") {
            Some(at) => text[..at].to_owned(),
            None => text,
        }
    }

    fn handler_modules() -> Vec<String> {
        let mut all = Vec::new();
        rust_files(&src(), &mut all);
        let mut handlers: Vec<String> = all
            .into_iter()
            .filter(|f| f.starts_with("routes/"))
            .collect();
        handlers.extend(HANDLER_MODULES.iter().map(|s| (*s).to_owned()));
        handlers.sort();
        handlers
    }

    /// No request handler reads tenant state but through the [`super::TenantCtx`] it is given:
    /// a handler module that names the registry, its default entry or a hand-made context
    /// fails. The compiler is the first line (the moved fields are not on `AppState`); this
    /// catches a handler that goes around the extractor to the registry.
    #[test]
    fn no_handler_module_reaches_the_registry() {
        let handlers = handler_modules();
        assert!(
            handlers.iter().any(|f| f == "routes/token.rs"),
            "{handlers:?}"
        );
        for rel in &handlers {
            let code = code(rel);
            for way in REGISTRY_WAYS {
                assert!(
                    !code.contains(way),
                    "{rel} names `{way}`: a request handler reaches its tenant through the \
                     `TenantCtx` extractor only"
                );
            }
        }
    }

    /// Every module with a handler over the server's state is listed, as a handler module or
    /// as platform code, so a new handler module cannot escape the check above unseen.
    #[test]
    fn every_module_with_handlers_is_listed() {
        let mut all = Vec::new();
        rust_files(&src(), &mut all);
        let handlers = handler_modules();
        let marks = [
            "State<Arc<AppState>>",
            "State<Arc<crate::AppState>>",
            "State<std::sync::Arc<AppState>>",
            "State<std::sync::Arc<crate::AppState>>",
            ": TenantCtx",
            ": crate::tenant::TenantCtx",
        ];
        for rel in all {
            let code = code(&rel);
            if marks.iter().any(|m| code.contains(m)) {
                assert!(
                    handlers.contains(&rel) || PLATFORM_MODULES.contains(&rel.as_str()),
                    "{rel} has a handler over the server's state: list it in HANDLER_MODULES \
                     (or, for platform code, in PLATFORM_MODULES)"
                );
            }
        }
    }

    /// `AppState` declares none of the fields that moved to `TenantState`, so a handler that
    /// reads one there does not build.
    #[test]
    fn app_state_declares_no_tenant_field() {
        let code = code("state.rs");
        let start = code.find("pub struct AppState {").expect("the struct");
        let body = &code[start..start + code[start..].find("\n}\n").expect("its end")];
        let declared: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("///") && !l.starts_with("//"))
            .filter_map(|l| {
                let l = l
                    .strip_prefix("pub(crate) ")
                    .or_else(|| l.strip_prefix("pub "))
                    .unwrap_or(l);
                let (name, _) = l.split_once(':')?;
                name.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    .then_some(name)
            })
            .collect();
        assert!(declared.contains(&"tenants"), "{declared:?}");
        assert!(declared.contains(&"leadership"), "{declared:?}");
        for field in MOVED {
            assert!(
                !declared.contains(field),
                "AppState declares `{field}`, which is tenant state (TenantState)"
            );
        }
    }
}
