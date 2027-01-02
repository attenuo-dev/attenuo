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
//!
//! **One way into the store** (ADR-0039 section 7, PR 2 of the plan). A tenant holds its
//! handles on the stores, [`TenantState::stores`]: each binds the tenant to every call
//! ([`attenuo_audit::TenantScoped`]). The unscoped stores are private fields of [`AppState`],
//! read only through its `unscoped_*` accessors, which platform jobs use; a test checks that
//! no request handler module names them, and that no module but the platform jobs does
//! (`tests::only_platform_jobs_name_the_unscoped_stores`). A handle offers only what a
//! request may do: not the retention passes, the replay markers or the DPoP node marker.
//!
//! So none of these builds:
//!
//! ```compile_fail
//! fn read(state: &attenuo_server::AppState) {
//!     let _leases = &state.leases;
//! }
//! ```
//!
//! ```compile_fail
//! fn read(state: &attenuo_server::AppState) {
//!     let _audit = &state.audit;
//! }
//! ```
//!
//! ```compile_fail
//! use attenuo_audit::StoreRetention;
//! fn prune(tenant: &attenuo_server::TenantState, now: time::OffsetDateTime) {
//!     let _ = tenant.stores.leases.prune_leases(now, time::Duration::ZERO, 1);
//! }
//! ```
//!
//! ```compile_fail
//! use attenuo_audit::NodeMarker;
//! fn marker(tenant: &attenuo_server::TenantState) {
//!     let _ = tenant.stores.leases.dpop_max_iat();
//! }
//! ```
//!
//! while a platform job's way does:
//!
//! ```
//! use attenuo_audit::{NodeMarker, StoreRetention};
//! fn platform(state: &attenuo_server::AppState, now: time::OffsetDateTime) {
//!     let tenant = attenuo_core::TenantId::default_tenant();
//!     let _ = state.unscoped_leases().prune_leases(&tenant, now, time::Duration::ZERO, 1);
//!     let _ = state.unscoped_leases().dpop_max_iat();
//!     let _ = state.unscoped_audit();
//! }
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use attenuo_audit::{AuditStore, RecordedChangesIn, ServerStore, TenantScoped};
use attenuo_core::TenantId;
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
use crate::tenancy::taken_out::TakenOut;

/// The name of the tenant built from the top-level config. Every deployment has it.
pub const DEFAULT_TENANT: &str = attenuo_core::tenant::DEFAULT_TENANT;

/// A tenant's handles on the stores: each binds the tenant to every call made through it
/// ([`TenantScoped`], ADR-0039 section 7, "One way into the store"). They are the only way a
/// request reaches the stores; the unscoped stores stay on [`AppState`] for platform jobs.
/// Each call names the handle's tenant to the store, which keeps each tenant's rows apart
/// (PR 3 of the plan).
#[derive(Clone)]
pub struct TenantStores {
    /// The lease store: leases, run state, approvals, run limits, the lease tree and the
    /// notifiers' outbox. Not its retention passes, replay markers or node marker, which are
    /// platform work: the handle does not offer them.
    pub leases: Arc<TenantScoped<dyn ServerStore>>,
    /// The audit log: appends, reads, checkpoints, the prune and the export cursors of the
    /// tenant's chain (the one chain there is, until plan PR 5).
    pub audit: Arc<TenantScoped<dyn AuditStore>>,
    /// Change units over the two: a change and its records together.
    pub recorded: Arc<TenantScoped<dyn RecordedChangesIn>>,
}

impl TenantStores {
    /// The handles of `tenant` on these stores.
    pub(crate) fn new(
        tenant: TenantId,
        leases: Arc<dyn ServerStore>,
        audit: Arc<dyn AuditStore>,
        recorded: Arc<dyn RecordedChangesIn>,
    ) -> Self {
        Self {
            leases: Arc::new(TenantScoped::new(tenant.clone(), leases)),
            audit: Arc::new(TenantScoped::new(tenant.clone(), audit)),
            recorded: Arc::new(TenantScoped::new(tenant, recorded)),
        }
    }
}

/// What one tenant holds in memory: its keys, policy, clients, IdPs and the rest that the
/// handlers of its routes read (ADR-0039 section 1, "What a tenant is").
pub struct TenantState {
    /// The tenant's name ([`DEFAULT_TENANT`] for now).
    id: TenantId,
    /// The tenant's handles on the lease store, the audit log and their change units: the
    /// only way its requests reach the stores ([`TenantStores`]).
    pub stores: TenantStores,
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
    /// The policy file as `GET /admin/policies` shows it: the configured path for the default
    /// tenant, the path relative to the tenant's directory for another, so that a tenant's
    /// admin never sees where the platform keeps its files.
    pub policies_shown: Option<String>,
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
    /// `[[wag_issuers]]` (experimental, ADR-0042): empty without the feature, and always for a
    /// tenant other than the default, whose file cannot hold the list yet.
    pub(crate) wags: crate::idp::wag::WagRegistry,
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
    /// none is configured. A tenant other than the default shares its sinks with the
    /// registry, which starts and stops them with its file (`tenancy::workers`).
    pub audit_export: Option<Arc<crate::audit_export::AuditExport>>,
    /// `[approvals] client_id`: the `aud` of approval ID tokens, when set.
    pub approvals_client_id: Option<String>,
    /// `[approvals.notify]`: the approval notifier; `None` when unset. Shared with the
    /// registry for a tenant other than the default, as `audit_export`.
    pub approval_notifier: Option<Arc<crate::notify::ApprovalNotifier>>,
    /// `[leases.notify]`: the revocation notifier; `None` when unset. Shared with the registry
    /// for a tenant other than the default, as `audit_export`.
    pub lease_notifier: Option<Arc<crate::notify::LeaseNotifier>>,
    /// `[upstreams.credential]`: the secret of each upstream that has one, read once at
    /// start ([`crate::upstream_credentials::resolve`], ADR-0030). The proxy adds it to the
    /// requests it sends to that upstream; nothing else reads it, and its `Debug` shows no
    /// value. A new secret takes a restart.
    pub(crate) upstream_credentials: attenuo_proxy::UpstreamCredentials,
    /// The users' own tokens for the upstreams with `kind = "user_exchange"` (experimental,
    /// ADR-0046), in memory only; `None` when no upstream has it. The state of a tenant other
    /// than the default keeps them in the registry ([`TenantRegistry::user_tokens_of`]), so that
    /// they outlive it.
    pub(crate) user_exchange: Option<Arc<crate::user_exchange::UserExchange>>,
    /// The pages on which the tenant's users sign in at their tools (ADR-0046 section 8); `None`
    /// when they are off. The sessions are kept beside the states ([`AppState::connect`]), so
    /// that they outlive this one.
    pub(crate) connect: Option<Arc<crate::connect::Pages>>,
    /// What the tenant's routes start with: empty for the default tenant, whose routes have no
    /// prefix, and `/t/<name>` for any other (ADR-0039 section 3). Every URL a handler
    /// compares with what a client signed (a DPoP proof's `htu`) or names in a document is
    /// made with it ([`TenantState::path`]).
    route_prefix: String,
    /// The MCP proxy of a tenant other than the default (plan PR 8): its own router, session
    /// table and upstream clients, set once right after the state is built
    /// (`crate::tenancy::proxy`), before any request can reach the state. Empty for the
    /// default tenant, whose proxy is part of the main router.
    proxy: std::sync::OnceLock<axum::Router>,
    /// The approval tokens signed for this tenant's granted approvals, kept so that showing an
    /// approval again does not sign again ([`crate::approval_tokens`]).
    pub(crate) approval_tokens: crate::approval_tokens::ApprovalTokens,
    /// Set once the registry took this state out of force ([`crate::tenancy::taken_out`]).
    out_of_force: tokio::sync::watch::Sender<bool>,
}

/// The parts of a [`TenantState`], for [`TenantState::new`]: the one place that builds one.
pub(crate) struct TenantParts {
    pub(crate) stores: TenantStores,
    pub(crate) keys: SharedKeys,
    pub(crate) pipeline: Arc<Pipeline>,
    pub(crate) policies_path: Option<PathBuf>,
    pub(crate) policies_shown: Option<String>,
    pub(crate) loaded_policies: InForce<LoadedPolicies>,
    pub(crate) client_rules: ClientRules,
    pub(crate) root_grants: Vec<RootGrant>,
    pub(crate) idps: IdpRegistry,
    pub(crate) wags: crate::idp::wag::WagRegistry,
    pub(crate) clients: SharedClients,
    pub(crate) actor_trust: ActorTrustRegistry,
    pub(crate) oauth_discovery: Option<Arc<crate::discovery::Discovery>>,
    pub(crate) resource_indicators: crate::resources::ResourceIndicators,
    pub(crate) lease_interval: Duration,
    pub(crate) audit_export: Option<Arc<crate::audit_export::AuditExport>>,
    pub(crate) approvals_client_id: Option<String>,
    pub(crate) approval_notifier: Option<Arc<crate::notify::ApprovalNotifier>>,
    pub(crate) lease_notifier: Option<Arc<crate::notify::LeaseNotifier>>,
    pub(crate) upstream_credentials: attenuo_proxy::UpstreamCredentials,
    pub(crate) user_exchange: Option<Arc<crate::user_exchange::UserExchange>>,
    pub(crate) connect: Option<Arc<crate::connect::Pages>>,
}

impl TenantState {
    /// A tenant from its parts, named as its store handles are, with fresh reload locks.
    pub(crate) fn new(p: TenantParts) -> Self {
        let id = p.stores.leases.tenant().clone();
        let route_prefix = if id.is_default() {
            String::new()
        } else {
            format!("/t/{id}")
        };
        Self {
            route_prefix,
            proxy: std::sync::OnceLock::new(),
            approval_tokens: crate::approval_tokens::ApprovalTokens::default(),
            out_of_force: tokio::sync::watch::Sender::new(false),
            id,
            stores: p.stores,
            keys: p.keys,
            keys_reload: Arc::new(tokio::sync::Mutex::new(())),
            pipeline: p.pipeline,
            policies_path: p.policies_path,
            policies_shown: p.policies_shown,
            loaded_policies: p.loaded_policies,
            policy_reload: Arc::new(tokio::sync::Mutex::new(())),
            agents_reload: Arc::new(tokio::sync::Mutex::new(())),
            client_rules: p.client_rules,
            root_grants: p.root_grants,
            idps: p.idps,
            wags: p.wags,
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
            user_exchange: p.user_exchange,
            connect: p.connect,
        }
    }

    /// The tenant's name.
    pub fn name(&self) -> &str {
        self.id.as_str()
    }

    /// The tenant.
    pub fn id(&self) -> &TenantId {
        &self.id
    }

    /// The path of the tenant's route `path` (which starts with `/`): `path` itself for the
    /// default tenant, `/t/<name>` and `path` for any other. A handler names its own route
    /// through it wherever the path is compared with what a client signed (the `htu` of a
    /// DPoP proof), so a proof made for one tenant's URL is refused at another's.
    pub fn path(&self, path: &str) -> String {
        format!("{}{path}", self.route_prefix)
    }

    /// What the tenant's routes start with: empty for the default tenant, `/t/<name>`
    /// otherwise.
    pub fn route_prefix(&self) -> &str {
        &self.route_prefix
    }

    /// The MCP proxy of this state of a tenant other than the default, once set.
    pub(crate) fn proxy(&self) -> Option<&axum::Router> {
        self.proxy.get()
    }

    /// Set the MCP proxy of this state; `false` when it was set already (it is kept).
    pub(crate) fn set_proxy(&self, router: axum::Router) -> bool {
        self.proxy.set(router).is_ok()
    }

    /// Say that the registry took this state out of force.
    pub(crate) fn taken_out(&self) {
        self.out_of_force.send_replace(true);
    }

    /// Becomes `true` once this state is out of force, for what must end then.
    pub(crate) fn when_taken_out(&self) -> tokio::sync::watch::Receiver<bool> {
        self.out_of_force.subscribe()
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

/// The tenants other than the default, as loaded from `[tenancy] directory`
/// ([`crate::tenancy`]).
pub(crate) type Tenants = crate::tenancy::Tenants;

/// Whether the tenant of a name other than the default is served now
/// ([`TenantRegistry::served_check`]).
pub(crate) type ServedCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The tenants a server holds. The default tenant lives as long as the server: it is built
/// from the top-level config, and its reloads change what it holds, never which tenant it is.
/// The others are a snapshot, read whole, that `POST /admin/tenants/reload` swaps (PR 6 of the
/// plan). Each of them is a checked description ([`crate::tenancy::spec::TenantSpec`]), not a
/// [`TenantState`]: no keys, pipeline or routes until PR 7 and PR 8. Without tenancy the
/// snapshot is empty.
pub struct TenantRegistry {
    default: Arc<TenantState>,
    /// Shared with the check of [`served_check`](Self::served_check).
    others: Arc<InForce<Tenants>>,
    /// The keys of the tenants other than the default (plan PR 7,
    /// [`crate::tenancy::keys`]): kept across reloads of the tenants, so a tenant's key is
    /// read once and swapped only by its own keys reload or a change of its files.
    keyring: InForce<crate::tenancy::keys::Keyring>,
    /// Held by everything that changes the keys of a tenant or of the platform (a tenants
    /// reload, a tenant's keys reload, the default tenant's keys reload, a takeover's re-read
    /// and its put-back) from its last check to its swap: a key is checked against the keys of
    /// every other owner as they are when it goes in force, never against ones that change
    /// meanwhile. No append to a tenant's chain, which waits at the chain's bound for the signing
    /// budget, runs under it, so one tenant cannot hold the others' changes off: a tenant's keys
    /// reload writes its records outside it. A tenants reload waits under it once, for one signing
    /// budget at most, for the last checkpoints of the tenants it takes out
    /// ([`crate::tenancy::last_checkpoints`]).
    ///
    /// The lock order, each taken only while the ones before it may be held and never the other
    /// way round:
    ///
    /// 1. the reload's own lock (a tenant's keys reload lock, `TenantKeys::reload`, or the
    ///    tenants reload's, or the default tenant's keys reload's; a takeover's re-read holds
    ///    every tenant's). A tenant's policy reload takes the policy lock of its tenant, then a
    ///    place among the policy reloads under way, and then shares the tenants reload's
    ///    ([`crate::tenancy::reload_lock`]);
    /// 2. this keyring lock;
    /// 3. the lock of the default tenant's delegated token keys (`crate::delegated_keys`): its
    ///    keys reload holds it from before it judges the new keys to its swap. After the swap it
    ///    takes it once more, for a moment and under 5. Nobody waits for the other there: only
    ///    a keys reload of that tenant takes 5 with this lock held, and one runs at a time;
    /// 4. the audit store's signer write lock (the default tenant's keys reload prepares its
    ///    signer swap under the keyring lock and holds it to the swap);
    /// 5. the lock of the digests in force (`Leadership::in_force_lock`, held by a reload's
    ///    record on a leader on Postgres to its swap);
    /// 6. the leadership's lock of changes in memory (`Leadership::change_memory` and
    ///    `put_back_memory`).
    ///
    /// Inside the store, its lock of chain key changes (`attenuo_audit` `ChainKeys::changing`,
    /// held from a key's check that no other chain holds it to its swap) comes before its
    /// signer write lock and takes no lock of the server's, so a swap committed under 6 may
    /// take it.
    keyring_lock: std::sync::Mutex<()>,
    /// The state of each tenant other than the default as built for its routes (plan PR 8),
    /// with the spec and the keys entry it was built from. A request uses an entry only while
    /// both are still the ones in force ([`TenantRegistry::built`]), so a tenants reload that
    /// changes a tenant's files, or a keys entry made anew (a first key, a takeover's
    /// re-read), makes the next request build the tenant again; a keys reload of a tenant
    /// that has keys swaps them in place, in the same [`SharedKeys`] the state holds.
    ///
    /// An entry that is not served from any more does not stay: every change of what is in force
    /// is followed by [`take_out_of_force`](Self::take_out_of_force)
    /// ([`crate::tenancy::drop_out_of_force`]), and [`keep_built`](Self::keep_built) keeps
    /// nothing that is out of force. Each of the two reads what is in force only once it holds
    /// this lock. So a build that ends around a change either sees the change, or has its entry
    /// seen by the call that follows it.
    ///
    /// The lock order: the locks of the reloads ([`crate::tenancy::reload_lock`]), then
    /// `AppState::shares_lock`, which a tenant's policy reload does not take, then this one, then
    /// the lock of `workers`, for a lookup. The tenants, the keyring and the guard in force are read under it as snapshots.
    /// Nothing under it takes the keyring lock, which a caller may hold, and no state is dropped
    /// under it.
    built: std::sync::Mutex<BTreeMap<String, BuiltTenant>>,
    /// One lock per tenant name, held while that tenant's state is built, so two first
    /// requests build it once and a slow build of one tenant holds up no other. The lock of a
    /// tenant that has no routes goes with its entry in `built`, but never while a build or a
    /// request has it: a tenant served again meanwhile must find the same one. The last that has
    /// it takes it out then ([`release_build_lock`](Self::release_build_lock)); after a request
    /// that went away, the next change does. Taken alone, never with the lock of `built`.
    building: std::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The holds of each tenant other than the default (`authz::quarantine`): one per tenant
    /// name, handed to every pipeline built for that name, so a rebuild of its state (a
    /// tenants reload, a keys entry made anew) keeps every lease and approval it holds
    /// refused, and two states of one tenant live at once share one set of holds. Kept for as
    /// long as the process runs, also once the tenant is removed: its store rows outlive the
    /// removal, and a tenant added again under the name must still find them held. The names
    /// are the operator's tenant directories, so the map grows with them only.
    quarantines: std::sync::Mutex<BTreeMap<String, Arc<crate::authz::quarantine::Quarantine>>>,
    /// The platform guard in force (ADR-0039 section 5; plan PR 9), `None` without
    /// `[tenancy] guard_policies`. Every tenant's engine is built with the guard in force when
    /// it is built ([`crate::state::PolicyBounds`]), and a state built with another guard is not
    /// served ([`TenantRegistry::built`]): the next request builds it again with this one. The
    /// default tenant's engine is put back with each new guard by the guard reload.
    guard: InForce<GuardInForce>,
    /// The notifiers and export sinks of each tenant other than the default that runs any, by
    /// name (`tenancy::workers`): started, changed and stopped with the tenants in
    /// force, under the lock of `crate::tenancy::forget_unserved`. A state is built with the
    /// ones in force, and one built with others is built again ([`TenantRegistry::built`]).
    workers: std::sync::Mutex<BTreeMap<String, Arc<crate::tenancy::workers::TenantWorkers>>>,
    /// The tokens of the users of each tenant other than the default for its upstreams with
    /// `kind = "user_exchange"`: they outlive the states built for the tenant, for as long as
    /// the settings that decide them are the same and the tenant has routes.
    user_tokens: crate::tenancy::user_tokens::UserTokens,
    /// Set while [`crate::tenancy::put_keyring_in_force`] runs, under the keyring lock: between two
    /// of its steps a tenant that gets keys has none, also one that had some before and is served
    /// again at the end. Only the users' tokens ask ([`Self::follow_user_tokens`]).
    giving_keys: std::sync::atomic::AtomicBool,
    /// Set, with `workers` locked, when the server's shutdown takes the workers to stop them:
    /// no reconcile puts workers in place after that ([`TenantRegistry::close_workers`]).
    workers_closed: std::sync::atomic::AtomicBool,
    /// Bumped by every change of the tenants or their keys (a tenants reload, a keys reload, a
    /// takeover and its put-back) and of the guard: a failed build is retried at the next
    /// request after one, even when the spec and the keys entry are the same allocations as
    /// before.
    reloads: std::sync::atomic::AtomicU64,
    /// Tests: called on the blocking thread at the start of every build of a tenant's state
    /// with the tenant's name, and with `checked:<name>` once its files were read and checked.
    #[cfg(test)]
    pub(crate) build_hook: std::sync::Mutex<Option<BuildHook>>,
    /// Tests: how many builds of a tenant's state started.
    #[cfg(test)]
    pub(crate) builds: std::sync::atomic::AtomicUsize,
    /// Tests: called with `keep:<name>` as [`keep_built`](Self::keep_built) begins, with
    /// `keeping:<name>` while it holds the lock and has found the entry in force, with `sweep` as
    /// [`take_out_of_force`](Self::take_out_of_force) begins, and with `drop` on the thread that
    /// drops what was taken out, before it does.
    #[cfg(test)]
    pub(crate) taken_out_hook: std::sync::Mutex<Option<BuildHook>>,
    /// Tests: called with the name of a step that commits, right before it asks whether the
    /// tenant's state is still in force
    /// ([`require_in_force_to_commit`](crate::tenancy::require_in_force_to_commit)).
    #[cfg(test)]
    pub(crate) commit_hook: std::sync::Mutex<Option<BuildHook>>,
    /// Tests: the step that commits which is refused as if the tenant's state had been replaced:
    /// for a state that no reload replaces.
    #[cfg(test)]
    pub(crate) replaced_at: std::sync::Mutex<Option<&'static str>>,
}

/// Tests: the hook of [`TenantRegistry::build_hook`].
#[cfg(test)]
pub(crate) type BuildHook = Arc<dyn Fn(&str) + Send + Sync>;

/// The first wait before a failed build of a tenant's state is tried again.
///
/// It also bounds how often a failed build reads the tenant's files again between two reloads. The
/// looks at a file's names ([`crate::tenancy::paths`]) are best effort where the system does not
/// guard hard links, and count on it: do not make it shorter without a look at them.
pub(crate) const BUILD_RETRY_FIRST: time::Duration = time::Duration::seconds(5);
/// The longest wait before a failed build is tried again; the wait doubles up to it.
pub(crate) const BUILD_RETRY_MAX: time::Duration = time::Duration::seconds(60);

/// The platform guard in force and what it was loaded from (`[tenancy] guard_policies`).
#[derive(Debug, Clone, Default)]
pub struct GuardInForce {
    /// The guard; `None` without `[tenancy] guard_policies`.
    pub guard: Option<Arc<attenuo_policy::Guard>>,
    /// The SHA-256 (hex) of the file text it was parsed from.
    pub sha256: Option<String>,
    /// When it was loaded.
    pub loaded_at: Option<OffsetDateTime>,
}

/// A tenant's state as built for its routes, and what it was built from.
pub(crate) struct BuiltTenant {
    spec: Arc<crate::tenancy::spec::TenantSpec>,
    keys: Arc<crate::tenancy::keys::TenantKeys>,
    /// The state, or why there is none: the build failed, and is tried again only once its
    /// wait has run out or the tenants or keys were reloaded since.
    state: Result<Arc<TenantState>, FailedBuild>,
}

impl BuiltTenant {
    /// The state, unless the build failed.
    pub(crate) fn state(&self) -> Option<&Arc<TenantState>> {
        self.state.as_ref().ok()
    }
}

/// See [`TenantRegistry::give_keys`].
#[must_use = "it says that keys are being put in force for as long as it lives"]
pub(crate) struct GivingKeys<'a>(&'a TenantRegistry);

impl Drop for GivingKeys<'_> {
    fn drop(&mut self) {
        self.0
            .giving_keys
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// What the routes of the tenant `name` (not the default) are served from in `tenants` and
/// `keyring`: `None` when it has no routes ([`TenantRegistry::routable`]).
pub(crate) fn has_routes(
    tenants: &Tenants,
    keyring: &crate::tenancy::keys::Keyring,
    name: &str,
) -> Option<(
    Arc<crate::tenancy::spec::TenantSpec>,
    Arc<crate::tenancy::keys::TenantKeys>,
)> {
    let spec = tenants
        .entries
        .get(name)?
        .spec
        .clone()
        .filter(|s| s.enabled)?;
    let keys = keyring.get(name).cloned()?;
    keys.shared()?;
    Some((spec, keys))
}

/// What became of a build ([`TenantRegistry::keep_built`]).
pub(crate) enum Kept {
    /// It is kept: its state, or `None` when it failed.
    Yes(Option<Arc<TenantState>>),
    /// It is not, for it is out of force already: it says nothing about the tenant as it is now.
    OutOfForce,
}

/// A failed build of a tenant's state.
#[derive(Clone, Copy)]
struct FailedBuild {
    /// Not tried again before this (on the server's clock).
    retry_at: time::OffsetDateTime,
    /// The wait that set `retry_at`: the next failure of the same build waits twice as long.
    wait: time::Duration,
    /// [`TenantRegistry::reloads`] when it failed.
    reloads: u64,
}

impl std::fmt::Debug for TenantRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantRegistry")
            .field("default", &self.default.name())
            .field(
                "others",
                &self.others.snapshot().entries.keys().collect::<Vec<_>>(),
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
            others: Arc::new(InForce::new(Arc::new(Tenants::default()))),
            keyring: InForce::new(Arc::new(crate::tenancy::keys::Keyring::new())),
            keyring_lock: std::sync::Mutex::new(()),
            built: std::sync::Mutex::new(BTreeMap::new()),
            building: std::sync::Mutex::new(BTreeMap::new()),
            quarantines: std::sync::Mutex::new(BTreeMap::new()),
            workers: std::sync::Mutex::new(BTreeMap::new()),
            workers_closed: std::sync::atomic::AtomicBool::new(false),
            user_tokens: crate::tenancy::user_tokens::UserTokens::default(),
            giving_keys: std::sync::atomic::AtomicBool::new(false),
            guard: InForce::new(Arc::new(GuardInForce::default())),
            reloads: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            build_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            builds: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            taken_out_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            commit_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            replaced_at: std::sync::Mutex::new(None),
        }
    }

    /// What the routes of the tenant `id` (not the default) are served from, when it has
    /// routes: its spec, loaded and enabled, and its keys entry, with keys. `None` for a
    /// tenant that is not registered, never loaded, disabled, or has no keys: each of them
    /// answers `404 tenant_unknown`, the same answer (ADR-0039 section 3). A lookup only.
    pub(crate) fn routable(
        &self,
        id: &TenantId,
    ) -> Option<(
        Arc<crate::tenancy::spec::TenantSpec>,
        Arc<crate::tenancy::keys::TenantKeys>,
    )> {
        self.routable_name(id.as_str())
    }

    /// [`routable`](Self::routable), by name.
    fn routable_name(
        &self,
        name: &str,
    ) -> Option<(
        Arc<crate::tenancy::spec::TenantSpec>,
        Arc<crate::tenancy::keys::TenantKeys>,
    )> {
        has_routes(&self.others.snapshot(), &self.keyring.snapshot(), name)
    }

    /// Whether `state`, built for `name` from its spec and keys entry in force, has the guard,
    /// the notifiers and export sinks, the place of its users' tokens and that of the sessions of
    /// its connect pages that are in force too.
    fn has_what_is_in_force(&self, name: &str, state: &TenantState) -> bool {
        same_guard(&state.pipeline.policy_snapshot(), &self.guard())
            && crate::tenancy::workers::same_workers(state, self.workers_of(name))
            && crate::tenancy::user_tokens::UserTokens::are_those_of(state)
            && state
                .connect
                .as_ref()
                .is_none_or(|p| !p.place().is_closed())
    }

    /// Whether the tenant `name` is served from `b` now, or would be had its build not failed.
    fn is_in_force(&self, name: &str, b: &BuiltTenant) -> bool {
        self.routable_name(name)
            .is_some_and(|(spec, keys)| Arc::ptr_eq(&b.spec, &spec) && Arc::ptr_eq(&b.keys, &keys))
            && b.state()
                .is_none_or(|state| self.has_what_is_in_force(name, state))
    }

    /// What was built for `name` from exactly `spec` and `keys` (the same allocations), with
    /// the guard in force now in its engine: `Some(Some(state))`; `Some(None)` when that build
    /// failed and may not be tried again yet at `now` (its wait has not run out and nothing was
    /// reloaded since); `None` when it is to be built. A state whose engine holds another guard
    /// than the one in force (a guard reload since, or a build that read the guard before the
    /// reload swapped it) is to be built again, so a tenant never decides with a guard that is
    /// no longer in force. So is a state built with other notifiers or export sinks than the
    /// ones that run for the tenant now ([`crate::tenancy::workers::same_workers`]), so that its
    /// routes store their notices through the ones that run, and one whose users' tokens are not
    /// kept where the tenant's are now ([`crate::tenancy::user_tokens`]), which is one built
    /// before the tenant was disabled or held and served again. A `now` before the failure itself
    /// (the clock stepped back) ends the wait too, so a step back of the clock never stretches
    /// it.
    pub(crate) fn built(
        &self,
        name: &str,
        spec: &Arc<crate::tenancy::spec::TenantSpec>,
        keys: &Arc<crate::tenancy::keys::TenantKeys>,
        now: time::OffsetDateTime,
    ) -> Option<Option<Arc<TenantState>>> {
        let reloads = self.reloads.load(std::sync::atomic::Ordering::Acquire);
        let built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        let b = built
            .get(name)
            .filter(|b| Arc::ptr_eq(&b.spec, spec) && Arc::ptr_eq(&b.keys, keys))?;
        match &b.state {
            Ok(state) if self.has_what_is_in_force(name, state) => Some(Some(Arc::clone(state))),
            Ok(_) => None,
            Err(f) if f.reloads == reloads && now < f.retry_at && now >= f.retry_at - f.wait => {
                Some(None)
            }
            Err(_) => None,
        }
    }

    /// Keep what was built for `name` from `spec` and `keys` (`Err(())` for a failed build) in
    /// place of what was built for it before, if it is in force now, and not otherwise
    /// ([`Kept`]). What is not kept, or not any more, is given back, to be let go. A failed build
    /// waits [`BUILD_RETRY_FIRST`] before it is tried again, twice as long after each failure of
    /// the same build in a row, at most [`BUILD_RETRY_MAX`]. `reloads` is
    /// [`TenantRegistry::reloads_now`] as the build began: a failure is stamped with it, so a
    /// reload made while the build ran lets the next request build again.
    pub(crate) fn keep_built(
        &self,
        name: &str,
        spec: Arc<crate::tenancy::spec::TenantSpec>,
        keys: Arc<crate::tenancy::keys::TenantKeys>,
        state: Result<Arc<TenantState>, ()>,
        reloads: u64,
        now: time::OffsetDateTime,
    ) -> (Kept, TakenOut) {
        #[cfg(test)]
        self.run_taken_out_hook(&format!("keep:{name}"));
        let mut out = TakenOut::default();
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        let state = state.map_err(|()| {
            let wait = built
                .get(name)
                .filter(|b| Arc::ptr_eq(&b.spec, &spec) && Arc::ptr_eq(&b.keys, &keys))
                .and_then(|b| b.state.as_ref().err())
                .filter(|f| f.reloads == reloads)
                .map_or(BUILD_RETRY_FIRST, |f: &FailedBuild| {
                    f.wait.saturating_mul(2).min(BUILD_RETRY_MAX)
                });
            FailedBuild {
                retry_at: now + wait,
                wait,
                reloads,
            }
        });
        let entry = BuiltTenant { spec, keys, state };
        // Read under the lock: see the field.
        if !self.is_in_force(name, &entry) {
            out.push(entry);
            return (Kept::OutOfForce, out);
        }
        #[cfg(test)]
        self.run_taken_out_hook(&format!("keeping:{name}"));
        let kept = Kept::Yes(entry.state().cloned());
        if let Some(before) = built.insert(name.to_owned(), entry) {
            out.push(before);
        }
        (kept, out)
    }

    /// Take out each entry of the built states that is not in force now, one of a failed build
    /// too, and the build lock of each tenant that has no routes ([`TenantRegistry::building`]).
    /// The states that are in force stay as they are, with their sessions.
    pub(crate) fn take_out_of_force(&self) -> TakenOut {
        #[cfg(test)]
        self.run_taken_out_hook("sweep");
        let mut out = TakenOut::default();
        {
            let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
            let gone: Vec<String> = built
                .iter()
                .filter(|(name, b)| !self.is_in_force(name, b))
                .map(|(name, _)| name.clone())
                .collect();
            for name in gone {
                if let Some(entry) = built.remove(&name) {
                    out.push(entry);
                }
            }
        }
        self.building
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, lock| self.is_build_lock_kept(name, lock));
        out
    }

    /// Tests: [`TenantRegistry::taken_out_hook`].
    #[cfg(test)]
    pub(crate) fn taken_out_hook(&self) -> Option<BuildHook> {
        self.taken_out_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    fn run_taken_out_hook(&self, at: &str) {
        if let Some(hook) = self.taken_out_hook() {
            hook(at);
        }
    }

    /// The notifiers and export sinks of the tenant `name` in force now, `None` when it runs
    /// none.
    pub(crate) fn workers_of(
        &self,
        name: &str,
    ) -> Option<Arc<crate::tenancy::workers::TenantWorkers>> {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// Bring the users' tokens of every tenant in line with the tenants in force now
    /// ([`crate::tenancy::user_tokens::UserTokens::follow`]). What it gives back is dropped with
    /// no lock held that a request of another tenant needs. A build that is the first to see a
    /// tenant gone holds the lock of its own tenant's builds.
    pub(crate) fn follow_user_tokens(
        &self,
        metrics: &crate::metrics::Metrics,
    ) -> crate::tenancy::user_tokens::Closed {
        self.user_tokens.follow(|| self.of_one_moment(), metrics)
    }

    /// Bring the sessions of the connect pages in line with the tenants in force now
    /// ([`crate::connect::Sessions::follow`]). A tenant that is about to get its keys back is
    /// served, as for the users' tokens.
    pub(crate) fn follow_connect_sessions(&self, sessions: &crate::connect::Sessions) {
        sessions.follow(|| {
            let now = self.of_one_moment();
            move |name: &str| {
                if name == DEFAULT_TENANT {
                    let pages = self.default.connect.as_ref();
                    return Some(pages.map(|p| p.in_force()).unwrap_or_default());
                }
                let served = has_routes(&now.tenants, &now.keyring, name).is_some()
                    || (now.giving_keys && crate::tenancy::serves(&now.tenants, name));
                let spec = now.tenants.entries.get(name)?.spec.as_ref();
                let spec = spec.filter(|_| served)?;
                Some(crate::connect::InForce {
                    sign_ins: crate::connect::settings_of(
                        spec.file.connect.as_ref(),
                        &spec.file.idps,
                    ),
                    tools: Arc::clone(&spec.user_connection),
                })
            }
        });
    }

    /// The tenants and the keyring in force, and whether keys were being put in force while that
    /// keyring was.
    fn of_one_moment(&self) -> crate::tenancy::user_tokens::Now {
        loop {
            let keyring = {
                #[cfg(test)]
                crate::tenancy::user_tokens::keyring_is_read_next();
                self.keyring.snapshot()
            };
            #[cfg(test)]
            crate::tenancy::user_tokens::keyring_was_read();
            // The mark is read after the keyring: read before it, it could be from before the
            // step that put that keyring in force.
            let now = crate::tenancy::user_tokens::Now {
                giving_keys: self.giving_keys.load(std::sync::atomic::Ordering::Acquire),
                tenants: self.others.snapshot(),
                keyring,
            };
            // Another one meanwhile: the rest may be of that one.
            if Arc::ptr_eq(&now.keyring, &self.keyring.snapshot()) {
                return now;
            }
        }
    }

    /// Keys are being put in force, until what this gives back is dropped. The caller holds the
    /// keyring lock.
    pub(crate) fn give_keys(&self) -> GivingKeys<'_> {
        self.giving_keys
            .store(true, std::sync::atomic::Ordering::Release);
        GivingKeys(self)
    }

    /// Tests: whether the lock of the users' tokens of all tenants is held now.
    #[cfg(test)]
    pub(crate) fn user_tokens_locked(&self) -> bool {
        self.user_tokens.is_locked()
    }

    /// Where the users' tokens of the tenant `name` are kept now, `None` when it has no routes
    /// or never had an upstream that takes them.
    pub(crate) fn user_tokens_of(
        &self,
        name: &str,
    ) -> Option<crate::tenancy::user_tokens::OfTenant> {
        self.user_tokens.of(name)
    }

    /// The map of every tenant's notifiers and export sinks, for
    /// [`crate::tenancy::workers::reconcile`], which copies it and puts the new map in place,
    /// holding the lock for neither the reads nor the starts between.
    pub(crate) fn workers_lock(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<crate::tenancy::workers::TenantWorkers>>>
    {
        self.workers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tests: every tenant's notifiers and export sinks running now.
    #[cfg(test)]
    pub(crate) fn all_workers(&self) -> Vec<Arc<crate::tenancy::workers::TenantWorkers>> {
        self.workers_lock().values().cloned().collect()
    }

    /// For the shutdown: every tenant's notifiers and export sinks running now, and from then
    /// on no reconcile puts workers in place (one still running when this is called stops
    /// what it started). Set and read with the map locked, so a reconcile either swaps its
    /// map in before (and its workers are among these) or never does.
    pub(crate) fn close_workers(&self) -> Vec<Arc<crate::tenancy::workers::TenantWorkers>> {
        let map = self.workers_lock();
        self.workers_closed
            .store(true, std::sync::atomic::Ordering::Release);
        map.values().cloned().collect()
    }

    /// Whether [`close_workers`](Self::close_workers) was called. Read with the map locked.
    pub(crate) fn workers_closed(&self) -> bool {
        self.workers_closed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// How many reloads of the tenants or their keys there have been
    /// ([`TenantRegistry::reloads`]): read as a build begins, and given to
    /// [`TenantRegistry::keep_built`].
    pub(crate) fn reloads_now(&self) -> u64 {
        self.reloads.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Tests: call [`TenantRegistry::commit_hook`], when set, with `step`. Whether the step is
    /// refused as if the state had been replaced ([`TenantRegistry::replaced_at`]).
    #[cfg(test)]
    pub(crate) fn run_commit_hook(&self, step: &str) -> bool {
        let hook = self
            .commit_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(step);
        }
        let replaced = self.replaced_at.lock();
        *replaced.unwrap_or_else(PoisonError::into_inner) == Some(step)
    }

    /// Tests: call [`TenantRegistry::build_hook`], when set, with `at`.
    #[cfg(test)]
    pub(crate) fn run_build_hook(&self, at: &str) {
        let hook = self
            .build_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(at);
        }
    }

    /// Note a change of the tenants or of their keys: a failed build is tried again at the
    /// next request ([`TenantRegistry::reloads`]).
    pub(crate) fn note_reload(&self) {
        self.reloads
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// The holds of the tenant `name` (not the default): the same for as long as the process
    /// runs ([`TenantRegistry::quarantines`]).
    pub(crate) fn quarantine_of(
        &self,
        name: &str,
        decide_wait: std::time::Duration,
    ) -> Arc<crate::authz::quarantine::Quarantine> {
        let mut q = self
            .quarantines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            q.entry(name.to_owned()).or_insert_with(|| {
                Arc::new(crate::authz::quarantine::Quarantine::new(decide_wait))
            }),
        )
    }

    /// Whether any tenant, the default included, holds a lease or an approval after an undo
    /// that failed (`/readyz`, which names no tenant).
    pub(crate) fn undo_failed(&self, now: time::OffsetDateTime) -> bool {
        if self.default.pipeline.quarantine().undo_failed(now) {
            return true;
        }
        let q = self
            .quarantines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.values().any(|q| q.undo_failed(now))
    }

    /// Whether `lock`, the build lock of `name`, stays in [`TenantRegistry::building`]: a build or
    /// a request has it, or the tenant has routes. Asked with the map locked: a handle is made
    /// under that lock, or from another handle.
    fn is_build_lock_kept(&self, name: &str, lock: &Arc<tokio::sync::Mutex<()>>) -> bool {
        Arc::strong_count(lock) > 1 || self.routable_name(name).is_some()
    }

    /// Let go of `held`, the build lock of `name`, which goes when nobody else has it and the
    /// tenant has no routes any more.
    pub(crate) fn release_build_lock(&self, name: &str, held: tokio::sync::OwnedMutexGuard<()>) {
        drop(held);
        let mut building = self.building.lock().unwrap_or_else(PoisonError::into_inner);
        if building
            .get(name)
            .is_some_and(|lock| !self.is_build_lock_kept(name, lock))
        {
            building.remove(name);
        }
    }

    /// The lock held while the state of `name` is built.
    pub(crate) fn build_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut building = self.building.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(building.entry(name.to_owned()).or_default())
    }

    /// Tests: the names something was built for or is being built for.
    #[cfg(test)]
    pub(crate) fn built_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .built
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        out.extend(
            self.building
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys()
                .cloned(),
        );
        out.sort();
        out.dedup();
        out
    }

    /// The default tenant and every tenant registered now, enabled or not: the tenants whose
    /// rows the maintenance passes prune, each in passes of its own.
    pub fn ids(&self) -> Vec<TenantId> {
        let mut out = vec![self.default.id().clone()];
        out.extend(
            self.others
                .snapshot()
                .entries
                .keys()
                .filter_map(|n| TenantId::parse(n).ok()),
        );
        out
    }

    /// The platform guard in force now, `None` without one.
    pub fn guard(&self) -> Option<Arc<attenuo_policy::Guard>> {
        self.guard.snapshot().guard.clone()
    }

    /// The platform guard in force now, with its digest and load time.
    pub fn guard_in_force(&self) -> Arc<GuardInForce> {
        self.guard.snapshot()
    }

    /// Put `guard` in force; returns what it replaces. A failed build is tried again at the
    /// next request, and every state built with the guard it replaces is built again.
    pub(crate) fn replace_guard(
        &self,
        changing: &crate::in_force::Changing<'_>,
        guard: Arc<GuardInForce>,
    ) -> Arc<GuardInForce> {
        let old = self.guard.replace(changing, guard);
        self.note_reload();
        old
    }

    /// Take the keyring lock (see the field's docs). Blocking: taken on the blocking pool.
    pub(crate) fn lock_keyring(&self) -> std::sync::MutexGuard<'_, ()> {
        self.keyring_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Tests: whether the keyring lock is held now.
    #[cfg(test)]
    pub(crate) fn keyring_locked(&self) -> bool {
        matches!(
            self.keyring_lock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// The keys of the tenant `name` (a tenant other than the default): its issuer URL and its
    /// keys, or why it has none. `None` for a tenant the registry holds no keys for (unknown,
    /// never loaded, or the default, whose keys are [`TenantState::keys`]).
    pub fn tenant_keys(&self, name: &str) -> Option<Arc<crate::tenancy::keys::TenantKeys>> {
        self.keyring.snapshot().get(name).cloned()
    }

    /// Every tenant's keys, by name.
    pub fn keyring(&self) -> Arc<crate::tenancy::keys::Keyring> {
        self.keyring.snapshot()
    }

    /// Put `keyring` in force; returns what it replaces.
    pub(crate) fn replace_keyring(
        &self,
        changing: &crate::in_force::Changing<'_>,
        keyring: Arc<crate::tenancy::keys::Keyring>,
    ) -> Arc<crate::tenancy::keys::Keyring> {
        let old = self.keyring.replace(changing, keyring);
        self.note_reload();
        old
    }

    /// The default tenant, which every registry holds. For platform jobs (the takeover, the
    /// cluster digests, start-up and shutdown) and tests; a request handler takes a
    /// [`TenantCtx`] instead.
    pub fn default_tenant(&self) -> &Arc<TenantState> {
        &self.default
    }

    /// Every tenant with state in memory, the default first: for platform jobs that act on
    /// each (shutdown). The other tenants have none yet (see the type's docs).
    pub fn all(&self) -> Vec<Arc<TenantState>> {
        vec![Arc::clone(&self.default)]
    }

    /// The tenants other than the default, as loaded last: for the tenant routes and the
    /// cluster digests.
    pub fn others(&self) -> Arc<Tenants> {
        self.others.snapshot()
    }

    /// Whether a tenant other than the default is served now (loaded and enabled), read from
    /// the tenants in force at each call: what [`crate::tenancy::forget_unserved`] keeps. The
    /// rate tables and the DPoP replay cache ask it before they keep anything new for a tenant
    /// (`Limits::tables_of`, `Dpop::use_once`), under their own lock, so a request still in
    /// flight for a tenant just removed or disabled cannot make them again after the sweep.
    pub(crate) fn served_check(&self) -> ServedCheck {
        let others = Arc::clone(&self.others);
        Arc::new(move |name: &str| crate::tenancy::serves(&others.snapshot(), name))
    }

    /// The tenants registered now (every tenant the registry loaded, enabled or not), read
    /// from the tenants in force at each call: what the full rollback check judges besides
    /// the chains the database lists (`crate::rollback::FullCheck::follow_registry`).
    #[cfg(feature = "postgres")]
    pub(crate) fn registered_check(&self) -> crate::rollback::RegisteredNow {
        let others = Arc::clone(&self.others);
        Arc::new(move || crate::tenancy::registered(&others.snapshot()))
    }

    /// Whether this node knows a tenant as one not meant to be served, asked of the tenants in
    /// force at each call (`crate::rollback::FullCheck::resting_by`).
    #[cfg(feature = "postgres")]
    pub(crate) fn at_rest_check(&self) -> crate::rollback::RestingNow {
        let others = Arc::clone(&self.others);
        Arc::new(move |t| crate::tenancy::at_rest(&others.snapshot(), t.as_str()))
    }

    /// Put `tenants` in force in place of the others; returns what it replaces.
    pub(crate) fn replace_others(
        &self,
        changing: &crate::in_force::Changing<'_>,
        tenants: Tenants,
    ) -> Arc<Tenants> {
        let old = self.others.replace(changing, Arc::new(tenants));
        self.note_reload();
        old
    }

    /// Put back `tenants`, a snapshot [`others`](Self::others) gave (a failed takeover).
    pub(crate) fn put_back_others(
        &self,
        changing: &crate::in_force::Changing<'_>,
        tenants: Arc<Tenants>,
    ) {
        self.others.replace(changing, tenants);
        self.note_reload();
    }
}

/// Whether `engine` holds exactly `guard` (the same allocation), or neither has one.
pub(crate) fn same_guard(
    engine: &attenuo_policy::PolicyEngine,
    guard: &Option<Arc<attenuo_policy::Guard>>,
) -> bool {
    match (engine.guard(), guard) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// The tenant of a request: the only way a request handler reaches tenant state.
///
/// An axum extractor over the server's [`AppState`]. On a tenant route (`/t/{tenant}/...` and
/// the discovery paths with the tenant after `/.well-known/...`, plan PR 8) it is the tenant
/// the route's dispatcher resolved from the path and put in the request
/// (`crate::tenancy::routes`); everywhere else it is the default tenant. A request whose path
/// names a tenant but that did not come through the dispatcher is refused with
/// `404 tenant_unknown`, never served as the default tenant.
#[derive(Clone)]
pub struct TenantCtx(Arc<TenantState>);

/// The tenant the dispatcher of the tenant routes resolved, in the request's extensions.
#[derive(Clone)]
pub(crate) struct RoutedTenant(pub(crate) Arc<TenantState>);

impl RoutedTenant {
    /// The tenant of a request for a scope check: the tenant the dispatcher put in `ext`, with
    /// `true` (the path had a tenant prefix), or the default tenant with `false`.
    pub(crate) fn of_request(ext: &axum::http::Extensions) -> (TenantId, bool) {
        match ext.get::<Self>() {
            Some(t) => (t.0.id().clone(), true),
            None => (TenantId::default_tenant(), false),
        }
    }
}

impl TenantCtx {
    /// The context of `tenant`, for platform code that calls a handler itself (the takeover).
    pub(crate) fn of(tenant: Arc<TenantState>) -> Self {
        Self(tenant)
    }

    /// The tenant's state, shared: for a task that outlives the borrow.
    pub fn state(&self) -> &Arc<TenantState> {
        &self.0
    }

    /// [`AppState::blocking`] with this tenant: `f` gets the server's state and the tenant's,
    /// so that its store calls go through the tenant's handles ([`TenantState::stores`]).
    pub async fn blocking<R, F>(&self, state: &Arc<AppState>, f: F) -> R
    where
        F: FnOnce(&AppState, &TenantState) -> R + Send + 'static,
        R: Send + 'static,
    {
        let tenant = Arc::clone(&self.0);
        state.blocking(move |s| f(s, &tenant)).await
    }
}

impl std::ops::Deref for TenantCtx {
    type Target = TenantState;

    fn deref(&self) -> &TenantState {
        &self.0
    }
}

impl FromRequestParts<Arc<AppState>> for TenantCtx {
    type Rejection = crate::error::ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        if let Some(RoutedTenant(tenant)) = parts.extensions.get::<RoutedTenant>() {
            return Ok(Self(Arc::clone(tenant)));
        }
        let path = parts
            .extensions
            .get::<axum::extract::OriginalUri>()
            .map_or_else(|| parts.uri.path(), |u| u.0.path());
        if crate::tenancy::routes::names_a_tenant(path) {
            return Err(crate::tenancy::routes::tenant_unknown());
        }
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
        "connect/mod.rs",
        "connect/signed_in.rs",
        "connect/deletion.rs",
        "connect/disconnect.rs",
        "connect/flow.rs",
        "connect/records.rs",
    ];

    /// Modules that serve or call handlers but are platform code, and so may reach the
    /// registry: the router and shutdown, the takeover (which calls the reload handlers with
    /// the default tenant's context), the cluster digests and `GET /admin/cluster` (a platform
    /// route), the state itself, this module, the platform routes of the tenant registry
    /// (`GET /admin/tenants`, `POST /admin/tenants/reload`, the guard reload and a tenant's
    /// policy reload), and console sign-in, whose sessions are platform rows
    /// (`POST /admin/console/sessions/revoke`, a platform route).
    const PLATFORM_MODULES: &[&str] = &[
        "lib.rs",
        "console_oidc/mod.rs",
        "takeover.rs",
        "join_settings.rs",
        "cluster_status.rs",
        // What every chain owes the checkpoint sink: the platform's sink, on its own timer.
        "sink/owed.rs",
        "state.rs",
        "tenant.rs",
        "tenancy/admin.rs",
        "tenancy/key_reload.rs",
        // The platform chain's keys reload (`POST /admin/platform/keys/reload`), a platform
        // route: it reads the platform chain's keys and puts new ones on it, in the store.
        "tenancy/platform_keys.rs",
        // The store's tenancy rules at a start and at a takeover, and the platform key.
        "tenancy/platform.rs",
        // The platform guard's reload (plan PR 9), a platform route (`POST /admin/guard/reload`),
        // and a tenant's policy reload, which names the tenant it changes in the registry: the
        // tenant's own route (`POST /t/{tenant}/admin/policies/reload`, plan PR 10) gives it the
        // name of its `TenantCtx`.
        "tenancy/guard.rs",
        "tenancy/policy_reload.rs",
        // A platform admin's access to a tenant (plan PR 10): a platform route
        // (`POST /admin/tenants/{tenant}/access`) that resolves the tenant it names in the
        // registry and writes its record in that tenant's chain. The tenants' admin routes
        // (`/t/{tenant}/admin/...`): the outer templates of the dispatch, like
        // `tenancy/routes.rs`; the handlers they call are in `routes/`, and a tenant's own
        // policy and keys reloads take the tenant from their `TenantCtx`.
        "tenancy/access.rs",
        "tenancy/admin_routes.rs",
        // The name guard (ADR-0039 section 12): the platform's table of tenant names, read
        // and written at a start and at a tenants reload, and a name's retire, a platform
        // route (`POST /admin/tenants/{tenant}/retire`) for a tenant that is disabled or has
        // no directory, so has no `TenantState`.
        "tenancy/names.rs",
        // The last checkpoints of the tenants that a tenants reload takes out: the reload, a
        // platform route, calls it for tenants whose routes are gone, never for the tenant of a
        // request.
        "tenancy/last_checkpoints.rs",
        // The imports of the store: the last step of a takeover takes the keys of a tenant whose
        // import does not agree with its marker out of the keyring. No handler calls it for the
        // tenant of a request.
        "tenancy/imports.rs",
        // The dispatcher of the tenant routes (plan PR 8): it resolves the tenant a path names
        // in the registry, builds its state (`tenancy/runtime.rs`) and puts it in the request,
        // which the `TenantCtx` extractor then reads. The handlers it calls are in `routes/`.
        "tenancy/routes.rs",
        "tenancy/runtime.rs",
        // A tenant's readiness: `GET /admin/tenants` (a platform route) reads it for each
        // served tenant from the registry, and the tenant's own route
        // (`GET /t/{tenant}/admin/readyz`) reads it for the name of its `TenantCtx` only.
        "tenancy/readiness.rs",
        // The identity provider's listener (ADR-0045): the accounts of the console, which are
        // the platform's, as its sessions are. Its routes and the platform routes
        // `GET /admin/console/accounts` and `GET /admin/console/groups` name no tenant.
        "scim/mod.rs",
        "scim/limits.rs",
        "scim/users.rs",
        "scim/accounts.rs",
        "scim/groups.rs",
        "scim/group_calls.rs",
        "scim/admin.rs",
        // Tests only: its one handler probes the `TenantCtx` extractor off the dispatch.
        "tenancy/routes_tests.rs",
    ];

    /// What a handler module must not name: the registry, its default entry, the
    /// constructor of a context that the extractor did not make, or a tenant's rate tables by
    /// any id but its context's (the `Limits` methods a handler calls take `tenant.id()`).
    const REGISTRY_WAYS: &[&str] = &[
        ".tenants()",
        "default_tenant",
        "TenantRegistry",
        "TenantCtx::of",
        "tenant::Tenants",
        "tables_of(",
    ];

    /// The `use` statements of `code` that give an item of this crate another name (`as`,
    /// other than `as _`): a renamed item would not read as any of the names above.
    fn crate_renames(code: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (at, _) in code.match_indices("use ") {
            let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
            let lead = code[line_start..at].trim();
            if !(lead.is_empty() || lead == "pub" || lead.starts_with("pub(")) {
                continue;
            }
            let Some(len) = code[at..].find(';') else {
                continue;
            };
            let stmt = &code[at..at + len];
            let ours = [
                "crate::",
                "super::",
                "self::",
                "crate::{",
                "use crate",
                "use super",
            ]
            .iter()
            .any(|w| stmt.contains(w));
            let renames = stmt
                .split(" as ")
                .skip(1)
                .any(|rest| !rest.trim_start().starts_with('_'));
            if ours && renames {
                out.push(stmt.to_owned());
            }
        }
        out
    }

    /// What a handler module must not name either: the unscoped stores of [`AppState`], or a
    /// scoped handle made by hand (which could bind another tenant). A handler reaches the
    /// stores through its tenant's [`super::TenantStores`] only (ADR-0039 section 7).
    const UNSCOPED_WAYS: &[&str] = &[
        "unscoped_audit",
        "unscoped_leases",
        "unscoped_recorded",
        "TenantScoped::new",
        "TenantStores::new",
        "stores_of",
    ];

    /// The only modules whose code (tests apart) may name the unscoped stores: the platform
    /// jobs (the maintenance passes, the checkpoint timer and shutdown in `lib.rs`, the
    /// automatic prune, the takeover), the state that builds them and this module. Narrower
    /// than [`PLATFORM_MODULES`]: the cluster status writes its records through the default
    /// tenant's handle, and a helper module a handler calls cannot be listed here unseen.
    const UNSCOPED_MODULES: &[&str] = &[
        "lib.rs",
        "auto_prune.rs",
        "takeover.rs",
        // The console's sessions are the platform's: which account a sign-in belongs to, told to
        // the store at a start and at a takeover, never for a request.
        "join_settings.rs",
        // The accounts of the console, as the identity provider changes them: platform rows too.
        "scim/accounts.rs",
        // The job that reads what each chain owes the checkpoint sink, never for a request.
        "sink/owed.rs",
        "state.rs",
        "tenant.rs",
        // A tenant's keys reload (plan PR 7): platform code that binds the tenant it names to
        // its own handles (`stores_of`), for a tenant that has no `TenantState` yet.
        "tenancy/key_reload.rs",
        // The store's tenancy rules at a start and at a takeover: platform code that reads the
        // store's tenancy state and writes the platform chain, never for a request. One
        // function only reads that state for a node's cluster report (`marked_in_force`), also
        // behind `GET /admin/cluster`, a platform route.
        "tenancy/platform.rs",
        // The platform chain's keys reload (`POST /admin/platform/keys/reload`), a platform
        // route: it reads the keys the platform chain holds and installs new ones in the store.
        "tenancy/platform_keys.rs",
        // The name guard: the table of tenant names is the platform's (no tenant's handle
        // reads it), and what a retired name would take over is counted across a tenant that
        // is not served. Its route is a platform admin's, for a tenant with no `TenantState`.
        "tenancy/names.rs",
        // The tenants reload (`POST /admin/tenants/reload`), a platform route: it reads the
        // store's import markers and writes a tenant's import records, before the tenant has
        // keys or a `TenantState`.
        "tenancy/admin.rs",
        // The last checkpoints of the tenants a tenants reload takes out: asked of the store for
        // chains whose tenants are not served any more, so have no `TenantState`.
        "tenancy/last_checkpoints.rs",
        // The imports of the store: read and finished by a start, a takeover and the reloads,
        // for tenants that have no keys yet.
        "tenancy/imports.rs",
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
            let found = handler_findings(&code(rel));
            assert!(found.is_empty(), "{rel}: {found:?}");
        }
    }

    /// What the scan of a handler module finds in `code`: each registry or store way it names,
    /// and each item of this crate it renames.
    fn handler_findings(code: &str) -> Vec<String> {
        let mut found = Vec::new();
        for way in REGISTRY_WAYS {
            if code.contains(way) {
                found.push(format!(
                    "names `{way}`: a request handler reaches its tenant through the `TenantCtx` \
                     extractor only"
                ));
            }
        }
        for way in UNSCOPED_WAYS {
            if code.contains(way) {
                found.push(format!(
                    "names `{way}`: a request handler reaches the stores through its tenant's \
                     scoped handles (`TenantState::stores`) only"
                ));
            }
        }
        for stmt in crate_renames(code) {
            found.push(format!(
                "renames an item of this crate (`{stmt}`): a request handler names what it uses \
                 as it is, so the names above stay found"
            ));
        }
        found
    }

    /// The scan finds a handler that reaches another tenant's rate tables, or that hides a
    /// registry name behind a rename, and passes a handler that uses its context's id.
    #[test]
    fn the_handler_scan_sees_tables_and_renames() {
        for seen in [
            "let t = state.limits.tables_of(&id);",
            "use crate::tenant::TenantCtx as C;\nlet ctx = C::of(state, id);",
        ] {
            assert_eq!(handler_findings(seen).len(), 1, "{seen}");
        }
        let passed = "state.limits.admit_search(tenant.id(), &run)?;";
        assert!(handler_findings(passed).is_empty());
    }

    /// The rename check sees a renamed item of this crate, alone or in a group, and lets an
    /// item of another crate and `as _` pass.
    #[test]
    fn the_rename_check_sees_renamed_crate_items() {
        for seen in [
            "use crate::tenant::TenantRegistry as R;",
            "    use super::TenantCtx as C;",
            "pub(crate) use crate::{limits::Limits as L, state::AppState};",
            "use self::inner::thing as other;",
        ] {
            assert_eq!(crate_renames(seen).len(), 1, "{seen}");
        }
        for passed in [
            "use axum::extract::path::ErrorKind as K;",
            "use crate::tenant::TenantCtx;",
            "use std::io::Write as _;",
            "// a comment: use crate::x as y;",
        ] {
            assert!(crate_renames(passed).is_empty(), "{passed}");
        }
    }

    /// No module but the platform jobs names the unscoped stores, so a helper that a handler
    /// calls (and that is not a handler module itself) cannot hand them on either. The
    /// compiler is the first line: the stores are private fields of `AppState`, so every way
    /// to them names an `unscoped_*` accessor. Test code (`#[cfg(test)]` modules and the
    /// `*tests.rs` files) may use them to look at what a handler did.
    #[test]
    fn only_platform_jobs_name_the_unscoped_stores() {
        let mut all = Vec::new();
        rust_files(&src(), &mut all);
        let mut naming = Vec::new();
        for rel in all.iter().filter(|f| !f.ends_with("tests.rs")) {
            let code = code(rel);
            if UNSCOPED_WAYS[..3].iter().any(|w| code.contains(w)) {
                naming.push(rel.as_str());
            }
        }
        naming.sort_unstable();
        for rel in &naming {
            assert!(
                UNSCOPED_MODULES.contains(rel),
                "{rel} names the unscoped stores: only platform jobs may (UNSCOPED_MODULES); a \
                 request path takes its tenant's handles from `TenantState::stores`"
            );
        }
        // The check sees what it must: the platform jobs do name them.
        for rel in ["lib.rs", "auto_prune.rs", "takeover.rs"] {
            assert!(naming.contains(&rel), "{naming:?}");
        }
        // And every listed module is platform code.
        for rel in UNSCOPED_MODULES {
            assert!(
                PLATFORM_MODULES.contains(rel) || ["auto_prune.rs"].contains(rel),
                "{rel}"
            );
            assert!(!handler_modules().iter().any(|h| h == rel), "{rel}");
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
