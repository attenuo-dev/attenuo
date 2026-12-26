//! Building the shared state from a [`Config`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use attenuo_audit::{AuditLog, AuditStore, ServerStore, SqliteAudit, SqliteLeaseStore};
use attenuo_core::TenantId;
use attenuo_policy::{PolicyEngine, PolicyEngineBuilder};
use attenuo_token::IssuerConfig;
use sha2::Digest;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::actor::ActorTrustRegistry;
use crate::authz::Pipeline;
use crate::clientauth::{ClientRules, SharedClients};
use crate::config::{ActorAuth, Config};
use crate::encryption::of_server::EncryptionStart;
use crate::external_signer::limiter::Limiter;
use crate::idp::IdpRegistry;
use crate::issuer_keys::{IssuerKeys, SharedKeys};
use crate::metrics::Metrics;
use crate::tenant::{TenantParts, TenantRegistry, TenantState, TenantStores};

/// What the whole server shares: the platform (listeners and TLS, the store, the leadership,
/// metrics, the DPoP nonce key and subject digests, limits, the operators) and the tenant
/// registry. What each tenant holds is in [`TenantState`]; a request handler reaches it
/// through [`crate::tenant::TenantCtx`] (ADR-0039, PR 1 of the multi-tenancy plan).
pub struct AppState {
    /// The tenants, each with its keys, policy, clients, IdPs and the rest
    /// ([`crate::tenant`]). Private: platform code reads it through [`AppState::tenants`].
    tenants: TenantRegistry,
    /// `[tenancy]` with tenancy on ([`crate::tenancy`]); `None` without it. The tenant routes
    /// are mounted only when it is set.
    tenancy: Option<Arc<crate::tenancy::Tenancy>>,
    /// With tenancy on, the store's key for what is shown of the tenants' files
    /// ([`crate::tenancy::digests`]).
    tenant_file_key: Option<attenuo_audit::TenantFileKey>,
    /// The store's tenancy rules a takeover runs again (`crate::tenancy::platform`): set at
    /// every start, with tenancy on or off (`StoreRules::tenancy_on` says which). `None` only
    /// in the start the library's own tests hold a server without tenancy against.
    store_rules: Option<crate::tenancy::platform::StoreRules>,
    /// The server's part in `[encryption]`, whose rules a takeover runs again too.
    encryption: crate::encryption::of_server::OfServer,
    /// The platform chain as this node holds it: its key once installed and whether the store
    /// is enabled for tenancy (`crate::tenancy::platform::PlatformChain`). Empty, and never
    /// set, without tenancy.
    platform: Arc<crate::tenancy::platform::PlatformChain>,
    /// The `kid` of the key the server started with: the DPoP nonces and the subject digests
    /// stay keyed by it until a restart ([`crate::issuer_keys`]).
    pub startup_kid: String,
    /// What is keyed by the startup key and does not follow a key reload: `[token]
    /// dpop_nonce` and the subject digests, each when it is on.
    pub startup_key_uses: Vec<&'static str>,
    /// The hash-chained audit log, unscoped. Private: platform jobs read it through
    /// [`AppState::unscoped_audit`]; a request handler takes its tenant's scoped handle
    /// ([`TenantStores::audit`]).
    audit: Arc<dyn AuditStore>,
    /// `[audit] checkpoint_interval_seconds`; zero means no timer.
    pub checkpoint_interval: std::time::Duration,
    /// `[audit] append_timeout_seconds`: how long an append waits in the writer's queue, and
    /// how long an admin revocation whose record is pending waits for it to be chained.
    pub append_timeout: std::time::Duration,
    /// `[audit] append_queue_max`: the whole the tenants' shares of the audit writer are taken
    /// from.
    pub(crate) append_queue_max: usize,
    /// Held by each change of the tenants' shares ([`AppState::serve_tenant_shares`]), so
    /// that two changes never interleave and the last one applies the tenants in force last.
    /// It holds whether each pool's shares were over its tenants' total at the last change
    /// (by `metrics::SHARE_POOLS` index), so a change of that is logged once.
    pub(crate) shares_lock: std::sync::Mutex<[bool; 4]>,
    /// The limit on how often the key service (`[issuer.vault]`, `[issuer.gcp_kms]` or
    /// `[issuer.pkcs11]`) is asked for signatures (`max_signatures_per_second`), for every signer
    /// of this server: the default tenant's, the platform chain's and each tenant's hold shares
    /// of it. Made at the start and kept, so no reload fills it again; a keys reload changes its
    /// rate, and each change of the keys in force says who signs through it
    /// ([`AppState::signers_changed`]).
    pub(crate) signature_limiter: Arc<Limiter>,
    /// The lease registry, unscoped. It shares the audit log's SQLite file unless that is
    /// `:memory:`. Private: platform jobs read it through [`AppState::unscoped_leases`]; a
    /// request handler takes its tenant's scoped handle ([`TenantStores::leases`]).
    leases: Arc<dyn ServerStore>,
    /// Change units over [`leases`](Self::leases) and [`audit`](Self::audit): a change and
    /// its audit records commit together on Postgres, and one after the other on SQLite
    /// (plan PR 7b-2c). Unscoped and private, as those two: [`AppState::unscoped_recorded`].
    recorded: Arc<dyn attenuo_audit::RecordedChangesIn>,
    /// `[leases] session_retention_seconds`; `None` when session bindings are never pruned.
    pub session_retention: Option<Duration>,
    /// `[leases] retention_seconds`; `None` when lease trees are never pruned.
    pub lease_retention: Option<Duration>,
    /// `[leases] run_state_retention_seconds`; `None` when run-limit counters, the charge log
    /// and approvals are never pruned.
    pub run_state_retention: Option<Duration>,
    /// `[leases] user_window_retention_seconds`; `None` when per-user windows are never
    /// pruned.
    pub user_window_retention: Option<Duration>,
    /// `[leases] maintenance_*`: how often the maintenance task runs, the rows of one
    /// pruning pass and the most passes of each kind per run.
    pub lease_maintenance: crate::config::LeaseMaintenance,
    /// The admin credentials in force (`[admin] token` and `[[admin.operators]]`, by digest);
    /// none answers every admin call 403 `admin_disabled`. `POST /admin/operators/reload`
    /// swaps the operators in whole.
    pub admin_credentials: crate::operators::SharedAdminCredentials,
    /// The live grants of `POST /admin/tenants/{tenant}/access` (ADR-0039 section 4): a
    /// platform admin's hour as a tenant's admin. In this node's memory only.
    pub admin_access: crate::operators::AccessGrants,
    /// Held by `POST /admin/operators/reload` from reading the file to the swap, so two
    /// reloads cannot cross. Taken owned, as `policy_reload`.
    pub operators_reload: Arc<tokio::sync::Mutex<()>>,
    /// The reads the reloads make under their locks, each with a time limit.
    pub(crate) reload_reads: crate::reload_reads::ReloadReads,
    /// The config file the server was started with ([`Config::source_path`]), which
    /// `POST /admin/operators/reload` and `POST /admin/agents/reload` re-read; `None` when the
    /// config was not read from a file.
    pub config_path: Option<PathBuf>,
    /// A digest of each section of the config in force but the reloadable lists, which
    /// `POST /admin/agents/reload` compares the file with to say what needs a restart.
    pub(crate) config_sections: crate::config::SectionDigests,
    /// The digest of the settings in force that only a start reads
    /// ([`crate::config::start_digest`]): the `config` digest of the cluster report.
    pub(crate) config_digest: String,
    /// `[dev] allow_root_mint`.
    pub dev_allow_root_mint: bool,
    /// `[token] require_actor_auth`.
    pub require_actor_auth: bool,
    /// `[token] actor_auth`.
    pub actor_auth: ActorAuth,
    /// `[token] tls_client_certificate_bound_access_tokens`: bind tokens issued to agents that
    /// authenticated with a TLS client certificate to it (`crate::cert_binding`).
    pub cert_bound_tokens: bool,
    /// `[authzen] allow_unsigned_chain`.
    pub authzen_allow_unsigned_chain: bool,
    /// `[authzen] max_batch`.
    pub authzen_max_batch: usize,
    /// `[authzen] diagnostics`.
    pub authzen_diagnostics: crate::config::AuthzenDiagnostics,
    /// `[server] public_url`.
    pub public_url: Option<String>,
    /// The server's metrics, served on the `[metrics]` listener.
    pub metrics: Arc<Metrics>,
    /// One-time use of IdP credentials and of (parent token, actor) exchanges.
    pub replay: crate::replay::ReplayCache,
    /// Sender-constrained tokens: `[token] dpop*` and the proof replay cache (SR-24).
    pub dpop: Arc<crate::dpop::Dpop>,
    /// `[audit.sink]`: ships every checkpoint off the host (SR-21); `None` when unset.
    pub checkpoint_sink: Option<crate::sink::CheckpointSink>,
    /// `[audit.sink] fail_readiness`.
    pub sink_fails_readiness: bool,
    /// `[audit] checkpoint_every`, as the audit store was opened with it: the interval of
    /// count checkpoints (0 turns them off), which `GET /admin/audit/verify` reports.
    pub checkpoint_every: u64,
    /// `[audit.retention]`: whether the admin may prune the log, the age floor and the rows
    /// of one delete batch (ADR-0015).
    pub retention: crate::config::RetentionSection,
    /// The last run of the automatic prune (`[audit.retention] prune = "auto"`), for
    /// `GET /admin/audit/prune/plan`.
    pub auto_prune: crate::auto_prune::AutoPruneStatus,
    /// The time of every request check (token, lease and approval expiry, the embedded
    /// proxy's session TTL and record windows): the system clock, except in tests that step
    /// past a TTL with a [`attenuo_core::ManualClock`] ([`crate::build_with_clock`]).
    pub clock: Arc<dyn attenuo_core::Clock>,
    /// `[telemetry]`: the trace hook of the exported spans; `None` when export is off
    /// ([`crate::telemetry`]).
    pub trace: Option<Arc<crate::telemetry::ServerTrace>>,
    /// `[limits]`: the in-flight cap, the deadlines and the rate limits ([`crate::limits`]).
    pub(crate) limits: Arc<crate::limits::Limits>,
    /// Each tenant's share of `[proxy] max_sessions` ([`crate::session_shares`]). Used only
    /// with tenancy on.
    pub(crate) session_shares: Arc<crate::session_shares::SessionShares>,
    /// `[server.tls]`: the TLS configuration of the main listener, read at startup and swapped
    /// by `POST /admin/tls/reload` ([`crate::tls`]); `None` for plain HTTP. [`crate::run`]
    /// serves `[server] listen` with it.
    pub(crate) main_tls: Option<Arc<crate::tls::ServerTls>>,
    /// `[admin_ui.tls]` of an enabled console: the TLS configuration of the console listener,
    /// read at startup and swapped by `POST /admin/tls/reload` together with
    /// [`main_tls`](Self::main_tls); `None` for plain HTTP.
    pub(crate) console_tls: Option<Arc<crate::tls::ServerTls>>,
    /// `[admin_ui.scim.tls]`: the TLS configuration of the identity provider's listener
    /// ([`crate::scim`]), read at startup and swapped as [`console_tls`](Self::console_tls);
    /// `None` for plain HTTP and without the section.
    pub(crate) scim_tls: Option<Arc<crate::tls::ServerTls>>,
    /// The calls of the identity provider: their limits ([`crate::scim`]); `None` without
    /// `[admin_ui.scim]`.
    pub(crate) scim_limits: Option<Arc<crate::scim::limits::ScimLimits>>,
    /// `[server.forwarded_client_cert]`, checked at startup ([`crate::forwarded`]); `None`
    /// when the section is absent. [`crate::run`] serves its listener, and every router
    /// refuses the `Client-Cert` headers anywhere else.
    pub(crate) forwarded: Option<crate::forwarded::Settings>,
    /// Whether this node leads ([`crate::cluster`]): the only node, for good, on SQLite; the
    /// holder of the leader lease, or a standby, on Postgres. Every router's self-fence, the
    /// background jobs, the stream re-check and the probes read it.
    pub leadership: Arc<crate::cluster::Leadership>,
    /// The admission of the server's own threads in the terms this node serves (Postgres), or
    /// `None` for the only node: what the platform's notifiers and export sinks start with,
    /// and the tenants' too (`tenancy::workers`).
    pub(crate) worker_gate: Option<crate::cluster::Workers>,
    /// `[admin_ui.oidc]`: console sign-in, with its sign-ins and sessions in the store
    /// ([`crate::console_oidc`]); `None` when the section is absent.
    pub(crate) console_oidc: Option<Arc<crate::console_oidc::ConsoleOidc>>,
    /// The delegated keys of the default tenant's tokens (`crate::delegated_keys`): the ones
    /// that sign them, or, while the issuer key signs them, which is always so on a real start,
    /// those that did before and are in force still.
    delegated_keys: crate::delegated_keys::Keeper,
    /// The thread that keeps the DPoP liveness marker ahead of the clock; `None` for
    /// `:memory:`. Its drop runs before the single-writer fence below is released: it closes
    /// the marker, so no `Dpop` still held elsewhere (a router, a request) can move the
    /// marker or accept a proof after that, and then joins the thread, so no write is under
    /// way once the next server may open the file.
    dpop_heartbeat: Option<crate::dpop::LivenessHeartbeat>,
    /// The single-writer fence and what [`AppState::released`] waits for, shared with the
    /// SQLite stores of a file ([`StoreRelease`]). Declared last.
    release: Arc<StoreRelease>,
}

/// What a server's SQLite stores on a file keep until the last of them is closed, and the
/// state with them: the single-writer fence on `<sqlite_path>.lock` (the OS releases it when
/// the process exits), then the sender [`AppState::released`] waits for. The stores are held
/// by more than the state (each tenant's pipeline, a router's copies of them, a request), and
/// whichever drops last runs the store's close (its threads joined, its connections closed,
/// the last close's WAL checkpoint): until then the file is still written, so neither the
/// fence nor `released` may go before it. For `:memory:` and Postgres there is no fence,
/// and only the state holds this.
struct StoreRelease {
    /// `None` for `:memory:` and Postgres.
    fence: Option<attenuo_audit::WriterFence>,
    /// Never sent on: dropped after the fence.
    released: tokio::sync::watch::Sender<()>,
}

impl StoreRelease {
    fn new(fence: Option<attenuo_audit::WriterFence>) -> Arc<Self> {
        Arc::new(Self {
            fence,
            released: tokio::sync::watch::Sender::new(()),
        })
    }
}

/// Refuse delegated token keys where they are not built yet.
fn refuse_with_delegated_keys(config: &Config) -> anyhow::Result<()> {
    if config.tenancy.as_ref().is_some_and(|t| t.enabled) {
        anyhow::bail!("token_signing = \"delegated\" cannot be used with [tenancy] enabled yet");
    }
    Ok(())
}

/// One predicate for "tenancy is on": the routes' scope gate keys on
/// [`AppState::tenancy`], the platform records' chain on the store's rules
/// ([`AppState::platform_records_required`]). A state that turns tenancy on must run the
/// store's rules with tenancy on, so the two never differ: a platform record is never written
/// to the default chain on a node whose routes are scoped.
///
/// # Errors
///
/// The store's rules run with tenancy off, or not at all.
pub(crate) fn same_tenancy_predicate(
    rules: Option<&crate::tenancy::platform::StoreRules>,
) -> anyhow::Result<()> {
    match rules {
        Some(r) if r.tenancy_on => Ok(()),
        _ => anyhow::bail!(
            "tenancy is being turned on over a store whose tenancy rules run with tenancy off \
             or not at all"
        ),
    }
}

/// How a start takes `[tenancy]` and the store's tenancy rules. Every path a config reaches is
/// [`TenancyStart::Shipped`]; the others exist in the tests only.
#[derive(Clone)]
enum TenancyStart {
    /// A server's start: tenancy is on when the config's `[tenancy]` says `enabled = true`,
    /// and the store's rules run either way.
    Shipped,
    /// Tests: [`TenancyStart::Shipped`], with this resolver for the names of the tenants'
    /// egress rule.
    #[cfg(any(test, feature = "testing"))]
    WithResolver(Arc<dyn reqwest::dns::Resolve>),
    /// Tests: [`TenancyStart::Shipped`] without the store's rules: what a server without
    /// tenancy is held against, to show that the rules change nothing for it.
    #[cfg(test)]
    WithoutStoreRules,
}

impl TenancyStart {
    /// The store's tenancy rules run.
    fn runs_store_rules(&self) -> bool {
        match self {
            #[cfg(test)]
            Self::WithoutStoreRules => false,
            _ => true,
        }
    }

    /// The tenancy of `config`, with the resolver of a test's start.
    fn tenancy_of(&self, config: &Config) -> anyhow::Result<Option<crate::tenancy::Tenancy>> {
        let tenancy = crate::tenancy::Tenancy::from_config(config)?;
        Ok(match self {
            #[cfg(any(test, feature = "testing"))]
            Self::WithResolver(resolver) => {
                tenancy.map(|t| t.with_resolver_for_tests(Arc::clone(resolver)))
            }
            _ => tenancy,
        })
    }
}

/// What only the tests' constructors turn on at a start ([`AppState::start`]).
#[derive(Clone)]
struct Seams {
    /// How the start takes `[tenancy]`.
    tenancy: TenancyStart,
    /// How the start takes `[encryption]`.
    encryption: EncryptionStart,
    /// Sign the default tenant's tokens with delegated keys of these times. Only the
    /// constructors for tests set it.
    delegated: Option<crate::config::DelegatedKeyTimes>,
}

impl From<TenancyStart> for Seams {
    fn from(tenancy: TenancyStart) -> Self {
        Self {
            tenancy,
            encryption: EncryptionStart::Shipped,
            delegated: None,
        }
    }
}

impl AppState {
    /// Load keys, policies and storage as the config says.
    ///
    /// # Errors
    ///
    /// When a check of the config fails (server names, upstream credentials and their
    /// secrets, public URL, `[oauth_discovery]`, admin token, listeners, `[authzen]`,
    /// `[proxy]`, `[limits]`, `[token] dpop`, `[approvals]`, `[leases]`), when the issuer's keys
    /// cannot be loaded, when the policies do not parse or validate, when the audit log or lease
    /// store cannot be opened, or when the IdP, agent, PEP or actor-trust entries are invalid.
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        Self::from_config_with_clock(config, attenuo_core::clock::system_clock())
    }

    /// [`AppState::from_config`], reading the time from `clock`: the request checks and the
    /// approval notifier's expiry watcher ([`crate::build_with_clock`]).
    pub(crate) fn from_config_with_clock(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
    ) -> anyhow::Result<Self> {
        Self::from_config_on_configured_store(config, clock, TenancyStart::Shipped.into())
    }

    /// The start on the store `[store]` names, with every check a real start makes.
    fn from_config_on_configured_store(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        seams: Seams,
    ) -> anyhow::Result<Self> {
        config.store.check(&config.audit)?;
        if config.store.is_postgres() {
            return Self::from_config_on_configured_postgres(config, clock, seams);
        }
        Self::start(config, clock, Storage::Sqlite(None), seams)
    }

    /// `[store] backend = "postgres"`: the store and the leader lease from `[store]`, with
    /// every start-up check of plan PR 11 (the login's privileges, a pooler, the clock gap)
    /// on top of those of [`AppState::from_config_on_postgres`].
    #[cfg(feature = "postgres")]
    fn from_config_on_configured_postgres(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        seams: Seams,
    ) -> anyhow::Result<Self> {
        let store = &config.store;
        tracing::warn!(
            schema = %store.schema,
            node = %store.node_name(),
            "[store] backend = \"postgres\" is experimental (ADR-0037): one leading node with \
             hot standbys; its reviews are not finished and its limits are listed in the high \
             availability guide"
        );
        let postgres = store.postgres_config()?;
        check_postgres_seam(config, &postgres)?;
        let wiring = StartChecks {
            prune: store.prune_config()?,
            start_skew_bound: store.start_skew_bound(),
            accept_cluster_digests: store.accept_cluster_digests.clone(),
        };
        if store.pod_label {
            // Checked here, so a pod without the variables does not start; the labeller
            // itself runs beside the listeners (`crate::run`).
            crate::pod_label::Target::from_env(|v| std::env::var(v).ok())?;
        }
        Self::start(
            config,
            clock,
            Storage::Postgres {
                config: Box::new(postgres),
                leader: store.leader_config(),
                checks: Some(Box::new(wiring)),
            },
            seams,
        )
    }

    /// `[store] backend = "postgres"` in a build without the store: refused.
    #[cfg(not(feature = "postgres"))]
    fn from_config_on_configured_postgres(
        _config: &Config,
        _clock: Arc<dyn attenuo_core::Clock>,
        _seams: Seams,
    ) -> anyhow::Result<Self> {
        anyhow::bail!(
            "[store] backend = \"postgres\" needs a server built with the `postgres` feature \
             (the release binaries and image have it; `cargo install` and `cargo build` need \
             `--features postgres`)"
        )
    }

    /// Tests: [`AppState::from_config`] on SQLite (or memory) with `leadership` in place of the
    /// only node's, so a test can make the server a standby without a second database. It
    /// changes only what the server's own rules read ([`crate::cluster`]); the stores fence
    /// nothing on SQLite.
    ///
    /// # Errors
    ///
    /// As [`AppState::from_config`].
    #[doc(hidden)]
    pub fn from_config_with_leadership(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        leadership: crate::cluster::Leadership,
    ) -> anyhow::Result<Self> {
        Self::from_config_with(config, clock, Storage::Sqlite(Some(Box::new(leadership))))
    }

    /// [`AppState::from_config`] on the experimental Postgres store (ADR-0037), with a leader
    /// lease of `leader`: the node takes the lease if it ran out, or waits as a standby, and
    /// a thread ticks it ([`crate::cluster`]). Not reachable from the config until plan PR 11;
    /// the tests use it.
    ///
    /// `postgres.replication` must be set, and a file `[audit.sink]` is refused (each node
    /// would write its own file, and it cannot be read back). A rollback reference is required
    /// (an S3 sink, or a webhook sink with `reference_url`) unless
    /// `postgres.rollback_reference` is `none_attested`, and always with `async_accepted`
    /// (ADR-0037 section 7). The full rollback check runs before the lease is first ticked:
    /// a database behind the sink's newest checkpoint refuses the start. The server's own
    /// threads act only while the node serves, and rebuild what they owe at each new term
    /// (`crate::cluster::Workers`).
    ///
    /// # Errors
    ///
    /// As [`AppState::from_config`]; a config this build refuses on Postgres; a schema that is
    /// not current; a lease that cannot be ticked once.
    #[cfg(feature = "postgres")]
    pub fn from_config_on_postgres(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        postgres: &attenuo_audit::PostgresConfig,
        leader: attenuo_audit::LeaderConfig,
    ) -> anyhow::Result<Self> {
        check_postgres_seam(config, postgres)?;
        Self::from_config_with(
            config,
            clock,
            Storage::Postgres {
                config: Box::new(postgres.clone()),
                leader,
                checks: None,
            },
        )
    }

    fn from_config_with(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        storage: Storage,
    ) -> anyhow::Result<Self> {
        Self::start(config, clock, storage, TenancyStart::Shipped.into())
    }

    /// Tests: a server with `[encryption]` in its config, which is accepted here as a release
    /// that turns sealing on will accept it: the one difference from a real start is that the
    /// refusal of the section is skipped, and what `keys` brings of the test's own. With
    /// `delegated` the default tenant's tokens are signed by delegated keys of these times, as
    /// with [`AppState::from_config_with_delegated_keys_for_tests`].
    ///
    /// # Errors
    ///
    /// As [`AppState::from_config`].
    #[cfg(test)]
    pub(crate) fn from_config_accepting_encryption_for_tests(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        storage: Storage,
        keys: crate::encryption::of_server::TestKeys,
        delegated: Option<crate::config::DelegatedKeyTimes>,
    ) -> anyhow::Result<Self> {
        let seams = Seams {
            tenancy: TenancyStart::Shipped,
            encryption: EncryptionStart::Accepted(keys),
            delegated,
        };
        Self::start(config, clock, storage, seams)
    }

    /// Tests: [`AppState::from_config`] with every check of a real start on the store `[store]`
    /// names, and none of the store's tenancy rules: what a server without tenancy is held
    /// against.
    #[cfg(test)]
    pub(crate) fn from_config_without_store_rules_for_tests(
        config: &Config,
    ) -> anyhow::Result<Self> {
        Self::from_config_on_configured_store(
            config,
            attenuo_core::clock::system_clock(),
            TenancyStart::WithoutStoreRules.into(),
        )
    }

    /// Tests: [`AppState::from_config`] with the default tenant's tokens signed by delegated
    /// keys of these `times`, as a release that accepts `token_signing = "delegated"` will start
    /// it, on the store `[store]` names and with every check of a real start. The issuer key, in
    /// a file or held by the key service, certifies the keys. No setting reaches this.
    ///
    /// # Errors
    ///
    /// As [`AppState::from_config`]; a config with `[tenancy]` on, for which delegated keys are
    /// not built; a first key that cannot be made.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn from_config_with_delegated_keys_for_tests(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        times: crate::config::DelegatedKeyTimes,
    ) -> anyhow::Result<Self> {
        let seams = Seams {
            delegated: Some(times),
            ..TenancyStart::Shipped.into()
        };
        Self::from_config_on_configured_store(config, clock, seams)
    }

    /// Tests: [`AppState::from_config_with_delegated_keys_for_tests`] on the Postgres store and
    /// with the leader lease of [`AppState::from_config_on_postgres`]. No setting reaches this.
    ///
    /// # Errors
    ///
    /// As those two.
    #[cfg(all(feature = "postgres", any(test, feature = "testing")))]
    #[doc(hidden)]
    pub fn from_config_on_postgres_with_delegated_keys_for_tests(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        postgres: &attenuo_audit::PostgresConfig,
        leader: attenuo_audit::LeaderConfig,
        times: crate::config::DelegatedKeyTimes,
    ) -> anyhow::Result<Self> {
        check_postgres_seam(config, postgres)?;
        let storage = Storage::Postgres {
            config: Box::new(postgres.clone()),
            leader,
            checks: None,
        };
        let seams = Seams {
            delegated: Some(times),
            ..TenancyStart::Shipped.into()
        };
        Self::start(config, clock, storage, seams)
    }

    /// The start. `seams` are the defaults on every path a config reaches: only the tests'
    /// constructors above set them.
    fn start(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        storage: Storage,
        seams: Seams,
    ) -> anyhow::Result<Self> {
        // Before the first client is made, and for the whole process.
        config.outgoing_tls.apply()?;
        let tenancy = seams.tenancy;
        // The tenants' keys go on their chains here: one pass.
        let pass = attenuo_audit::KeyPass::default();
        let _pass = pass.enter();
        // `[encryption]` is refused until a later release turns sealing on (ADR-0040, plan
        // PR 7): it is built and tested, but no config reaches it.
        let place = storage.place(&config.audit.sqlite_path);
        let encryption = crate::encryption::of_server::OfServer::at_start(
            config,
            &seams.encryption,
            place,
            storage.database(&config.audit.sqlite_path),
            storage.node_name(),
        )?;
        // Who signs the tokens: refused here when the config asks for delegated keys, before
        // the key service is asked for anything.
        let delegated = match seams.delegated {
            Some(times) => Some(times),
            None => config.issuer.delegated_key_times()?,
        };
        if delegated.is_some() {
            refuse_with_delegated_keys(config)?;
        }
        config.check_server_names()?;
        config.check_ext_authz()?;
        config.check_upstream_credentials()?;
        // `[[token_brokers]]` and what goes with it (experimental, ADR-0046). The secrets are
        // read once, here, and those very ones are used.
        let broker_secrets = config.check_token_brokers()?;
        config.warn_of_user_credentials();
        // Read once, here, so a secret that cannot be used stops the server before anything
        // starts; no message names the value.
        let upstream_credentials =
            crate::upstream_credentials::resolve(config, |var| std::env::var_os(var))?;
        for warning in config.root_grant_warnings() {
            tracing::warn!("{warning}");
        }
        config.server.check_public_url()?;
        let oauth_discovery = crate::discovery::Discovery::from_config(config)?.map(Arc::new);
        let resource_indicators =
            crate::resources::ResourceIndicators::from_config(config, oauth_discovery.as_deref())?;
        // Read once, here: a file that cannot be used stops the server before anything starts.
        let main_tls = config
            .server
            .tls
            .as_ref()
            .map(|t| crate::tls::ServerTls::load(t, crate::tls::SERVER_TLS))
            .transpose()?
            .map(Arc::new);
        // `[admin_ui.tls]`, read here too when the console is on: a file that cannot be used
        // stops the server before anything starts, as for `[server.tls]`.
        config.admin_ui.check_tls()?;
        let console_tls = match &config.admin_ui.tls {
            Some(t) if config.admin_ui.enabled => Some(Arc::new(crate::tls::ServerTls::load(
                t,
                crate::tls::ADMIN_UI_TLS,
            )?)),
            _ => None,
        };
        config.admin.check_listen(config.server.listen)?;
        let forwarded = crate::forwarded::Settings::from_config(config)?;
        config
            .dev
            .check(config.admin.api_listen(config.server.listen))?;
        config.check_admin_token()?;
        config.check_admin_operators()?;
        let admin_credentials = crate::operators::AdminCredentials::from_config(&config.admin)?;
        // An entry that has expired is kept (its token is refused), so an old entry does not
        // stop the server; it is named in a warning.
        admin_credentials.warn_expired(clock.now_utc(), "at startup");
        // `[admin_ui.scim]` (ADR-0045).
        config.check_console_scim()?;
        // Its certificate too is read here: a file that cannot be used stops the server.
        let scim_tls = config
            .admin_ui
            .scim
            .as_ref()
            .and_then(|scim| scim.tls.as_ref())
            .map(|t| crate::tls::ServerTls::load(t, crate::tls::ADMIN_UI_SCIM_TLS))
            .transpose()?
            .map(Arc::new);
        config.metrics.check_listen()?;
        config.admin_ui.check_listen()?;
        if config.authzen.max_batch == 0 {
            anyhow::bail!("[authzen] max_batch must be at least 1");
        }
        config.proxy.stream_recheck()?;
        config.proxy.check_limits()?;
        config.proxy.record_window()?;
        config.proxy.upstream_timeouts()?;
        config.limits.check()?;
        config.audit.append_limits()?;
        config.check_retention()?;
        config.token.check_dpop()?;
        config.token.check_client_assertion()?;
        config
            .token
            .check_certificate_binding(config.server.takes_client_certificates())?;
        config.approvals.check()?;
        if let Some(n) = &config.leases.notify {
            n.validate()?;
            if let Some(a) = &config.approvals.notify {
                if let Some(warning) = crate::config::shared_notify_secret(a, n) {
                    tracing::warn!("{warning}");
                }
            }
        }
        let lease_maintenance = config.leases.maintenance()?;
        let user_window_retention = config.leases.user_window_retention()?;
        // Before the issuer: an external signer counts its requests on it.
        let metrics = Metrics::new();
        encryption.show_in(&metrics);
        // The one limit on how often a key service is asked for signatures, for every signer
        // this server makes until it ends.
        let signature_limiter = Limiter::of(
            crate::external_signer::ExternalKey::of(&config.issuer)
                .and_then(|key| key.max_signatures_per_second()),
        );
        let mut issuer = crate::issuer_load::load_issuer(config, &signature_limiter, &metrics)?;
        if delegated.is_some() {
            // From here on the issuer key signs no token, whatever becomes of the keys.
            issuer = issuer.with_delegated_tokens();
        }
        // Server DPoP nonces are keyed by the issuer's private key (see `crate::dpop`), or, for
        // an external signer, by its signature over a fixed message (ADR-0035).
        let key_secret = crate::external_signer::secret::key_secret(&issuer, None)?;
        let dpop = crate::dpop::Dpop::new(
            config.token.dpop,
            config.token.dpop_max_age_seconds,
            config.token.dpop_replay_capacity,
            config.server.public_url.clone(),
        )
        .with_future_skew(config.token.dpop_future_skew())
        .with_nonce(config.token.dpop_nonce, &key_secret);
        let startup_kid = issuer.key_id();
        let mut startup_key_uses = Vec::new();
        if config.token.dpop_nonce == crate::config::DpopNonceMode::Required {
            startup_key_uses.push("[token] dpop_nonce");
        }

        let (engine, policies_sha256, config_digest) =
            build_engine(config, &PolicyBounds::default())?;
        if config
            .approvals
            .audience_check(engine.asks_for_approval(), config.server.listen)?
        {
            tracing::warn!("{}", crate::config::UNSET_APPROVAL_CLIENT_ID);
        }
        let loaded_policies = crate::in_force::InForce::new(Arc::new(LoadedPolicies {
            sha256: policies_sha256,
            loaded_at: OffsetDateTime::now_utc(),
        }));
        let policy = Arc::new(crate::authz::SharedPolicy::new(engine));

        if let Some(tls) = &main_tls {
            metrics.tls_certificate_not_after(tls.current().not_after_unix());
        }
        let metrics_for_limits = metrics.clone();
        let checkpoint_sink = match &config.audit.sink {
            Some(cfg) => {
                let sink = crate::sink::CheckpointSink::start(
                    cfg,
                    config.server.public_url.clone(),
                    metrics.clone(),
                )?;
                if let Some(path) = &cfg.path {
                    warn_if_same_mount(path, &config.audit.sqlite_path);
                }
                Some(sink)
            }
            None => None,
        };
        // Read once, here: a sink whose secret or files cannot be used stops the server before
        // the log is opened. No message names a secret or the URL.
        let audit_export =
            crate::audit_export::Prepared::from_config(&config.audit.export, |var| {
                std::env::var_os(var)
            })?;
        let signer = issuer.detached_signer();
        let keys = SharedKeys::new(
            IssuerKeys::new(issuer)?
                .with_paths(crate::issuer_keys::KeyPaths::of(&config.issuer))
                .with_max_ttl(max_ttl(config)?),
        );
        // With tenancy on, the platform guard and the tenants are read before the stores open,
        // and each tenant's key with them, so that each tenant's chain has its keys before
        // the store signs anything and before the full rollback check judges it (plan PR 13).
        let at_start = match tenancy.tenancy_of(config)? {
            Some(tenancy) => Some(TenancyAtStart::prepare(
                config,
                tenancy,
                &signature_limiter,
                &metrics,
                &keys.snapshot(),
                clock.now_utc(),
            )?),
            None => None,
        };
        // The store's tenancy rules (`crate::tenancy::platform`), on every start: without
        // tenancy too, so that such a server never runs on a store pending or enabled for it.
        let store_rules =
            tenancy
                .runs_store_rules()
                .then(|| crate::tenancy::platform::StoreRules {
                    tenancy_on: at_start.is_some(),
                    place: storage.place(&config.audit.sqlite_path),
                });
        // On the only node of a store, once the log is open and before anything signs it: the
        // hooks of the sink, and the anchors the last process left. So no checkpoint that the
        // signer's first pass stores is queued before them.
        let sink_on_log = |audit: &Arc<dyn AuditStore>| -> anyhow::Result<()> {
            let Some(sink) = &checkpoint_sink else {
                return Ok(());
            };
            note_deliveries(sink, audit, clock.clone());
            read_lanes_anchors(sink, audit);
            ship_unshipped_anchors(sink, audit, clock.clone())
        };
        let (audit, leases, recorded, release, leadership) = open_storage(
            &config.audit,
            signer,
            metrics.clone(),
            checkpoint_sink.as_ref().map(|s| s.handle()),
            storage,
            &keys.snapshot().checkpoint_keys,
            at_start.as_ref(),
            store_rules.as_ref(),
            &encryption,
            &sink_on_log,
        )?;
        // Without tenancy there is nothing to show with it, and a store with customer-held keys,
        // which has no tenancy, gives none.
        let tenant_file_key = at_start
            .is_some()
            .then(|| audit.tenant_file_key())
            .transpose()
            .context("the store's key for the tenants' files")?;
        check_external_audit_kids(&keys.snapshot(), &*audit)?;
        let leadership = Arc::new(leadership);
        // With a leader lease (Postgres) the server's own threads act only in a term the node
        // serves, each unit admitted in that term, and rebuild what they owe at each new term
        // (`crate::cluster::Workers`, plan PR 7b-2b). The only node is not gated: it serves one
        // term for good, and its threads start as before.
        let workers = leadership
            .has_lease()
            .then(|| crate::cluster::Workers::of(&leadership));
        if let (Some(sink), Some(gate)) = (&checkpoint_sink, &workers) {
            #[cfg(feature = "postgres")]
            let durable = record_deliveries(sink, &leadership);
            #[cfg(not(feature = "postgres"))]
            let durable = None;
            gate_checkpoint_sink(sink, &audit, gate, clock.clone(), durable);
        }
        // The default tenant's handles on the stores: its requests, its pipeline, its notifiers
        // and its export sinks reach the stores only through them (ADR-0039 section 7).
        let stores = TenantStores::new(
            TenantId::default_tenant(),
            leases.clone(),
            audit.clone(),
            recorded.clone(),
        );
        // A standby may not write the cursors' registration: with a gate, each term the node
        // serves registers them when it begins. The default chain's handle is a plain way to
        // the log's own cursors and chain, as before tenants.
        let export_log: Arc<dyn attenuo_audit::TenantAuditStore> = stores.audit.clone();
        let audit_export = audit_export.start(
            &export_log,
            metrics.clone(),
            clock.clone(),
            workers.clone(),
            workers.is_none(),
        )?;
        // `audit_prune_last_timestamp_seconds` starts from the newest prune in the file. A
        // standby cannot read it (its reads are fenced).
        let newest_anchor = if leadership.is_single() {
            audit.newest_anchor()?
        } else {
            audit.newest_anchor().ok().flatten()
        };
        if let Some(t) =
            newest_anchor.and_then(|a| OffsetDateTime::parse(&a.anchor.at, &Rfc3339).ok())
        {
            metrics.audit_pruned_at(u64::try_from(t.unix_timestamp()).unwrap_or(0));
        }
        // The DPoP restart fence, from the liveness marker in the same file; none in memory.
        // On Postgres each takeover reads the marker and fences what the old leader may have
        // accepted (`crate::cluster::takeover`); the heartbeat writes only while the node serves.
        let (dpop, dpop_heartbeat) = if release.fence.is_some() {
            let (dpop, heartbeat) = restart_fence(dpop, &leases, clock.clone())?;
            (dpop, Some(heartbeat))
        } else if let Some(gate) = &workers {
            let (dpop, heartbeat) = leader_liveness(dpop, &leases, clock.clone(), gate)?;
            (dpop, Some(heartbeat))
        } else {
            (dpop, None)
        };
        let dpop = Arc::new(dpop);
        // Single use of credentials, in the same file as the leases it guards (`crate::replay`).
        let replay =
            crate::replay::ReplayCache::new(leases.clone(), crate::replay::DEFAULT_REPLAY_CAPACITY)
                .with_metrics(metrics.clone());
        let approval_notifier = match &config.approvals.notify {
            Some(cfg) => Some(crate::notify::ApprovalNotifier::start(
                cfg,
                metrics.clone(),
                stores.leases.clone(),
                clock.clone(),
                workers.clone(),
            )?),
            None => None,
        };
        let lease_notifier = match &config.leases.notify {
            Some(cfg) => Some(crate::notify::LeaseNotifier::start(
                cfg,
                metrics.clone(),
                stores.leases.clone(),
                clock.clone(),
                workers.clone(),
            )?),
            None => None,
        };
        let mut pipeline = Pipeline::new(policy, stores.leases.clone(), stores.audit.clone())
            .with_recorded(stores.recorded.clone())
            .with_tenant(stores.leases.tenant().clone())
            // Postgres cannot record U+0000: a rejection record names the caller's text
            // without it (the request is refused either way).
            .with_nul_free_rejections(leadership.has_lease())
            .with_metrics(metrics.clone())
            .with_approval_ttl(config.approvals.ttl())
            .with_decline_block(config.approvals.decline_block())
            .with_approval_verifier(keys.clone())
            // A call that took an approval whose grant is being recorded waits for that
            // record no longer than an append waits in the writer's queue.
            .with_decide_wait(config.audit.append_limits()?.1);
        let trace_settings = config.telemetry.resolve()?;
        let trace = trace_settings
            .as_ref()
            .map(|s| Arc::new(crate::telemetry::ServerTrace::new(s)));
        if trace.is_some() || config.logging.redact_subjects {
            // Keyed like the DPoP nonces, by the issuer's private key (open question 5). The
            // log lines use the same digest as the exported span, so the two can be matched.
            let digest = crate::telemetry::SubjectDigest::derive(&key_secret);
            if config.logging.redact_subjects {
                let d = digest.clone();
                pipeline = pipeline
                    .with_subject_log(attenuo_proxy::SubjectLog::digest(move |s| d.digest(s)));
            }
            if trace.is_some() {
                pipeline = pipeline.with_subject_digest(digest);
            }
            startup_key_uses.push("subject digests ([telemetry], [logging] redact_subjects)");
        }
        if let Some(n) = &approval_notifier {
            pipeline = pipeline.with_approval_notifier(n.handle());
        }
        let pipeline = Arc::new(pipeline);
        let idps = IdpRegistry::from_config(&config.idps, &config.issuer.issuer)?;
        let wags = crate::idp::wag::WagRegistry::from_config(config)?;
        let actor_trust = ActorTrustRegistry::from_config(&config.actor_trust)?
            .with_reserved_prefixes(wags.prefixes());
        let actor_auth = config.token.actor_auth;
        if actor_auth == ActorAuth::ActorToken && actor_trust.is_empty() {
            anyhow::bail!(
                "[token] actor_auth = \"actor_token\" needs at least one [[actor_trust]] entry"
            );
        }
        // `[[agents]]` and `[[peps]]`, with the check `POST /admin/agents/reload` makes too.
        let client_rules = ClientRules::from_config(config)
            .with_metrics(metrics.clone())
            .with_clock(clock.clone());
        let (clients, warnings) =
            client_rules.check(&config.agents, &config.peps, clock.now_utc())?;
        // These lists go in force: a state file they found stale is set aside (ADR-0034).
        clients.set_aside_stale_states();
        crate::client_crl::log_in_force(clients.crl_sets());
        for warning in warnings {
            tracing::warn!("{warning}");
        }
        if actor_auth == ActorAuth::Secret && !actor_trust.is_empty() {
            tracing::warn!(
                "[[actor_trust]] is configured but [token] actor_auth = \"secret\": actor \
                 tokens are refused"
            );
        }
        if !config.token.require_actor_auth {
            tracing::warn!(
                "[token] require_actor_auth = false: POST /token exchanges accept any `actor` \
                 without authenticating it, so agent identity in policies and audit records is \
                 only asserted"
            );
        }
        if config.authzen.allow_unsigned_chain {
            tracing::warn!(
                "[authzen] allow_unsigned_chain = true: authenticated [[peps]] may send \
                 delegation chains without the signed token"
            );
        }
        let config_sections = config.section_digests()?;
        // The longest lifetime of a root token, and so of any token.
        let longest = config
            .issuer
            .max_ttl_seconds
            .unwrap_or(config.issuer.default_ttl_seconds);
        if config.leases.retention_seconds > 0 && config.leases.retention_seconds < longest {
            tracing::warn!(
                retention_seconds = config.leases.retention_seconds,
                max_ttl_seconds = longest,
                "[leases] retention_seconds is below [issuer] max_ttl_seconds (default_ttl_seconds \
                 when unset): a chain can be pruned while its token is still valid, and its \
                 renewal then fails as lease_unknown"
            );
        }
        metrics.watch_cluster(leadership.counters());
        // `[admin_ui.oidc]`: console sign-in, its sign-ins and sessions in this store (platform
        // rows, schema 12). Experimental; the constructor logs so.
        let console_store: Arc<dyn attenuo_audit::ConsoleSessionStore> = leases.clone();
        let console_oidc =
            crate::console_oidc::ConsoleOidc::from_config(config, metrics.clone(), console_store)?
                .map(Arc::new);
        if let Some(scim) = console_oidc.as_ref().and_then(|o| o.scim()) {
            scim.warn_experimental();
            scim.tokens().warn_expired(clock.now_utc(), "at startup");
        }
        let scim_limits = config.admin_ui.scim.as_ref().map(|section| {
            Arc::new(crate::scim::limits::ScimLimits::new(
                section,
                &config.limits,
                &config.store,
            ))
        });
        if let Some(limits) = &scim_limits {
            metrics.watch_scim(Arc::clone(&limits.metrics));
        }

        let user_exchange = crate::user_exchange::UserExchange::from_config(
            config,
            broker_secrets,
            keys.clone(),
            clock.clone(),
            metrics.user_tokens(
                config
                    .upstreams
                    .iter()
                    .filter(|u| u.takes_user_credentials())
                    .map(|u| u.name.as_str()),
            ),
        )?;

        let default_tenant = TenantState::new(TenantParts {
            stores,
            keys,
            pipeline,
            policies_path: config.policy.policies_path.clone(),
            policies_shown: config
                .policy
                .policies_path
                .as_ref()
                .map(|p| p.display().to_string()),
            loaded_policies,
            client_rules,
            root_grants: config.root_grants.clone(),
            idps,
            wags,
            clients: SharedClients::new(clients),
            actor_trust,
            oauth_discovery,
            resource_indicators,
            lease_interval: lease_interval(config)?,
            audit_export: audit_export.map(Arc::new),
            approvals_client_id: config.approvals.client_id.clone(),
            approval_notifier: approval_notifier.map(Arc::new),
            lease_notifier: lease_notifier.map(Arc::new),
            upstream_credentials,
            user_exchange,
        });

        let delegated_keys = crate::delegated_keys::Keeper::start(
            crate::delegated_keys::Manager::new(crate::delegated_keys::Parts {
                stores: default_tenant.stores.clone(),
                keys: default_tenant.keys.clone(),
                leadership: Arc::clone(&leadership),
                clock: Arc::clone(&clock),
                metrics: Arc::clone(&metrics),
                times: delegated,
                longest: max_ttl(config)?.max(config.approvals.ttl()),
            }),
        )?;

        let state = Self {
            tenants: TenantRegistry::with_default(default_tenant),
            tenancy: None,
            tenant_file_key,
            store_rules,
            encryption,
            platform: at_start
                .as_ref()
                .map(|t| Arc::clone(&t.platform))
                .unwrap_or_default(),
            startup_kid,
            startup_key_uses,
            audit,
            checkpoint_interval: std::time::Duration::from_secs(
                config.audit.checkpoint_interval_seconds,
            ),
            append_timeout: config.audit.append_limits()?.1,
            append_queue_max: config.audit.append_limits()?.0,
            shares_lock: std::sync::Mutex::new([false; 4]),
            signature_limiter,
            leases,
            recorded,
            session_retention: config.leases.session_retention(),
            lease_retention: config.leases.retention(),
            run_state_retention: config.leases.run_state_retention(),
            user_window_retention,
            lease_maintenance,
            admin_credentials: crate::operators::SharedAdminCredentials::new(admin_credentials),
            admin_access: crate::operators::AccessGrants::default(),
            operators_reload: Arc::new(tokio::sync::Mutex::new(())),
            reload_reads: crate::reload_reads::ReloadReads::default(),
            config_path: config.source_path.clone(),
            config_sections,
            config_digest,
            dev_allow_root_mint: config.dev.allow_root_mint,
            authzen_allow_unsigned_chain: config.authzen.allow_unsigned_chain,
            authzen_max_batch: config.authzen.max_batch,
            authzen_diagnostics: config.authzen.diagnostics,
            require_actor_auth: config.token.require_actor_auth,
            actor_auth,
            cert_bound_tokens: config.token.tls_client_certificate_bound_access_tokens,
            public_url: config.server.public_url.clone(),
            metrics,
            replay,
            dpop,
            checkpoint_sink,
            sink_fails_readiness: config.audit.sink.as_ref().is_some_and(|s| s.fail_readiness),
            checkpoint_every: config.audit.checkpoint_every,
            retention: config.audit.retention.clone(),
            auto_prune: crate::auto_prune::AutoPruneStatus::starting_at(clock.as_ref()),
            clock,
            trace,
            limits: Arc::new(crate::limits::Limits::new(
                &config.limits,
                metrics_for_limits,
            )),
            session_shares: Arc::new(crate::session_shares::SessionShares::new(
                config.proxy.max_sessions,
            )),
            main_tls,
            console_tls,
            scim_tls,
            scim_limits,
            forwarded,
            worker_gate: workers.clone(),
            leadership,
            console_oidc,
            delegated_keys,
            dpop_heartbeat,
            release,
        };
        // What is kept per tenant other than the default follows the tenants served
        // (`crate::tenancy::forget_unserved`).
        let served = state.tenants.served_check();
        state.limits.watch_served(Arc::clone(&served));
        state.replay.watch_served(Arc::clone(&served));
        state.dpop.watch_served(served);
        // With tenancy on, the platform's policy and the tenants, before the state serves
        // (plan PR 9, [`AppState::install_tenancy`]): the only start with tenancy on goes
        // through it, so none starts without the guard, the reservation of its ids and the
        // size bound.
        let state = match at_start {
            Some(at_start) => state.install_tenancy(at_start),
            None => Ok(state),
        }?;
        // A single node leads from its start; a node with a leader lease does this in each
        // takeover (`crate::cluster_status::promote`). Before any listener answers.
        if state.leadership.is_single() {
            crate::join_settings::apply(&state, crate::join_settings::START_OPERATOR)
                .map_err(anyhow::Error::msg)?;
        }
        Ok(state)
    }

    /// The delegated token keys of the default tenant (`crate::delegated_keys`).
    pub(crate) fn delegated_keys(&self) -> &crate::delegated_keys::Keeper {
        &self.delegated_keys
    }

    /// Tests: a start on SQLite with `config`'s `[tenancy] enabled = true`, on a store that is
    /// enabled for tenancy ([`AppState::on_enabled_store_for_tests`]).
    ///
    /// # Errors
    ///
    /// As [`AppState::on_enabled_store_for_tests`].
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_config_with_tenancy_for_tests(config: &Config) -> anyhow::Result<Self> {
        Self::on_enabled_store_for_tests(
            config,
            attenuo_core::clock::system_clock(),
            Storage::Sqlite(None),
            None,
        )
    }

    /// Tests: the store of `storage` made and marked as `attenuo store enable-tenancy` marks it,
    /// unless it is already, and a real start on it with `config`'s `[tenancy]`: the first start
    /// (on Postgres the first takeover) writes the records that finish the step. A config with
    /// the store in memory, which is never enabled, gets a new file beside its tenants directory.
    /// `resolver` resolves the names of the tenants' egress rule.
    ///
    /// # Errors
    ///
    /// As [`AppState::from_config`]; a config whose tenancy is not on; a store that the
    /// command refuses.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn on_enabled_store_for_tests(
        config: &Config,
        clock: Arc<dyn attenuo_core::Clock>,
        storage: Storage,
        resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
    ) -> anyhow::Result<Self> {
        config.store.check(&config.audit)?;
        let mut config = config.clone();
        let ask = attenuo_audit::EnableCommand {
            operator: "test-operator".into(),
            dry_run: false,
            at: clock.now_utc(),
        };
        match &storage {
            Storage::Sqlite(_) => {
                if config.audit.sqlite_path == ":memory:" {
                    let beside = config
                        .tenancy
                        .as_ref()
                        .and_then(|t| t.directory.as_deref()?.parent())
                        .context("the test config has no tenants directory")?;
                    let dir = beside.join(format!("store-{}", uuid::Uuid::new_v4().simple()));
                    std::fs::create_dir(&dir)?;
                    config.audit.sqlite_path = dir.join("audit.db").to_string_lossy().into_owned();
                }
                let path = std::path::PathBuf::from(&config.audit.sqlite_path);
                if !path.exists() {
                    drop(attenuo_audit::SqliteAudit::open(&path)?);
                }
                attenuo_audit::sqlite::enable_tenancy(&path, &ask)?;
            }
            #[cfg(feature = "postgres")]
            Storage::Postgres { config: pg, .. } => {
                match attenuo_audit::postgres::enable_tenancy(pg, &ask) {
                    Ok(_) => {}
                    // Another node of the test leads: it runs on a store marked before.
                    Err(attenuo_audit::EnableCommandError::Refused { code, .. })
                        if code == attenuo_audit::enable::REFUSED_IN_USE => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let how = resolver.map_or(TenancyStart::Shipped, TenancyStart::WithResolver);
        Self::start(&config, clock, storage, how.into())
    }

    /// Turn tenancy on for a state that does not serve yet (plan PR 9): the one place a state
    /// gets `[tenancy]`, at a real start ([`AppState::from_config`]) and in the tests alike. What
    /// it puts in force was read by [`TenancyAtStart::prepare`]: at a start before the stores
    /// opened, and the tenants' chain keys were put on the store then
    /// ([`TenancyAtStart::install_on`]). In order:
    ///
    /// 1. the admin credentials with tenancy on;
    /// 2. the default tenant's engine with the tenancy bounds, which
    ///    [`TenancyAtStart::prepare`] built, put in force with its digest;
    /// 3. the guard put in force in the registry;
    /// 4. the tenants, and the keyring the store's open made and put on their chains.
    ///
    /// It takes the only handle to the state (`self` by value, never shared yet), so no
    /// request, reload or takeover can run meanwhile: the proof its changes take is
    /// [`crate::in_force::Changing::unshared`].
    ///
    /// What the config alone can get wrong was refused by [`TenancyAtStart::prepare`], before
    /// the stores opened: what can fail here needs the store.
    ///
    /// # Errors
    ///
    /// A state whose store rules ran with tenancy off; the replay markers cannot be read.
    pub(crate) fn install_tenancy(mut self, at_start: TenancyAtStart) -> anyhow::Result<Self> {
        same_tenancy_predicate(self.store_rules.as_ref())?;
        let TenancyAtStart {
            tenancy,
            admin,
            guard,
            engine,
            policies_sha256,
            config_digest,
            tenants,
            keyring,
            platform,
            ..
        } = at_start;
        let tenants = tenants
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.config_digest = config_digest;
        let changing = crate::in_force::Changing::unshared(&mut self);
        self.admin_credentials.swap(Arc::new(admin), &changing);
        let now = self.now();
        // The default tenant's engine with the guard and every tenant's bounds.
        let default = Arc::clone(self.tenants.default_tenant());
        default.pipeline.policy().swap(Arc::new(engine), &changing);
        default.loaded_policies.replace(
            &changing,
            Arc::new(LoadedPolicies {
                sha256: policies_sha256,
                loaded_at: now,
            }),
        );
        self.tenants.replace_guard(&changing, Arc::new(guard));
        let keyring = keyring
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .context("the tenants' keys were not put on the store when it opened")?;
        self.tenants.replace_others(&changing, tenants);
        self.tenants
            .replace_keyring(&changing, Arc::clone(&keyring));
        self.metrics.watch_egress(tenancy.egress().counters());
        self.metrics.show_tenancy_digest_sets();
        self.metrics
            .watch_tenancy_store_state(platform.store_state());
        self.tenancy = Some(Arc::new(tenancy));
        // The full rollback check judges the tenants registered at each run from now on (a
        // takeover's, a reconnect's), not only those of the start.
        #[cfg(feature = "postgres")]
        if let Some(check) = self.leadership.full_check() {
            check.follow_registry(self.tenants.registered_check());
            check.resting_by(self.tenants.at_rest_check());
        }
        // Each served tenant's shares of the limits (plan PR 11), before any request.
        crate::tenancy::forget_unserved(&self);
        // Each share of replay markers counts the live markers its tenant recorded before
        // this start. A node that does not lead cannot read them (Postgres): its takeover
        // counts them before it serves. Any other failure fails the start, as a failed read of
        // the store at start does.
        seeded_at_start(self.replay.seed_from_store(now))?;
        Ok(self)
    }

    /// `[tenancy]` with tenancy on, `None` otherwise.
    pub fn tenancy(&self) -> Option<&Arc<crate::tenancy::Tenancy>> {
        self.tenancy.as_ref()
    }

    /// Where a credential of a request to `tenant` is used up, for its single-use markers.
    pub(crate) fn used_at<'a>(
        &self,
        tenant: &'a attenuo_core::TenantId,
    ) -> crate::replay::UsedAt<'a> {
        crate::replay::UsedAt {
            tenant,
            tenancy: self.tenancy.is_some(),
        }
    }

    /// The store's key for what is shown of the tenants' files ([`crate::tenancy::digests`]):
    /// `None` without tenancy, when there are no such files.
    pub(crate) fn tenant_file_key(&self) -> Option<&attenuo_audit::TenantFileKey> {
        self.tenant_file_key.as_ref()
    }

    /// Tests: `tenancy` in place of the one the start made.
    #[cfg(test)]
    pub(crate) fn set_tenancy_for_tests(&mut self, tenancy: crate::tenancy::Tenancy) {
        self.tenancy = Some(Arc::new(tenancy));
    }

    /// The store's tenancy rules a takeover runs again: there on every start, with tenancy on
    /// or off, so what needs tenancy asks [`AppState::platform_records_required`].
    pub(crate) fn store_rules(&self) -> Option<&crate::tenancy::platform::StoreRules> {
        self.store_rules.as_ref()
    }

    /// The platform chain as this node holds it (its key, and whether the store is enabled).
    pub(crate) fn platform_chain(&self) -> &crate::tenancy::platform::PlatformChain {
        &self.platform
    }

    /// [`AppState::platform_chain`], for what outlives a borrow of the state.
    #[cfg(feature = "postgres")]
    pub(crate) fn platform_chain_shared(&self) -> Arc<crate::tenancy::platform::PlatformChain> {
        Arc::clone(&self.platform)
    }

    /// The platform chain's handle on the audit log once the store is enabled for tenancy;
    /// `None` otherwise (ADR-0039 section 6; the tenancy design, section 3.3). Only the
    /// platform's writers (`crate::routes::platform_audit`) name it.
    pub(crate) fn platform_records(
        &self,
    ) -> Option<Arc<attenuo_audit::TenantScoped<dyn AuditStore>>> {
        self.platform.is_enabled().then(|| {
            Arc::new(attenuo_audit::TenantScoped::new(
                TenantId::platform(),
                Arc::clone(&self.audit),
            ))
        })
    }

    /// Whether this node's platform records must go to the platform chain: the store's rules
    /// run with tenancy on, so the store is pending or enabled. While it is still pending
    /// (before the step that finishes turning tenancy on), a platform record has nowhere to go
    /// and is refused, never written to the default chain.
    pub(crate) fn platform_records_required(&self) -> bool {
        self.store_rules.as_ref().is_some_and(|r| r.tenancy_on)
    }

    /// The handle the platform's records go to, for the one choice point
    /// (`crate::routes::platform_audit`) only: the platform chain's once the store is enabled
    /// for tenancy; the default tenant's on a node that runs no store rules with tenancy on
    /// (tenancy off, where every record is as before); `None` on a node that runs them while
    /// the platform chain is not ready, so the record is refused.
    pub(crate) fn platform_record_chain(
        &self,
    ) -> Option<Arc<attenuo_audit::TenantScoped<dyn AuditStore>>> {
        if let Some(platform) = self.platform_records() {
            return Some(platform);
        }
        if !self.platform_records_required() {
            return Some(Arc::clone(&self.tenants().default_tenant().stores.audit));
        }
        // A takeover puts the platform chain's key on it, and on a pending store finishes the
        // step, only at its promotion, once its digests pass: the records its reload makes are
        // held for that promotion ([`crate::cluster_status::hold`]), go to the platform chain
        // with it, and none is appended through this handle before. Nothing else is held.
        crate::cluster_status::holding(self).then(|| {
            Arc::new(attenuo_audit::TenantScoped::new(
                TenantId::platform(),
                Arc::clone(&self.audit),
            ))
        })
    }

    /// The admin credentials in force for one request: the platform config's
    /// ([`AppState::admin_credentials`]) and, with tenancy on and `routed` naming a tenant
    /// other than the default (the request came by `/t/{tenant}/admin/`), the `[[operators]]`
    /// of that tenant when it is enabled (ADR-0039 section 4), with the identity provider's
    /// tokens, none of which is such an operator (ADR-0045), each set as one snapshot. A
    /// tenant's operators are never tried for another tenant, so a handler authenticates
    /// against this and never reaches the tenant registry itself.
    pub(crate) fn admin_credentials_now(
        &self,
        routed: Option<&attenuo_core::TenantId>,
    ) -> crate::operators::CredentialsNow {
        let platform = self.admin_credentials.snapshot();
        let tenant = match routed {
            Some(id) if self.tenancy.is_some() && !id.is_default() => self
                .tenants
                .others()
                .entries
                .get(id.as_str())
                .and_then(|e| e.spec.as_ref())
                .filter(|spec| spec.enabled)
                .map(|spec| Arc::clone(&spec.operators)),
            _ => None,
        };
        let provider = tenant
            .as_ref()
            .and_then(|_| self.console_scim())
            .map(crate::console_scim::ConsoleScim::tokens);
        crate::operators::CredentialsNow {
            platform,
            tenant,
            provider,
        }
    }

    /// Write the DPoP liveness marker now, as the heartbeat thread does (`crate::dpop`,
    /// "Restart fence"). For tests that move a [`attenuo_core::ManualClock`] past the marker;
    /// the server itself never calls it, and no request writes the marker.
    ///
    /// # Errors
    ///
    /// When there is no marker (`:memory:`), the write fails, or the heartbeat has stopped.
    pub fn beat_dpop_liveness(&self) -> Result<(), String> {
        let beat = self
            .dpop_heartbeat
            .as_ref()
            .ok_or_else(|| "no DPoP liveness marker (sqlite_path = \":memory:\")".to_owned())?;
        beat.liveness()
            .extend(self.clock.now_utc().unix_timestamp())
    }

    /// Until when the DPoP restart fence refuses proofs made now: the previous process's
    /// liveness marker while the clock is at or before it, else `None`. `/readyz` is not ready
    /// until then.
    pub fn dpop_fenced_until(&self) -> Option<i64> {
        self.dpop
            .fence()
            .filter(|&b| self.clock.now_utc().unix_timestamp() <= b)
    }

    /// The lock file of the single-writer fence this state holds (`<sqlite_path>.lock`);
    /// `None` for an in-memory store, which takes no fence.
    pub fn store_fence(&self) -> Option<&Path> {
        self.release
            .fence
            .as_ref()
            .map(attenuo_audit::WriterFence::path)
    }

    /// Resolves once this state has been dropped and, for a file, its SQLite stores closed
    /// (their threads joined, their connections closed, the last WAL checkpoint written) and
    /// its single-writer fence released, so another server can open the same database and
    /// nothing in this process writes the file any more. The state lives as long as anything
    /// holds it (the router and every copy of it, a request still running, a background
    /// task), and the stores as long as anything holds them (each tenant's pipeline in a
    /// router's copy, too), so this is how a caller that stopped a server in this process
    /// knows the file is free, rather than trying the lock until it is.
    pub fn released(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.release.released.subscribe();
        async move {
            // Nothing is ever sent: `changed` fails once the sender is dropped, with the
            // state and the stores of a file ([`StoreRelease`]).
            while rx.changed().await.is_ok() {}
        }
    }

    /// The unscoped audit log: the chain every tenant's records go to until each tenant has a
    /// chain of its own (plan PR 5). For platform jobs only (the checkpoint timer, the
    /// automatic prune, the takeover, shutdown) and tests. A request handler takes its
    /// tenant's scoped handle, [`TenantStores::audit`], from its
    /// [`crate::tenant::TenantCtx`]; a test checks that no request handler module names this,
    /// and that no module but the platform jobs does.
    pub fn unscoped_audit(&self) -> &Arc<dyn AuditStore> {
        &self.audit
    }

    /// The unscoped lease store, every tenant's rows. For platform jobs only (as
    /// [`AppState::unscoped_audit`]: the maintenance passes, the takeover's DPoP fence) and
    /// tests; a request handler takes [`TenantStores::leases`].
    pub fn unscoped_leases(&self) -> &Arc<dyn ServerStore> {
        &self.leases
    }

    /// The unscoped change units over [`AppState::unscoped_leases`] and
    /// [`AppState::unscoped_audit`]. For platform jobs and tests; a request handler takes
    /// [`TenantStores::recorded`].
    pub fn unscoped_recorded(&self) -> &Arc<dyn attenuo_audit::RecordedChangesIn> {
        &self.recorded
    }

    /// The handles of `tenant` on the stores, each bound to it ([`TenantStores`]): for the
    /// platform code that acts for a tenant other than the default (a tenant's keys reload,
    /// plan PR 7, and the build of a tenant's state for its routes, plan PR 8). A request handler takes its tenant's handles from its
    /// [`crate::tenant::TenantCtx`]; a test checks that no handler module names this.
    pub(crate) fn stores_of(&self, tenant: TenantId) -> TenantStores {
        TenantStores::new(
            tenant,
            Arc::clone(&self.leases),
            Arc::clone(&self.audit),
            Arc::clone(&self.recorded),
        )
    }

    /// The caps in force for each tenant `others` serves (loaded and enabled), other than the
    /// default, with the totals and the split of default shares they were worked out from.
    /// One function for [`AppState::serve_tenant_shares`] and its tests.
    pub(crate) fn caps_in_force(&self, others: &crate::tenancy::Tenants) -> InForce {
        let configured: Vec<(TenantId, crate::config::TenantCaps)> = others
            .entries
            .iter()
            .filter_map(|(name, e)| {
                let spec = e.spec.as_ref().filter(|s| s.enabled)?;
                let id = TenantId::parse(name).ok().filter(|id| !id.is_default())?;
                Some((id, spec.caps))
            })
            .collect();
        let totals = crate::config::TenantTotals {
            max_in_flight: self.limits.tenants_in_flight_total() as u64,
            replay_capacity: self.replay.tenants_total() as u64,
            audit_queue_max: crate::config::tenants_total(self.append_queue_max as u64),
            max_sessions: self.session_shares.tenants_total() as u64,
        };
        // A share left to its default is an even part of each total, and of what the shares
        // set by hand leave of it, so the tenants served can all hold their shares at once
        // when the shares set by hand fit; one set by hand is kept as written.
        let all: Vec<crate::config::TenantCaps> = configured.iter().map(|(_, c)| *c).collect();
        let split = crate::config::DefaultSplit::of(&totals, &all);
        let served = configured
            .iter()
            .map(|(id, caps)| (id.clone(), caps.in_force_among(&totals, &split)))
            .collect();
        InForce {
            served,
            totals,
            split,
        }
    }

    /// Say to the limit on signatures who signs through it with the keys in force: the
    /// default tenant and each other one whose signing key an external signer holds. The
    /// platform chain is not among them: it signs no token, and its checkpoints take from what
    /// is kept for the audit log. A tenant with a key file takes no part. Logs when the limit
    /// is too low for the enabled tenants whose keys are in Vault, those without keys now too,
    /// and when it no longer is.
    ///
    /// Called after each change of the keys in force, by [`crate::tenancy::forget_unserved`]
    /// and the default tenant's keys reload, which hold [`AppState::shares_lock`] (`_held`), so
    /// that the keys read last are the ones applied last.
    pub(crate) fn signers_changed(&self, _held: &std::sync::MutexGuard<'_, [bool; 4]>) {
        let external = |keys: &IssuerKeys| keys.issuer.signer_backend().is_some();
        let mut signing = std::collections::BTreeSet::new();
        if external(&self.tenants.default_tenant().keys.snapshot()) {
            signing.insert(crate::tenant::DEFAULT_TENANT.to_owned());
        }
        let mut wanted = signing.len();
        for (name, entry) in self.tenants.keyring().iter() {
            if entry.keys().is_ok_and(|k| external(&k)) {
                signing.insert(name.clone());
            }
            // A tenant whose key is in Vault and could not be read, for want of a slot perhaps,
            // is one the limit has to do for.
            let in_vault = self.tenancy.as_ref().is_some_and(|t| {
                attenuo_core::TenantId::parse(name)
                    .is_ok_and(|id| t.key_source().vault_pin(&id).is_some())
            });
            wanted += usize::from(in_vault);
        }
        self.signature_limiter.set_signing(signing, wanted);
        match self.signature_limiter.crowded_anew() {
            Some(Some(crowded)) => tracing::warn!(
                limit = crowded.rate,
                for_tokens = crowded.for_tokens,
                tenants = crowded.tenants,
                "{crowded}"
            ),
            Some(None) => tracing::info!(
                "[issuer.vault] max_signatures_per_second leaves every tenant that signs through \
                 it a signature a second again"
            ),
            None => {}
        }
    }

    /// Put in force the shares of the tenants `others` serves (loaded and enabled), other than
    /// the default, from their caps (ADR-0039 section 8; plan PR 11): the in-flight share and
    /// the size of the rate tables ([`crate::limits::Limits::serve_shares`]), the share of
    /// replay markers ([`crate::replay::ReplayCache::serve_shares`]), the share of the audit
    /// writer (`attenuo_audit::ChainShares`) and the tenant's metric series. A tenant not
    /// served loses them (its replay count once its markers expire; a share still held by
    /// requests in flight once they give it back). Called with every change of the tenants in
    /// force, never by a request, so a share exists only for a tenant the registry serves, and
    /// only from [`crate::tenancy::forget_unserved`], under [`AppState::shares_lock`], with
    /// the tenants in force read under that lock.
    pub(crate) fn serve_tenant_shares(
        &self,
        others: &crate::tenancy::Tenants,
        oversubscribed: &mut [bool; 4],
    ) {
        let to_usize = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
        let InForce {
            served,
            totals,
            split,
        } = self.caps_in_force(others);
        let named: Vec<(String, crate::config::TenantCaps)> = served
            .iter()
            .map(|(id, caps)| (id.as_str().to_owned(), *caps))
            .collect();
        self.limits.serve_shares(&named);
        let replay: Vec<(String, usize)> = named
            .iter()
            .map(|(n, caps)| (n.clone(), to_usize(caps.replay_capacity)))
            .collect();
        self.replay.serve_shares(&replay, self.now());
        let writer = self.audit.chain_shares();
        self.metrics
            .watch_job_connections(writer.job_connections_shared());
        writer.set_tenants_total(to_usize(totals.audit_queue_max));
        // A tenant served before its share is set (the next change) gets the default shares
        // in force for one more tenant, worked out as every default share is.
        if let Some(platform) = self.tenancy.as_ref().map(|t| *t.caps()) {
            let next = platform.in_force_among(&totals, &split.with_one_more());
            self.limits.set_default_share(next.max_in_flight);
            self.replay.set_default_share(next.replay_capacity);
            writer.set_default_cap(to_usize(next.audit_queue_max));
            self.session_shares.set_default_share(next.max_sessions);
        }
        // Each tenant's share of the proxy's session bindings, set in place: a lower one ends
        // no live session and admits no new one above it.
        let sessions: Vec<(String, u64)> = named
            .iter()
            .map(|(n, caps)| (n.clone(), caps.max_sessions))
            .collect();
        self.session_shares.serve_shares(&sessions);
        writer.retain(&|t| served.iter().any(|(id, _)| id == t));
        for (id, caps) in &served {
            writer.set(id, to_usize(caps.audit_queue_max));
        }
        // The quotas of live leases and pending approvals, which the store checks in the
        // transaction of each write that adds one (`attenuo_audit::TenantQuotas`). A tenant
        // served before its own are set gets the platform's caps, never none.
        let quota = |c: &crate::config::TenantCaps| {
            attenuo_audit::TenantQuota::new(c.max_live_leases, c.max_pending_approvals)
        };
        let quotas: Vec<(TenantId, attenuo_audit::TenantQuota)> = served
            .iter()
            .map(|(id, caps)| (id.clone(), quota(caps)))
            .collect();
        let platform = self
            .tenancy
            .as_ref()
            .map_or_else(attenuo_audit::TenantQuota::none, |t| quota(t.caps()));
        attenuo_audit::LeaseRegistryIn::tenant_quotas(&*self.leases).serve(&quotas, platform);
        // Shares set by hand may add up to more than a total: the tenants then still leave
        // the reserve to the default tenant and the platform, but one tenant at its share can
        // leave another less than its own. Said once when that starts and once when it ends.
        let sum = |f: fn(&crate::config::TenantCaps) -> u64| -> u64 {
            served
                .iter()
                .map(|(_, c)| f(c))
                .fold(0u64, u64::saturating_add)
        };
        let pools = [
            (sum(|c| c.max_in_flight), totals.max_in_flight),
            (sum(|c| c.replay_capacity), totals.replay_capacity),
            (sum(|c| c.audit_queue_max), totals.audit_queue_max),
            (sum(|c| c.max_sessions), totals.max_sessions),
        ];
        for (i, (shares, together)) in pools.into_iter().enumerate() {
            let pool = crate::metrics::SHARE_POOLS[i];
            let over = shares > together;
            if over && !oversubscribed[i] {
                tracing::warn!(
                    pool,
                    shares,
                    together,
                    tenants = served.len(),
                    "the served tenants' shares add up to more than the tenants may hold \
                     together: the default tenant and the platform keep their reserve, but \
                     tenants at their shares can now crowd each other"
                );
            } else if !over && oversubscribed[i] {
                tracing::info!(
                    pool,
                    shares,
                    together,
                    tenants = served.len(),
                    "the served tenants' shares fit within what the tenants may hold together \
                     again"
                );
            }
            oversubscribed[i] = over;
            self.metrics.set_shares_oversubscribed(i, over);
        }
        let series: Vec<crate::metrics::TenantShares> = served
            .iter()
            .map(|(id, _)| crate::metrics::TenantShares {
                name: id.as_str().to_owned(),
                audit: writer.get(id),
                sessions: self.session_shares.pool_of(id.as_str()),
            })
            .collect();
        self.metrics.serve_tenants(&series);
    }

    /// The tenants that have a share of the audit writer.
    #[cfg(test)]
    pub(crate) fn tenants_with_writer_shares(&self) -> Vec<String> {
        self.audit
            .chain_shares()
            .tenants()
            .iter()
            .map(|t| t.as_str().to_owned())
            .collect()
    }

    /// `[admin_ui.oidc]`: console sign-in, when the section is set.
    pub fn console_oidc(&self) -> Option<&Arc<crate::console_oidc::ConsoleOidc>> {
        self.console_oidc.as_ref()
    }

    /// `[admin_ui.scim]`: the provider's tokens and the settings for accounts. `None` without
    /// the section.
    pub fn console_scim(&self) -> Option<&crate::console_scim::ConsoleScim> {
        self.console_oidc.as_ref()?.scim()
    }

    /// The tenants ([`crate::tenant`]). For platform jobs (the takeover, the cluster digests,
    /// start-up and shutdown) and tests: a request handler takes a
    /// [`crate::tenant::TenantCtx`] instead, and a test checks that none reaches this.
    pub fn tenants(&self) -> &TenantRegistry {
        &self.tenants
    }

    /// Whether the store refuses a record that holds the character U+0000: Postgres (whose
    /// nodes hold a leader lease). Requests that would put one in a record are refused, or
    /// their deny record gets the text without it (`routes::check_subject_text`,
    /// the pipeline's rejection records).
    pub fn records_refuse_nul(&self) -> bool {
        self.leadership.has_lease()
    }

    /// The current time by [`AppState::clock`].
    pub fn now(&self) -> OffsetDateTime {
        self.clock.now_utc()
    }

    /// Whether any tenant, the default included, holds a lease or an approval after an undo
    /// that failed (`/readyz`: platform-wide, and it names no tenant).
    pub(crate) fn any_undo_failed(&self, now: OffsetDateTime) -> bool {
        self.tenants().undo_failed(now)
    }

    /// One run that wraps the keys of this server's tenant again, for the platform's store that
    /// keeps the keys of the run limits ([`Encryption::rewrap`](crate::encryption::Encryption)).
    /// `by` asked for it. Blocks.
    pub(crate) fn rewrap_keys(
        &self,
        by: &str,
        bounds: &crate::encryption::rewrap::Bounds,
    ) -> Result<crate::encryption::rewrap::RewrapRun, attenuo_audit::AuditError> {
        let keys = self.encryption().keys().ok_or_else(|| {
            attenuo_audit::AuditError::Storage("this server has no [encryption] section".into())
        })?;
        keys.rewrap(&*self.leases, by, bounds)
    }

    /// The server's part in `[encryption]`.
    pub(crate) fn encryption(&self) -> &crate::encryption::of_server::OfServer {
        &self.encryption
    }

    /// Run `f` on tokio's blocking pool.
    ///
    /// SQLite audit and lease I/O is synchronous and takes a lock, so handlers run it here
    /// instead of on an async worker. Appends still serialize on the audit store's lock, which
    /// is what keeps the hash chain linear no matter how many blocking threads call in.
    pub async fn blocking<R, F>(self: &Arc<Self>, f: F) -> R
    where
        F: FnOnce(&AppState) -> R + Send + 'static,
        R: Send + 'static,
    {
        let state = Arc::clone(self);
        // Carry the caller's span and trace context onto the blocking thread.
        let carry = crate::telemetry::Carry::capture();
        match tokio::task::spawn_blocking(move || on_blocking_thread(|| carry.run(|| f(&state))))
            .await
        {
            Ok(r) => r,
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }
}

/// Run `f`, which `tokio::task::spawn_blocking` runs, telling the Postgres store that this
/// thread may block on its calls directly instead of on a helper thread per statement (plan
/// PR 5's note to the server wiring). Only for the body of a `spawn_blocking` closure.
pub(crate) fn on_blocking_thread<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(feature = "postgres")]
    {
        attenuo_audit::postgres::on_blocking_thread(f)
    }
    #[cfg(not(feature = "postgres"))]
    {
        f()
    }
}

/// The caps in force for the tenants served: [`AppState::caps_in_force`].
pub(crate) struct InForce {
    /// Each tenant served, other than the default, with its caps in force.
    pub(crate) served: Vec<(TenantId, crate::config::TenantCaps)>,
    /// The tenants' totals the shares are parts of.
    pub(crate) totals: crate::config::TenantTotals,
    /// The split of the default shares.
    pub(crate) split: crate::config::DefaultSplit,
}

/// What is known about the policy set in force beyond what the engine holds.
///
/// `GET /admin/policies` reports it so an operator can tell which version of the file is
/// loaded (and `GET /admin/policies/check` whether the file has changed since).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPolicies {
    /// Hex SHA-256 of the policy file text that was loaded; `None` when no
    /// `policy.policies_path` is configured (no policies, every call denied).
    pub sha256: Option<String>,
    /// When that text was loaded: server start, or the last successful reload.
    pub loaded_at: OffsetDateTime,
}

/// The start's answer to `seeded`, the count of each tenant's replay markers from the store
/// ([`crate::replay::ReplayCache::seed_from_store`]): a node that does not lead (Postgres)
/// cannot read them, and counts them at its takeover, before it serves; any other failure
/// fails the start.
pub(crate) fn seeded_at_start(seeded: Result<(), attenuo_audit::AuditError>) -> anyhow::Result<()> {
    match seeded {
        Ok(()) => Ok(()),
        Err(
            e @ (attenuo_audit::AuditError::NotLeader { .. }
            | attenuo_audit::AuditError::LeaderFenced { .. }),
        ) => {
            tracing::info!(
                error = %e,
                "the tenants' replay markers were not counted at start; a takeover counts them"
            );
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!(e).context("counting the tenants' replay markers at start")),
    }
}

pub(crate) fn lease_interval(config: &Config) -> anyhow::Result<Duration> {
    let secs = i64::try_from(config.issuer.lease_interval_seconds)
        .context("issuer.lease_interval_seconds is too large")?;
    if secs <= 0 {
        anyhow::bail!("issuer.lease_interval_seconds must be positive");
    }
    Ok(Duration::seconds(secs))
}

pub(crate) fn issuer_config(config: &Config) -> anyhow::Result<IssuerConfig> {
    let ttl = i64::try_from(config.issuer.default_ttl_seconds)
        .context("issuer.default_ttl_seconds is too large")?;
    if ttl <= 0 {
        anyhow::bail!("issuer.default_ttl_seconds must be positive");
    }
    max_ttl(config)?;
    Ok(IssuerConfig {
        issuer: config.issuer.issuer.clone(),
        audience: config.issuer.audience.clone(),
        max_depth: config.issuer.max_depth,
        default_ttl: Duration::seconds(ttl),
    })
}

/// `[issuer] max_ttl_seconds`, the longest lifetime of a root token: `default_ttl_seconds` when
/// unset.
///
/// # Errors
///
/// When the value is below `default_ttl_seconds` (a request that names no lifetime would get
/// more than the cap allows), or too large to be a lifetime.
pub(crate) fn max_ttl(config: &Config) -> anyhow::Result<Duration> {
    let default = config.issuer.default_ttl_seconds;
    let max = config.issuer.max_ttl_seconds.unwrap_or(default);
    if max < default {
        anyhow::bail!(
            "issuer.max_ttl_seconds ({max}) is below issuer.default_ttl_seconds ({default}): \
             raise max_ttl_seconds or lower default_ttl_seconds"
        );
    }
    let secs = i64::try_from(max).context("issuer.max_ttl_seconds is too large")?;
    Ok(Duration::seconds(secs))
}

/// With an external signer (ADR-0035), refuse to start when a key that signed an audit
/// checkpoint or prune anchor the log holds is not among the verifying keys: `audit verify`
/// would then report them as signed by an unknown key. The keys come from Vault and
/// `expected_kids`, so a version trimmed in Vault, or left out of `expected_kids`, would drop
/// one without anyone asking; a keys reload refuses the same (`keys_reload_drops_audit_key`).
/// With Google Cloud KMS they come from the versions the config names, so there it is a version
/// left out of `verify_versions`.
/// An HSM (`[issuer.pkcs11]`) has one key for the issuer, so there the earlier ones can only
/// come from `previous_audit_key_paths`, or from `previous_key_paths` when the tokens they
/// signed must go on verifying.
/// A key file is not checked here, as before external signers.
fn check_external_audit_kids(keys: &IssuerKeys, audit: &dyn AuditLog) -> anyhow::Result<()> {
    let Some(backend) = keys.issuer.signer_backend() else {
        return Ok(());
    };
    let trusted = keys.audit_kids();
    let missing: Vec<String> = audit
        .signing_kids()?
        .into_iter()
        .filter(|k| !trusted.contains(k))
        .collect();
    if !missing.is_empty() && backend == crate::external_signer::gcp_kms::BACKEND {
        anyhow::bail!(
            "[issuer.gcp_kms]: the audit log holds checkpoints or anchors signed by kid {}, \
             which is not among the verifying keys (key_version, verify_versions, \
             previous_key_paths and previous_audit_key_paths), so `audit verify` would fail. \
             Name the version in verify_versions and its kid in expected_kids, or put the key's \
             public file in previous_audit_key_paths (previous_key_paths only if the tokens it \
             signed must go on verifying)",
            missing
                .iter()
                .map(|k| format!("`{k}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !missing.is_empty() && backend == crate::external_signer::pkcs11::BACKEND {
        anyhow::bail!(
            "[issuer.pkcs11]: the audit log holds checkpoints or anchors signed by kid {}, which \
             is not among the verifying keys (the HSM's key, previous_key_paths and \
             previous_audit_key_paths), so `audit verify` would fail. Put the key's public file \
             in previous_audit_key_paths (previous_key_paths only if the tokens it signed must go \
             on verifying)",
            missing
                .iter()
                .map(|k| format!("`{k}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !missing.is_empty() {
        anyhow::bail!(
            "[issuer.vault]: the audit log holds checkpoints or anchors signed by kid {}, which \
             is not among the verifying keys (Vault's versions that expected_kids lists, \
             previous_key_paths and previous_audit_key_paths), so `audit verify` would fail. Add \
             the kid to expected_kids if Vault still lists its version, or put the key's public \
             file in previous_audit_key_paths (previous_key_paths only if the tokens it signed \
             must go on verifying)",
            missing
                .iter()
                .map(|k| format!("`{k}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

/// What a start with tenancy on reads before the stores open (plan PR 13): the platform guard,
/// the tenants and each enabled tenant's key, so that each tenant's chain has its keys before
/// the store signs anything and before the full rollback check judges it
/// ([`TenancyAtStart::install_on`]), and the tenants the check judges are the registered ones.
/// [`AppState::install_tenancy`] puts the rest in force once the state is built.
pub(crate) struct TenancyAtStart {
    tenancy: crate::tenancy::Tenancy,
    /// The admin credentials with tenancy on.
    admin: crate::operators::AdminCredentials,
    /// The platform guard (`[tenancy] guard_policies`).
    guard: crate::tenant::GuardInForce,
    /// The default tenant's engine with the tenancy bounds, and the digest of its policies.
    engine: PolicyEngine,
    policies_sha256: Option<String>,
    /// The digest of the settings only a start reads, with the texts that engine was made from.
    config_digest: String,
    /// The tenants, each checked with the guard, then with the name guard once the store is
    /// open ([`TenancyAtStart::guard_names`]).
    tenants: std::sync::Mutex<crate::tenancy::Tenants>,
    /// The key of each enabled tenant, read (and made when missing).
    read: std::sync::Mutex<std::collections::BTreeMap<String, crate::tenancy::keys::KeyRead>>,
    /// The keyring, once [`TenancyAtStart::install_on`] put it on the store.
    keyring: std::sync::Mutex<Option<Arc<crate::tenancy::keys::Keyring>>>,
    metrics: Arc<Metrics>,
    /// The `kid`s of the default tenant's keys.
    default_kids: std::collections::BTreeSet<String>,
    /// The platform chain's key, read before the stores open; taken by the store's rules.
    platform_read: std::sync::Mutex<Option<crate::tenancy::platform::PlatformRead>>,
    /// The `kid`s of the key the rules put on the platform chain: the platform's, which no
    /// tenant may claim.
    platform_kids: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// What the rules installed on the platform chain at the store's open, and whether the
    /// store is enabled: the state takes it over.
    platform: Arc<crate::tenancy::platform::PlatformChain>,
}

impl TenancyAtStart {
    /// Read what a start with `tenancy` needs before the stores open: the admin credentials
    /// with tenancy on, the platform guard (`crate::tenancy::guard::load_at_start`: a file that
    /// cannot be read, is too large, does not parse, holds no policy without
    /// `guard_allow_empty`, or sits under the tenants directory refuses the start), the
    /// tenants directory (each tenant checked with that guard; a tenant whose operator holds a
    /// platform credential's token, or the identity provider's, is refused), the default tenant's engine built again with
    /// the tenancy bounds ([`PolicyBounds`]: `max_policy_bytes`, the guard, the reservation of
    /// the guard's ids and the id rule), and last, once nothing in the config is wrong, the
    /// key of each enabled tenant (made when missing). Blocking.
    ///
    /// # Errors
    ///
    /// As above; a tenants directory that cannot be read; a guard that does not validate against the default tenant's schema, or a default
    /// set that breaks a bound. No store is open yet, so a config refused here leaves the
    /// store as it was.
    pub(crate) fn prepare(
        config: &Config,
        tenancy: crate::tenancy::Tenancy,
        limiter: &Arc<Limiter>,
        metrics: &Arc<Metrics>,
        default_keys: &IssuerKeys,
        now: OffsetDateTime,
    ) -> anyhow::Result<Self> {
        // The tenants' keys are signed with over the default tenant's connection, so under its
        // limit.
        let tenancy = tenancy.with_signature_limiter(limiter);
        // Every `[[admin.operators]]` entry must have a scope with tenancy on (ADR-0039
        // section 4): an entry with neither `scope` nor `tenant` refuses the start, so nobody
        // keeps platform rights by accident. `[admin] token` becomes the platform's admin and
        // the default tenant's.
        let admin = crate::operators::AdminCredentials::with_tenancy(&config.admin)
            .context("[[admin.operators]] with tenancy on")?;
        let guard = crate::tenancy::guard::load_at_start(&tenancy, now)?;
        let scan = tenancy
            .scan(now, guard.guard.clone())
            .map_err(|e| anyhow::anyhow!(e))?;
        // A tenant's operator never has the token of a platform credential: such a tenant is
        // refused, and is not served (ADR-0039 section 4). Nor that of the identity provider
        // (ADR-0045).
        let scim = crate::console_scim::ConsoleScim::from_config(config)?;
        let scan = crate::tenancy::compare_tokens(scan, &admin, scim.as_ref());
        let (tenants, changes) =
            crate::tenancy::merge(&crate::tenancy::Tenants::default(), scan, now);
        for r in &changes.refused {
            tracing::warn!(tenant = %r.name, reason = %r.reason, "tenant refused at start");
            tenancy.policy_checks.forget(&r.name);
        }
        // The overrides must leave each tenant directory with a default share at least one
        // place of each pool, every directory counted at the platform's value whatever its
        // own files say: otherwise the start is refused, naming the key. A tenant's own
        // `enabled` or `[limits]` never changes this.
        tenancy
            .dirs_fit(tenants.entries.keys().map(String::as_str))
            .map_err(|why| {
                anyhow::anyhow!(
                    "{why}; give a tenant a smaller override, or remove a tenant directory"
                )
            })?;
        let bounds = PolicyBounds::of_caps(tenancy.caps(), guard.guard.clone());
        let (engine, policies_sha256, config_digest) = build_engine(config, &bounds)
            .context("the default tenant's policies with tenancy on")?;
        // Last: it makes the key of a tenant that has none.
        let none = crate::tenancy::keys::Keyring::new();
        let read = tenancy.read_first_loads(metrics, &none, &tenants);
        // The platform chain's key, read with the tenants' (never made here).
        let platform_read =
            crate::tenancy::platform::read_key(tenancy.key_source(), config, metrics);
        Ok(Self {
            tenancy,
            admin,
            guard,
            engine,
            policies_sha256,
            config_digest,
            tenants: std::sync::Mutex::new(tenants),
            read: std::sync::Mutex::new(read),
            keyring: std::sync::Mutex::new(None),
            metrics: Arc::clone(metrics),
            default_kids: crate::tenancy::keys::kids_of(default_keys),
            platform_read: std::sync::Mutex::new(Some(platform_read)),
            platform_kids: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            platform: Arc::default(),
        })
    }

    /// The platform key read before the stores opened, taken once.
    /// The `kid`s of every tenant's key read for this start: no platform key the step makes or
    /// finds in place may be one of them.
    fn tenant_kids(&self) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for (_, read) in self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            if let Ok(keys) = read {
                out.extend(crate::tenancy::keys::kids_of(keys));
            }
        }
        // Once the keys read are on the store, they are the keyring's.
        let keyring = self
            .keyring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for entry in keyring.iter().flat_map(|k| k.values()) {
            if let Ok(keys) = entry.keys() {
                out.extend(crate::tenancy::keys::kids_of(&keys));
            }
        }
        out
    }

    fn take_platform_read(&self) -> Option<crate::tenancy::platform::PlatformRead> {
        self.platform_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Every tenant loaded at the start, enabled or not: what the full rollback check at start
    /// judges besides the chains the database lists.
    #[cfg(feature = "postgres")]
    fn registered(&self) -> Vec<TenantId> {
        crate::tenancy::registered(
            &self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The name guard at a start (`crate::tenancy::names::at_start`), once the store is open
    /// and before the tenants' keys go on it ([`TenancyAtStart::install_on`]): a tenant whose
    /// name is retired loses its spec and the key read for it, so its chain never gets the
    /// keys of the directory that holds its name now. `writes` is what this start may write:
    /// nothing on Postgres, whose leader writes at its takeover's tenants reload.
    ///
    /// Before it, the pins of `[tenancy.imports]`: one for a name the store holds no import
    /// for refuses the start, before the start writes anything. Every node reads that, the
    /// leader or not.
    ///
    /// # Errors
    ///
    /// The guard's: a store that cannot be read or written refuses the start. A pin with no
    /// import, which names the tenant.
    fn guard_names(
        &self,
        audit: &dyn AuditStore,
        writes: crate::tenancy::names::Writes,
        records: crate::tenancy::names::PlatformRecords,
    ) -> anyhow::Result<()> {
        crate::tenancy::imports::check_pins(audit, self.tenancy.import_pins())?;
        let reuse = self
            .tenancy
            .platform()
            .tenancy
            .as_ref()
            .map(|t| t.reuse_names.clone())
            .unwrap_or_default();
        let mut tenants = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = crate::tenancy::names::at_start(
            audit,
            &mut tenants,
            &reuse,
            writes,
            records,
            OffsetDateTime::now_utc(),
        )
        .map_err(|why| anyhow::anyhow!("the tenant names at start: {why}"))?;
        self.metrics.name_reuse_refused(verdict.refused.len());
        let mut read = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in verdict.refused.keys() {
            read.remove(name);
            self.tenancy.policy_checks.forget(name);
        }
        Ok(())
    }

    /// Settle the tenants' keys against the platform's (the default tenant's keys and every
    /// key `audit`'s own chain signs with or trusts) and against each other, as a tenants
    /// reload does ([`crate::tenancy::keys::next_keyring`], with no entry before), and put each
    /// tenant's keys on its chain in `audit` ([`install_chain_keys_on`]). Called once, by the
    /// store's open, after the store requires own keys and before its signer starts and the
    /// full rollback check runs.
    fn install_on<
        A: attenuo_audit::AuditLog
            + attenuo_audit::AuditChainsIn
            + attenuo_audit::AuditTenancy
            + ?Sized,
    >(
        &self,
        audit: &A,
    ) {
        let mut platform = self.default_kids.clone();
        platform.extend(
            self.platform_kids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .cloned(),
        );
        platform.extend(audit.checkpoint_signer_kid());
        platform.extend(audit.checkpoint_trust().kids().map(str::to_owned));
        let read = std::mem::take(
            &mut *self
                .read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let none = crate::tenancy::keys::Keyring::new();
        let mut keyring = self.tenancy.keyring_for(
            &platform,
            &self.metrics,
            &none,
            &none,
            &self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            read,
        );
        let refused = install_chain_keys_on(audit, self.tenancy.import_pins(), &keyring, &none);
        crate::tenancy::imports::hold_in(&mut keyring, refused);
        *self
            .keyring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(keyring));
    }

    /// Hold the tenants of `held`, whose chain the full rollback check at start could not
    /// judge under their keys (`crate::rollback::FullCheck::take_held`): each has no keys
    /// (`tenant_chain_unjudged`), so no routes and no workers, and its chain in `audit` is
    /// signed by nothing, until a reload judges it under the keys it reads.
    #[cfg(feature = "postgres")]
    fn hold<A: attenuo_audit::AuditChainsIn + attenuo_audit::AuditTenancy + ?Sized>(
        &self,
        audit: &A,
        held: std::collections::BTreeMap<TenantId, String>,
    ) {
        if held.is_empty() {
            return;
        }
        let mut slot = self
            .keyring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(keyring) = slot.as_ref() else { return };
        let mut next = (**keyring).clone();
        for (tenant, why) in held {
            let name = tenant.as_str();
            if let Some(k) = next.get(name) {
                let shown = format!(
                    "its audit chain could not be judged against the rollback reference under \
                     its keys at start: {why}; it has no keys until a reload judges it"
                );
                // The keys read and now held, for the cluster's digests (or those an earlier
                // hold kept).
                let held = crate::tenancy::keys::Unjudged::holding(k.keys(), shown);
                let refused = k.replaced(
                    k.issuer_url().to_owned(),
                    Err(crate::tenancy::keys::KeyLoadError::Unjudged(held)),
                );
                next.insert(name.to_owned(), Arc::new(refused));
            }
            close_chain_on(audit, name);
        }
        *slot = Some(Arc::new(next));
    }

    /// The tenants brought in by `attenuo tenant import` ([`crate::tenancy::imports`]), at a
    /// start once the keys are in force and before the state serves: a tenant whose keys hold
    /// a key of an import is held; on SQLite (`writes`) the `tenant.import` records of every
    /// other imported tenant are written; a tenant whose records are not written, or do not
    /// agree with its marker, is held. A Postgres node does not lead yet and writes nothing:
    /// its takeover does. A held tenant has no keys and its chain none (fail closed). Every
    /// other import of the store is checked too. Nothing for a store with no import.
    ///
    /// # Errors
    ///
    /// A store fault reading the imports: the start fails.
    fn check_imports(
        &self,
        audit: &dyn AuditStore,
        writes: bool,
        now: OffsetDateTime,
    ) -> Result<(), attenuo_audit::AuditError> {
        use crate::tenancy::imports::{Imports, Unwritten};
        let imports = Imports::read(audit, self.tenancy.import_pins())?;
        let unwritten = if writes {
            Unwritten::Write(now, &self.tenancy.import_writes)
        } else {
            Unwritten::Hold
        };
        let mut slot = self
            .keyring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(keyring) = slot.as_ref() else {
            return Ok(());
        };
        let mut next = (**keyring).clone();
        let refused = imports.check_keyring(audit, keyring, unwritten);
        for name in crate::tenancy::imports::hold_in(&mut next, refused) {
            close_chain_on(audit, &name);
        }
        imports.note_others(audit, &next, &self.tenancy.import_faults);
        *slot = Some(Arc::new(next));
        Ok(())
    }
}

/// The import markers the config of `state` pins; none without tenancy, so nothing an import
/// left in the store is taken as one.
pub(crate) fn import_pins_of(state: &AppState) -> &attenuo_audit::tenant_import::ImportPins {
    static NONE: attenuo_audit::tenant_import::ImportPins =
        attenuo_audit::tenant_import::ImportPins::none();
    state.tenancy().map_or(&NONE, |t| t.import_pins())
}

/// [`install_chain_keys_on`] the state's own audit log.
#[must_use = "a tenant refused its keys must be held"]
pub(crate) fn install_chain_keys(
    state: &AppState,
    next: &crate::tenancy::keys::Keyring,
    previous: &crate::tenancy::keys::Keyring,
) -> std::collections::BTreeMap<String, crate::tenancy::imports::Refused> {
    install_chain_keys_on(
        &**state.unscoped_audit(),
        import_pins_of(state),
        next,
        previous,
    )
}

/// [`close_chain_on`] the state's own audit log.
pub(crate) fn close_chain(state: &AppState, name: &str) {
    close_chain_on(&**state.unscoped_audit(), name);
}

/// Why a tenant's keys were not put on its chain ([`give_chain_key`]). The tenant must be held
/// and its chain closed ([`close_chain_on`]), in that order when it is served.
#[derive(Debug)]
pub(crate) enum ChainRefusal {
    /// The store refused a key because another chain holds it, which may give it up later in
    /// the same change.
    AnotherChains(crate::tenancy::imports::Refused),
    /// Any other cause: the tenant's import refuses it these keys or could not be read, the
    /// store failed, or it does not serve the chain.
    Refused(crate::tenancy::imports::Refused),
}

impl ChainRefusal {
    /// The refusal of `keys` for the chain of the tenant `name` by the store, for `e`. Logged.
    fn of_store(
        name: &str,
        keys: &Arc<crate::issuer_keys::IssuerKeys>,
        e: &attenuo_audit::AuditError,
    ) -> Self {
        tracing::error!(tenant = %name, error = %e, "the tenant's chain key was not set");
        let refused = crate::tenancy::imports::Refused {
            keys: Arc::clone(keys),
            why: crate::tenancy::keys::KeyLoadError::of_chain(e, keys),
        };
        if matches!(e, attenuo_audit::AuditError::KeyOfAnotherChain(_)) {
            Self::AnotherChains(refused)
        } else {
            Self::Refused(refused)
        }
    }

    /// The keys refused and why, for the hold.
    pub(crate) fn into_refused(self) -> crate::tenancy::imports::Refused {
        match self {
            Self::AnotherChains(r) | Self::Refused(r) => r,
        }
    }
}

/// Put each tenant's keys in force on its audit chain (plan PR 7): a tenant of `next` with
/// keys has its chain signed by its own signing key and trusting its own keys (its JWKS: the
/// signing key and its retired ones, with no ceiling) and, on Postgres, a key it dropped that
/// signed its rows, up to a ceiling stored for its chain (schema 20, which the store adds as
/// the trust is put in force); a tenant with no keys, and a
/// tenant of `previous` that `next` no longer holds, has its chain signed by nothing and
/// trusting nothing (fail closed). The default tenant's chain is the store's, never touched
/// here.
///
/// The store refuses a key another chain still holds
/// ([`attenuo_audit::AuditChainsIn::chain_check_kids`]), so the tenants gone and the tenants
/// with no keys go first, and a tenant refused because the key it gets is still another's (a
/// key that moves between tenants in one change, after the checks of the keyring) goes again
/// once the others are in.
///
/// Every tenant whose chain did not take its keys, whatever the cause, is answered by name, and
/// the caller holds it: after this step a tenant is signed by its own keys on its own chain, or
/// held. The chain of one refused is closed here, unless the tenant kept its entry of
/// `previous` (it may be served now): that chain is left to the caller, who takes the tenant's
/// keys away first ([`crate::tenancy::hold_refused`]).
///
/// The store is asked for all tenants at once ([`attenuo_audit::AuditChainsIn::chains_give_keys`]),
/// and its tenancy facts are read once in each pass, so on Postgres this step sends a few
/// statements for each 256 tenants. A tenant brought in by an import has a few more of its own.
#[must_use = "a tenant refused its keys must be held"]
pub(crate) fn install_chain_keys_on<
    A: attenuo_audit::AuditChainsIn + attenuo_audit::AuditTenancy + ?Sized,
>(
    audit: &A,
    pins: &attenuo_audit::tenant_import::ImportPins,
    next: &crate::tenancy::keys::Keyring,
    previous: &crate::tenancy::keys::Keyring,
) -> std::collections::BTreeMap<String, crate::tenancy::imports::Refused> {
    use attenuo_audit::GiveKeys;
    let of = |name: &str| TenantId::parse(name).ok().filter(|t| !t.is_default());
    let mut refused = std::collections::BTreeMap::new();
    let mut gone: Vec<(&String, TenantId)> = previous
        .keys()
        .filter(|n| !next.contains_key(*n))
        .filter_map(|n| Some((n, of(n)?)))
        .collect();
    let mut pending = Vec::new();
    for (name, entry) in next {
        let Some(tenant) = of(name) else { continue };
        match entry.keys() {
            Ok(keys) => {
                let kept = previous.get(name).is_some_and(|p| Arc::ptr_eq(p, entry));
                pending.push((name, tenant, keys, kept));
            }
            Err(_) => gone.push((name, tenant)),
        }
    }
    let closing = gone.iter().map(|(_, tenant)| GiveKeys {
        tenant: tenant.clone(),
        keys: None,
        kept: false,
    });
    let closed = audit.chains_give_keys(closing.collect());
    for ((name, _), closed) in gone.iter().zip(closed) {
        if let Err(e) = closed {
            chain_not_closed(name, &e);
        }
    }
    while !pending.is_empty() {
        let before = pending.len();
        // Not read: each tenant then reads them itself, and is answered with its own error.
        let facts = attenuo_audit::key_step(|| audit.tenancy_facts())
            .inspect_err(|e| {
                tracing::warn!(
                    error = %e,
                    "the store's tenancy facts could not be read for all tenants at once"
                );
            })
            .ok();
        // Every import of the pass is judged before a chain of it gets its keys. One refused here
        // is closed in its place among the others.
        let mut giving = Vec::with_capacity(before);
        let mut chains = Vec::with_capacity(before);
        for (name, tenant, keys, kept) in pending {
            match chain_trust_of(audit, facts.as_ref(), pins, &tenant, &keys) {
                Ok(trust) => {
                    chains.push(GiveKeys {
                        tenant: tenant.clone(),
                        keys: Some((keys.issuer.detached_signer(), trust)),
                        kept,
                    });
                    giving.push((name, tenant, keys, kept));
                }
                Err(why) => {
                    if !kept {
                        chains.push(GiveKeys {
                            tenant: tenant.clone(),
                            keys: None,
                            kept,
                        });
                        giving.push((name, tenant, Arc::clone(&keys), kept));
                    }
                    refused.insert(name.clone(), crate::tenancy::imports::Refused { keys, why });
                }
            }
        }
        let mut again = std::collections::BTreeMap::new();
        pending = Vec::new();
        let given = audit.chains_give_keys(chains);
        for (one, given) in giving.into_iter().zip(given) {
            let (name, _, keys, _) = &one;
            if refused.contains_key(*name) {
                if let Err(e) = given {
                    chain_not_closed(name, &e);
                }
                continue;
            }
            match given.map_err(|e| ChainRefusal::of_store(name, keys, &e)) {
                Ok(()) => {}
                Err(ChainRefusal::Refused(why)) => {
                    refused.insert((*name).clone(), why);
                }
                Err(ChainRefusal::AnotherChains(why)) => {
                    again.insert((*name).clone(), why);
                    pending.push(one);
                }
            }
        }
        if pending.len() == before {
            refused.extend(again);
            break;
        }
    }
    refused
}

/// Take the keys of `name`'s chain away: it is signed by nothing and trusts nothing (fail
/// closed). A failure is logged; the caller has the tenant held or gone, so nothing is served
/// with the chain either way.
pub(crate) fn close_chain_on<A: attenuo_audit::AuditChainsIn + ?Sized>(audit: &A, name: &str) {
    let Ok(tenant) = TenantId::parse(name) else {
        return;
    };
    if tenant.is_default() {
        return;
    }
    let unset = audit.chain_set_signer(&tenant, None).map(drop);
    let untrusted = audit.chain_apply_trust(&tenant, attenuo_audit::CheckpointTrust::default());
    for e in [unset, untrusted].into_iter().filter_map(Result::err) {
        chain_not_closed(name, &e);
    }
}

fn chain_not_closed(name: &str, e: &attenuo_audit::AuditError) {
    tracing::error!(tenant = %name, error = %e, "the tenant's chain keys were not taken away");
}

/// The trust of the chain of `tenant` under `keys`: its own keys and, for a tenant brought in
/// by `attenuo tenant import`, the keys of its source again, from its import marker, which must
/// be the one `pins` names, marked as a source's: they vouch for its imported section only
/// ([`crate::tenancy::imports`]). Reads the store and changes nothing; `facts` are the store's
/// tenancy facts when the caller read them for many tenants.
///
/// # Errors
///
/// Why the tenant's import refuses it these keys: its chain, marker and records do not agree
/// or cannot be read, or the keys hold one of its source's keys.
pub(crate) fn chain_trust_of<A: attenuo_audit::AuditTenancy + ?Sized>(
    audit: &A,
    facts: Option<&attenuo_audit::TenancyFacts>,
    pins: &attenuo_audit::tenant_import::ImportPins,
    tenant: &TenantId,
    keys: &crate::issuer_keys::IssuerKeys,
) -> Result<attenuo_audit::CheckpointTrust, crate::tenancy::keys::KeyLoadError> {
    use crate::tenancy::imports::{held_for, own_source_key, source_keys};
    let source = source_keys(audit, facts, pins, tenant, &keys.checkpoint_keys).map_err(|e| {
        tracing::error!(
            tenant = %tenant,
            error = %e,
            "the tenant's import does not agree with its marker or cannot be read: the tenant is \
             held and its chain has no key"
        );
        held_for(e, keys)
    })?;
    let own = attenuo_audit::CheckpointTrust::of_keys(&keys.checkpoint_keys);
    let Some(source) = source else {
        return Ok(own);
    };
    if crate::tenancy::keys::kids_of(keys)
        .iter()
        .any(|kid| source.kids.contains(kid))
    {
        tracing::error!(
            tenant = %tenant,
            code = attenuo_audit::tenant_import::TENANT_KEY_IMPORTED,
            "the tenant's keys hold a key of the store it was imported from: the tenant is held \
             and its chain has no key"
        );
        return Err(own_source_key());
    }
    Ok(own.with_source_keys(&source.keys))
}

/// Put `keys` on the chain of the tenant `name`: the signer, then the trust
/// ([`chain_trust_of`]). With `kept` (the tenant keeps its entry, so `keys` are the object its
/// chain was given before) a chain those keys sign already keeps its signer, and only its trust
/// is put in force again: a tenant that keeps its keys never loses its signer here. Keys read
/// again always set the signer, also under the same `kid`: the signer in force belongs to the
/// object they replace.
///
/// # Errors
///
/// [`ChainRefusal`], for every outcome but success: the import refuses the keys, the store
/// failed or does not serve the chain, or another chain holds a key. The chain may then have
/// no signer, or a signer the store trusts alone: the caller holds the tenant, then closes the
/// chain ([`close_chain_on`]).
pub(crate) fn give_chain_key<
    A: attenuo_audit::AuditChainsIn + attenuo_audit::AuditTenancy + ?Sized,
>(
    audit: &A,
    pins: &attenuo_audit::tenant_import::ImportPins,
    name: &str,
    keys: &Arc<crate::issuer_keys::IssuerKeys>,
    kept: bool,
) -> Result<(), ChainRefusal> {
    let Ok(tenant) = TenantId::parse(name) else {
        return Ok(());
    };
    if tenant.is_default() {
        return Ok(());
    }
    let trust = chain_trust_of(audit, None, pins, &tenant, keys).map_err(|why| {
        let keys = Arc::clone(keys);
        ChainRefusal::Refused(crate::tenancy::imports::Refused { keys, why })
    })?;
    // The signer first: a chain first given keys trusts its signer from the start, so it
    // never has an entry with no signer (which would read as a chain with no key).
    let signer = keys.issuer.detached_signer();
    let signed = kept && audit.chain_signer_kid(&tenant).as_deref() == Some(&signer.kid());
    let set = if signed {
        Ok(())
    } else {
        audit.chain_set_signer(&tenant, Some(signer)).map(drop)
    };
    set.and_then(|()| audit.chain_apply_trust(&tenant, trust))
        .map_err(|e| ChainRefusal::of_store(name, keys, &e))
}

pub(crate) fn write_private_key(path: &Path, pem: &str) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating issuer key {}", path.display()))?;
    std::io::Write::write_all(&mut f, pem.as_bytes())?;
    Ok(())
}

/// Build the default tenant's policy engine within `bounds` (none with tenancy off), and return
/// the hex SHA-256 of the policy file text it loaded, and the digest of the settings only a start
/// reads ([`crate::config::start_digest`]), which has the texts of the catalog and the schema the
/// engine was made from.
///
/// The files are read here (not by the builder) so the digests are of exactly the texts the
/// engine holds.
pub(crate) fn build_engine(
    config: &Config,
    bounds: &PolicyBounds,
) -> anyhow::Result<(PolicyEngine, Option<String>, String)> {
    let inputs = PolicyInputs::read(config, crate::tenant::DEFAULT_TENANT, bounds)?;
    let files = crate::config::start_digest::PolicyFiles {
        catalog: inputs.catalog_text.as_deref(),
        schema: inputs.schema_text.as_deref(),
    };
    let config_digest = crate::config::start_digest::start_digest(config, files);
    let (engine, policies_sha256) = inputs.build_and_log()?;
    Ok((engine, policies_sha256, config_digest))
}

/// What the platform puts on a tenant's policy set with tenancy on (ADR-0039 section 5): the
/// largest policy file, the platform guard, and the reservation of the guard's policy ids.
/// The default value, with tenancy off, puts nothing: the engine is built as before.
#[derive(Debug, Clone, Default)]
pub(crate) struct PolicyBounds {
    /// The largest policy file in bytes (`[tenancy] max_policy_bytes`, as the tenant's caps
    /// lower it), checked before the text is parsed; `None`: no bound.
    pub(crate) max_bytes: Option<u64>,
    /// The most checks the policies, and the guard, may take against the tenant's schema
    /// (`[tenancy] max_policy_checks`, as the tenant's caps lower it), counted before Cedar
    /// validates them; `None`: no bound.
    pub(crate) max_checks: Option<u64>,
    /// The platform guard in force, put with the engine (validated against its schema).
    pub(crate) guard: Option<Arc<attenuo_policy::Guard>>,
    /// Refuse a policy id only the guard may use (`platform:`) in the tenant's set.
    pub(crate) reserve_platform_ids: bool,
}

impl PolicyBounds {
    /// The bounds of a tenant's engine with tenancy on: its caps' `max_policy_bytes` and
    /// `max_policy_checks`, `guard`, and the guard's ids reserved.
    pub(crate) fn of_caps(
        caps: &crate::config::TenantCaps,
        guard: Option<Arc<attenuo_policy::Guard>>,
    ) -> Self {
        Self {
            max_bytes: Some(caps.max_policy_bytes),
            max_checks: Some(caps.max_policy_checks),
            guard,
            reserve_platform_ids: true,
        }
    }

    /// [`PolicyBounds::of_caps`] with the guard of `registry` in force now.
    pub(crate) fn tenancy(
        caps: &crate::config::TenantCaps,
        registry: &crate::tenant::TenantRegistry,
    ) -> Self {
        Self::of_caps(caps, registry.guard())
    }

    /// The bounds of `state`'s default tenant: [`PolicyBounds::tenancy`] with the platform's
    /// caps with tenancy on, none without.
    pub(crate) fn of_default(state: &AppState) -> Self {
        match state.tenancy() {
            Some(t) => Self::tenancy(t.caps(), state.tenants()),
            None => PolicyBounds::default(),
        }
    }

    /// Refuse a policy text of `len` bytes above [`max_bytes`](Self::max_bytes), before it is
    /// parsed.
    ///
    /// # Errors
    ///
    /// When it is larger; the message names the size and the bound, never the text.
    pub(crate) fn check_size(&self, what: &str, len: u64) -> anyhow::Result<()> {
        match self.max_bytes {
            Some(max) if len > max => anyhow::bail!(
                "{what} is {len} bytes, above max_policy_bytes ({max}): the policies are not \
                 parsed"
            ),
            _ => Ok(()),
        }
    }
}

/// What [`read_policy_bounded`] read.
#[derive(Debug)]
pub(crate) enum BoundedRead {
    /// The file's text, within the bound.
    Text(String),
    /// The file is larger than the bound: its size, or at least one byte over the bound when
    /// it grew while it was read. Nothing of it is kept.
    TooLarge(u64),
}

/// Read the policy file at `path` through one open handle, at most `max` bytes (plan PR 9):
/// what the path names must be a regular file before it is opened (a FIFO or a device is
/// refused, never opened), the open does not block, its size is checked from the open handle
/// before anything is read, and the read stops one byte past the bound, so a file that grows
/// meanwhile is never read whole. Blocking.
///
/// # Errors
///
/// When it cannot be opened or read, is not a regular file, or is not UTF-8.
pub(crate) fn read_policy_bounded(path: &Path, max: u64) -> std::io::Result<BoundedRead> {
    use std::io::Read as _;
    let not_regular =
        || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    // What the path names first, with nothing opened: a FIFO or a device is refused before an
    // open could block. Then the open does not block either, and the handle is checked again.
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let file = crate::tenancy::paths::open_nonblocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    if meta.len() > max {
        return Ok(BoundedRead::TooLarge(meta.len()));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Ok(BoundedRead::TooLarge(bytes.len() as u64));
    }
    String::from_utf8(bytes)
        .map(BoundedRead::Text)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"))
}

/// [`build_engine`] for the tenant `tenant`: its name is `context.attenuo_tenant` in every
/// request the engine builds (ADR-0039 section 3, "Naming in Cedar"), with `bounds` (the
/// largest policy file, the platform guard and the reservation of its ids; none with tenancy
/// off). Every engine a tenant decides with is built here, but for the default tenant's
/// ([`build_engine`]): each carries the guard in force when it was built.
pub(crate) fn build_engine_for(
    config: &Config,
    tenant: &str,
    bounds: &PolicyBounds,
) -> anyhow::Result<(PolicyEngine, Option<String>)> {
    PolicyInputs::read(config, tenant, bounds)?.build_and_log()
}

/// Everything the build of a policy engine reads. [`PolicyInputs::build`] has nothing else to
/// build from, and [`PolicyInputs::key`] names every field, so an input added here and left out
/// of the key does not compile.
#[derive(Debug)]
pub(crate) struct PolicyInputs {
    /// The tenant's name (`context.attenuo_tenant`).
    tenant: String,
    /// The `[policy]` section: the inline catalog, the user attributes and every switch.
    section: crate::config::PolicySection,
    /// The effective catalog, made from the section and `catalog_text`.
    catalog: attenuo_policy::ToolCatalog,
    /// The text of `catalog_path`.
    pub(crate) catalog_text: Option<String>,
    /// The text of `schema_path`; `None`: [`attenuo_policy::DEFAULT_SCHEMA`].
    pub(crate) schema_text: Option<String>,
    /// The text of `policies_path`.
    pub(crate) policies_text: Option<String>,
    /// The size bound, the platform guard and the reservation of its ids.
    bounds: PolicyBounds,
}

impl PolicyInputs {
    /// Read the files `config`'s `[policy]` names, each once. Blocking.
    ///
    /// # Errors
    ///
    /// When a file cannot be read, the catalog file does not parse, or the policy file is
    /// larger than `bounds` allows.
    pub(crate) fn read(
        config: &Config,
        tenant: &str,
        bounds: &PolicyBounds,
    ) -> anyhow::Result<Self> {
        let section = &config.policy;
        let (catalog, catalog_text) = section.read_catalog()?;
        let schema_text = match &section.schema_path {
            Some(path) => Some(
                crate::tenancy::files::read_to_string(path)
                    .with_context(|| format!("[policy] schema_path: reading {}", path.display()))?,
            ),
            None => None,
        };
        let policies_text = match &section.policies_path {
            Some(path) => {
                let text = crate::tenancy::files::read_to_string(path)
                    .with_context(|| format!("loading policies: reading {}", path.display()))?;
                // The bound before the text is parsed.
                bounds.check_size("[policy] policies_path", text.len() as u64)?;
                Some(text)
            }
            None => None,
        };
        Ok(Self {
            tenant: tenant.to_owned(),
            section: section.clone(),
            catalog,
            catalog_text,
            schema_text,
            policies_text,
            bounds: bounds.clone(),
        })
    }

    /// The tenant the engine is for.
    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The SHA-256 of every input, each with its length: two builds with the same key are the
    /// same build. Of each file it takes the text that was read, never a size or a time.
    /// `None` when the section cannot be written as JSON (a path that is not UTF-8): such a
    /// build is like no other.
    pub(crate) fn key(&self) -> Option<[u8; 32]> {
        // Every field by name, with no `..`: see the type.
        let Self {
            tenant,
            section,
            // Made from `section` and `catalog_text`.
            catalog: _,
            catalog_text,
            schema_text,
            policies_text,
            bounds,
        } = self;
        let PolicyBounds {
            max_bytes,
            max_checks,
            guard,
            reserve_platform_ids,
        } = bounds;
        let section = serde_json::to_vec(section).ok()?;
        let max_bytes = max_bytes.map(u64::to_be_bytes);
        let max_checks = max_checks.map(u64::to_be_bytes);
        let mut h = sha2::Sha256::new();
        for part in [
            Some(tenant.as_bytes()),
            Some(section.as_slice()),
            catalog_text.as_deref().map(str::as_bytes),
            schema_text.as_deref().map(str::as_bytes),
            Some(attenuo_policy::DEFAULT_SCHEMA.as_bytes()),
            policies_text.as_deref().map(str::as_bytes),
            max_bytes.as_ref().map(<[u8; 8]>::as_slice),
            max_checks.as_ref().map(<[u8; 8]>::as_slice),
            guard.as_deref().map(|g| g.text().as_bytes()),
            Some(&[u8::from(*reserve_platform_ids)]),
        ] {
            match part {
                None => h.update([0]),
                Some(bytes) => {
                    h.update([1]);
                    h.update((bytes.len() as u64).to_be_bytes());
                    h.update(bytes);
                }
            }
        }
        Some(h.finalize().into())
    }

    /// [`build`](Self::build), and log what is loaded and its warnings.
    ///
    /// # Errors
    ///
    /// As [`build`](Self::build).
    pub(crate) fn build_and_log(self) -> anyhow::Result<(PolicyEngine, Option<String>)> {
        let (tenant, section) = (self.tenant.clone(), self.section.clone());
        log_policy_section(&tenant, &section);
        let (engine, digest) = self.build()?;
        log_engine(&tenant, &engine, digest.as_deref());
        Ok((engine, digest))
    }

    /// Build the engine, with the SHA-256 of the policy text. Logs nothing: a caller that may
    /// build the same policies again and again logs them itself ([`log_policies`]) when it puts
    /// new ones in force.
    ///
    /// # Errors
    ///
    /// When a user attribute's type is unknown, or the catalog, the schema, the policies or
    /// the guard do not build.
    pub(crate) fn build(self) -> anyhow::Result<(PolicyEngine, Option<String>)> {
        let Self {
            tenant,
            section,
            catalog,
            catalog_text: _,
            schema_text,
            policies_text,
            bounds,
        } = self;
        let mut builder = PolicyEngineBuilder::new()
            .with_tenant(&tenant)
            .with_platform_ids_reserved(bounds.reserve_platform_ids)
            .with_max_policy_checks(bounds.max_checks)
            .with_catalog(catalog)
            .with_unknown_tools(section.unknown_tools)
            .with_legacy_bare_actions(section.legacy_bare_actions)
            .with_annotation_import(section.import_annotations)
            .with_track_usage(section.track_usage);
        if let Some(base) = &schema_text {
            builder = builder.with_schema_str(base);
        }
        let user_attrs = attenuo_policy::parse_user_attributes(&section.user_attributes)
            .map_err(|e| anyhow::anyhow!("[policy] {e}"))?;
        for (name, ty) in user_attrs {
            builder = builder.with_user_attr(name, ty);
        }
        let digest = match &policies_text {
            Some(text) => {
                builder = builder.with_policies_str(text);
                Some(hex::encode(sha2::Sha256::digest(text.as_bytes())))
            }
            None => None,
        };
        if let Some(guard) = &bounds.guard {
            builder = builder.with_platform_guard(Arc::clone(guard));
        }
        let engine = builder.build().context("loading policies")?;
        Ok((engine, digest))
    }
}

/// Log what [`PolicyInputs::build_and_log`] logs of a build of `section` that gave `engine` from
/// the policy text whose SHA-256 is `sha256`: for a caller that used [`PolicyInputs::build`] and
/// has put the engine in force.
pub(crate) fn log_policies(
    tenant: &str,
    section: &crate::config::PolicySection,
    engine: &PolicyEngine,
    sha256: Option<&str>,
) {
    log_policy_section(tenant, section);
    log_engine(tenant, engine, sha256);
}

/// The log lines of a policy load that `[policy]` alone gives.
fn log_policy_section(tenant: &str, section: &crate::config::PolicySection) {
    if let Some(path) = &section.schema_path {
        tracing::info!(tenant, path = %path.display(), "custom base schema");
    }
    if section.legacy_bare_actions {
        tracing::warn!(
            tenant,
            "[policy] legacy_bare_actions = true is deprecated: policies name actions as \
             Action::\"<tool>\", which matches that tool on every server (SR-13). Rewrite \
             them as Action::\"<server>/<tool>\" (`attenuo policy lint` lists them) and \
             remove the switch"
        );
    }
    match section.unknown_tools {
        attenuo_policy::UnknownTools::Deny => {}
        attenuo_policy::UnknownTools::Sensitive => tracing::info!(
            tenant,
            "[policy] unknown_tools = \"sensitive\": tools missing from the catalog are \
             evaluated as sensitive"
        ),
        attenuo_policy::UnknownTools::Allow => tracing::warn!(
            tenant,
            "[policy] unknown_tools = \"allow\": tools missing from the catalog are \
             evaluated as neither readonly nor sensitive, so forbids keyed on \
             resource.sensitive do not apply to them"
        ),
    }
    if section.policies_path.is_none() {
        tracing::warn!(
            tenant,
            "policy.policies_path is not set; no policies are loaded and every call is denied"
        );
    }
}

/// The log lines of a policy load that the built `engine` gives: the warnings of its
/// validation, and what is loaded.
fn log_engine(tenant: &str, engine: &PolicyEngine, sha256: Option<&str>) {
    for w in engine.validation_warnings() {
        tracing::warn!(tenant, warning = %w, "policy validation warning");
    }
    if let Some(warning) = engine.policy_cost_warning() {
        tracing::warn!(tenant, %warning, "policy cost warning");
    }
    let heaviest = engine.heaviest_policy();
    tracing::info!(
        tenant,
        policies = ?engine.policy_ids(),
        heaviest_policy = heaviest.as_ref().map(|h| h.policy_id.as_str()),
        heaviest_units_per_byte = heaviest.as_ref().map(|h| h.units_per_byte),
        sha256 = ?sha256,
        run_usage = ?engine.usage_tracking_reasons(),
        "policies loaded"
    );
}

/// A file sink on the same filesystem as the SQLite log does not get the checkpoints off the
/// host's disk; say so (SR-21).
fn warn_if_same_mount(sink_path: &Path, sqlite_path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sqlite_path == ":memory:" {
            return;
        }
        let dir = |p: &Path| {
            p.parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf()
        };
        let dev = |p: &Path| std::fs::metadata(p).ok().map(|m| m.dev());
        if let (Some(a), Some(b)) = (dev(&dir(sink_path)), dev(&dir(Path::new(sqlite_path)))) {
            if a == b {
                tracing::warn!(
                    sink = %sink_path.display(),
                    sqlite = sqlite_path,
                    "[audit.sink] path is on the same filesystem as the audit log: an attacker \
                     who can rewrite the log can rewrite this file too. Put it on another mount \
                     and ship it off the host"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (sink_path, sqlite_path);
}

/// Read the previous process's DPoP liveness marker, write this one's, and start the thread
/// that keeps it ahead of the clock (`crate::dpop`, "Restart fence"). The marker is read before
/// the first write, which may replace it. A failed first write stops the start-up.
fn restart_fence(
    dpop: crate::dpop::Dpop,
    leases: &Arc<dyn ServerStore>,
    clock: Arc<dyn attenuo_core::Clock>,
) -> anyhow::Result<(crate::dpop::Dpop, crate::dpop::LivenessHeartbeat)> {
    use crate::dpop::{
        Liveness, LivenessHeartbeat, LIVENESS_HEARTBEAT_SECONDS, LIVENESS_LEAD_SECONDS,
    };
    let previous = leases
        .dpop_max_iat()
        .context("reading the DPoP liveness marker")?;
    let store = Arc::downgrade(leases);
    let write: crate::dpop::MarkerWrite = Box::new(move |until| {
        let store = store
            .upgrade()
            .ok_or_else(|| "the lease store is closed".to_owned())?;
        store.extend_dpop_max_iat(until).map_err(|e| e.to_string())
    });
    let now = clock.now_utc().unix_timestamp();
    let skew = dpop.future_skew_seconds();
    let liveness = Arc::new(
        Liveness::start(write, skew, now)
            .map_err(|e| anyhow::anyhow!("writing the DPoP liveness marker: {e}"))?,
    );
    if let Some(marker) = previous {
        let refused_for = marker.saturating_add(1).saturating_sub(now);
        // A marker no running server would have written: the clock was stepped back, or was
        // ahead when the marker was written (a VM resumed with a wrong clock, say).
        let normal = LIVENESS_LEAD_SECONDS
            .saturating_add(i64::try_from(skew).unwrap_or(i64::MAX))
            .saturating_add(60);
        if refused_for > normal {
            tracing::error!(
                marker,
                seconds = refused_for,
                "the DPoP liveness marker in this database is far ahead of the clock: every \
                 DPoP proof is refused (invalid_dpop_proof) until the clock passes it. If the \
                 clock is right now, stop the server, delete the marker (sqlite3 <sqlite_path> \
                 \"DELETE FROM audit_meta WHERE key = 'dpop_max_iat'\") and start again; that \
                 start is then not fenced"
            );
        } else if refused_for > 0 {
            tracing::warn!(
                marker,
                seconds = refused_for,
                "a server used this database moments ago: DPoP proofs with iat at or before \
                 `marker` are refused with invalid_dpop_proof (the restart fence), for about \
                 `seconds` more; /readyz answers 503 until then"
            );
        }
    }
    let period = std::time::Duration::from_secs(LIVENESS_HEARTBEAT_SECONDS.unsigned_abs());
    let heartbeat = LivenessHeartbeat::spawn(liveness.clone(), clock, period, None)
        .context("starting the DPoP liveness thread")?;
    Ok((dpop.with_restart_fence(previous, liveness), heartbeat))
}

/// The DPoP liveness marker of a node with a leader lease (Postgres): nothing is read or
/// written now, since the node may not lead. Each takeover reads the marker the last leader
/// left, refuses every proof with `iat` at or before it, and writes this node's
/// ([`crate::takeover`]); the heartbeat then keeps it ahead of the clock while the node serves.
/// No proof is accepted before the first write.
fn leader_liveness(
    dpop: crate::dpop::Dpop,
    leases: &Arc<dyn ServerStore>,
    clock: Arc<dyn attenuo_core::Clock>,
    gate: &crate::cluster::Workers,
) -> anyhow::Result<(crate::dpop::Dpop, crate::dpop::LivenessHeartbeat)> {
    use crate::dpop::{Liveness, LivenessHeartbeat, LIVENESS_HEARTBEAT_SECONDS};
    let store = Arc::downgrade(leases);
    let write: crate::dpop::MarkerWrite = Box::new(move |until| {
        let store = store
            .upgrade()
            .ok_or_else(|| "the lease store is closed".to_owned())?;
        store.extend_dpop_max_iat(until).map_err(|e| e.to_string())
    });
    let liveness = Arc::new(Liveness::unwritten(write, dpop.future_skew_seconds()));
    let period = std::time::Duration::from_secs(LIVENESS_HEARTBEAT_SECONDS.unsigned_abs());
    let heartbeat = LivenessHeartbeat::spawn(liveness.clone(), clock, period, Some(gate.clone()))
        .context("starting the DPoP liveness thread")?;
    Ok((dpop.with_restart_fence(None, liveness), heartbeat))
}

/// How the lanes of the tenants' chains read the anchors that no delivery is known of
/// ([`crate::sink::CheckpointSink::on_lane_start`]): what the job of `sink::owed` would queue of
/// them. Weak, so the sink's threads do not keep the store alive.
fn read_lanes_anchors(sink: &crate::sink::CheckpointSink, audit: &Arc<dyn AuditStore>) {
    let weak = Arc::downgrade(audit);
    sink.on_lane_start(move |tenants| {
        let Some(audit) = weak.upgrade() else {
            return tenants.iter().map(|_| Ok(Vec::new())).collect();
        };
        // The keys of the default chain, which is not asked about.
        let none = attenuo_audit::CheckpointKeys::default();
        lanes_owed(tenants, |chains| {
            let owed = attenuo_audit::BackgroundJob::Delivery
                .run(|| audit.chains_owed(chains, &none))
                .map_err(|e| e.to_string())?;
            Ok(owed
                .into_iter()
                .map(|of| of.map_err(|e| e.to_string()))
                .collect())
        })
    });
}

/// The anchors each of `tenants`' chains is owed, in that order. `read` is asked once, for the
/// names that are a chain's, and answers for each of them in their order, or fails for all. A
/// name that is no chain's fails for its own lane only: the others are read without it.
fn lanes_owed(
    tenants: &[String],
    read: impl FnOnce(
        &[attenuo_core::tenant::TenantId],
    ) -> Result<Vec<Result<attenuo_audit::ChainOwed, String>>, String>,
) -> Vec<Result<Vec<attenuo_audit::Anchor>, String>> {
    let named: Vec<Result<_, String>> = tenants
        .iter()
        .map(|t| attenuo_audit::stored_chain_tenant(t).map_err(|e| e.to_string()))
        .collect();
    let chains: Vec<_> = named.iter().filter_map(|n| n.clone().ok()).collect();
    let mut owed = read(&chains).map(Vec::into_iter);
    named
        .into_iter()
        .map(|n| {
            n?;
            match &mut owed {
                Ok(owed) => match owed.next() {
                    Some(Ok(of)) => Ok(of.anchors.into_iter().map(|a| a.anchor).collect()),
                    Some(Err(e)) => Err(e),
                    None => Err("the read gave no answer for this chain".into()),
                },
                // None of them was read: each lane asks again.
                Err(e) => Err(e.clone()),
            }
        })
        .collect()
}

/// `[audit.sink]` on a node with a leader lease: the queue delivers only in the term the node
/// serves, and at each new term ships first what the log says is owed (the prune anchors not
/// recorded as delivered, and the newest checkpoint, which the last leader may have queued and
/// not delivered), read under that term's scope. A delivered anchor is recorded when this
/// node's store allows it.
fn gate_checkpoint_sink(
    sink: &crate::sink::CheckpointSink,
    audit: &Arc<dyn AuditStore>,
    gate: &crate::cluster::Workers,
    clock: Arc<dyn attenuo_core::Clock>,
    durable: Option<DeliveredThrough>,
) {
    use attenuo_audit::{ShippedAnchor, ShippedCheckpoint};
    let public_url = sink.public_url();
    let weak = Arc::downgrade(audit);
    sink.on_new_term(move || {
        let Some(audit) = weak.upgrade() else {
            return Vec::new();
        };
        // The newest checkpoint is read before the anchors, which go first: a prune that commits
        // between the reads then has its anchor among them when the checkpoint of its record is.
        let newest = audit.checkpoints_before(u64::MAX, 1);
        let delivered = durable.as_ref().and_then(|d| d());
        let mut owed = Vec::new();
        match audit.unshipped_anchors() {
            Ok(anchors) => owed.extend(anchors.iter().map(|a| {
                crate::sink::Shipped::Anchor(ShippedAnchor::new(&a.anchor, public_url.clone()))
            })),
            Err(e) => {
                tracing::error!(error = %e, "[audit.sink] the prune anchors not yet shipped could not be read");
            }
        }
        // The newest checkpoint, unless a delivery of it (or of a later one) is recorded: then
        // the sink holds it already, and it is not shipped at every term (plan PR 8).
        match newest {
            Ok(cps) => owed.extend(
                cps.iter()
                    .filter(|cp| not_delivered(cp.seq, delivered))
                    .map(|cp| {
                        crate::sink::Shipped::Checkpoint(ShippedCheckpoint::new(
                            cp,
                            public_url.clone(),
                        ))
                    }),
            ),
            Err(e) => {
                tracing::error!(error = %e, "[audit.sink] the newest checkpoint could not be read");
            }
        }
        if !owed.is_empty() {
            tracing::info!(
                items = owed.len(),
                "[audit.sink] a new term: shipping again what the log says may not be delivered"
            );
        }
        owed
    });
    let weak = Arc::downgrade(audit);
    sink.on_anchor_delivered(move |a| {
        let Some(audit) = weak.upgrade() else { return };
        // The sink's thread is background work: on Postgres it takes the delivery job's own
        // connection, not a place of the tenant whose anchor it marks.
        let marked = attenuo_audit::BackgroundJob::Delivery
            .run(|| mark_anchor_shipped(audit.as_ref(), a, clock.now_utc()));
        if let Err(e) = marked {
            // Still owed at the next run of `sink::owed`, unless its delivery row was written,
            // which counts as well. That run records it again in this term; a later term ships
            // it again, and a second copy is harmless.
            tracing::warn!(error = %e, through_seq = a.through_seq, "recording an anchor's delivery failed");
        }
    });
    read_lanes_anchors(sink, audit);
    sink.gate(gate.clone());
}

/// Record that the sink delivered the anchor `a`, on the chain it names (plan PR 5, part 5c):
/// a tenant's anchor is marked in that tenant's chain, never in the default chain's.
fn mark_anchor_shipped(
    audit: &dyn AuditStore,
    a: &attenuo_audit::Anchor,
    at: time::OffsetDateTime,
) -> Result<(), attenuo_audit::AuditError> {
    match a.tenant.as_deref() {
        None => audit.mark_anchor_shipped(a.through_seq, at),
        Some(t) => {
            let tenant = attenuo_audit::stored_chain_tenant(t).map_err(|e| {
                attenuo_audit::AuditError::ChainNotServed(format!("the anchor's tenant: {e}"))
            })?;
            audit
                .chain_retention(&tenant)?
                .mark_anchor_shipped(a.through_seq, at)
        }
    }
}

/// The highest checkpoint seq whose delivery the database records (Postgres), when it can be
/// read.
type DeliveredThrough = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Whether the checkpoint at `seq` is shipped again at a new term: no delivery of it, or of a
/// later one, is recorded (`delivered`, the highest recorded seq).
fn not_delivered(seq: u64, delivered: Option<u64>) -> bool {
    delivered.is_none_or(|d| d < seq)
}

/// Record each item the sink delivers in `checkpoint_deliveries` (Postgres, plan PR 8), so
/// that every node reads it: the prune guard, the anchors shipped, the rollback check, and
/// what a new leader ships again. Answers how to read the newest recorded delivery back. Weak,
/// so the sink's thread does not keep the store alive.
#[cfg(feature = "postgres")]
fn record_deliveries(
    sink: &crate::sink::CheckpointSink,
    leadership: &crate::cluster::Leadership,
) -> Option<DeliveredThrough> {
    use attenuo_audit::postgres::DeliveryKind;
    let audit = leadership.cluster_store()?.audit()?;
    let weak = Arc::downgrade(audit);
    sink.on_delivered(move |item| {
        let Some(audit) = weak.upgrade() else { return };
        let (kind, seq, digest) = match item {
            crate::sink::Shipped::Checkpoint(c) => (
                DeliveryKind::Checkpoint,
                c.checkpoint.seq,
                c.checkpoint.head_hash.as_str(),
            ),
            crate::sink::Shipped::Anchor(a) => (
                DeliveryKind::Anchor,
                a.anchor.through_seq,
                a.anchor.through_hash.as_str(),
            ),
        };
        // A tenant's item is recorded on its own chain (plan PR 5, part 5c), and so is the
        // platform chain's.
        let chain = match item.tenant().map(attenuo_audit::stored_chain_tenant) {
            None => attenuo_audit::ChainRef::default_chain(),
            Some(Ok(t)) => attenuo_audit::ChainRef::of(&t),
            Some(Err(e)) => {
                tracing::warn!(error = %e, seq, "a delivered item names no chain this version keeps");
                return;
            }
        };
        let recorded = attenuo_audit::BackgroundJob::Delivery
            .run(|| audit.record_delivery_in(&chain, kind, seq, digest));
        if let Err(e) = recorded {
            // Not recorded: the prune guard waits until the next run of `sink::owed` records
            // it, or for a later delivery. A new leader ships it again; a second copy is
            // harmless.
            tracing::warn!(error = %e, seq, "recording a delivery of the checkpoint sink failed");
        }
    });
    let weak = Arc::downgrade(audit);
    Some(Arc::new(move || {
        weak.upgrade()?
            .delivered_through()
            .inspect_err(|e| {
                tracing::warn!(error = %e, "the deliveries recorded could not be read");
            })
            .ok()
            .flatten()
    }))
}

/// Note each checkpoint the sink delivers in the log's file (SQLite,
/// [`attenuo_audit::AuditChainsIn::chain_note_delivered`]), so that the next start does not send
/// it once more. Weak, so the sink's thread does not keep the store alive.
fn note_deliveries(
    sink: &crate::sink::CheckpointSink,
    audit: &Arc<dyn AuditStore>,
    clock: Arc<dyn attenuo_core::Clock>,
) {
    let weak = Arc::downgrade(audit);
    sink.on_delivered(move |item| {
        // An anchor has its `shipped_at` (`ship_unshipped_anchors`).
        let crate::sink::Shipped::Checkpoint(c) = item else {
            return;
        };
        let Some(audit) = weak.upgrade() else { return };
        let cp = &c.checkpoint;
        let tenant = match cp.tenant.as_deref().map(attenuo_audit::stored_chain_tenant) {
            None => attenuo_core::TenantId::default_tenant(),
            Some(Ok(tenant)) => tenant,
            Some(Err(e)) => {
                tracing::warn!(error = %e, seq = cp.seq, "a delivered item names no chain this version keeps");
                return;
            }
        };
        let noted = audit.chain_note_delivered(&tenant, cp.seq, &cp.head_hash, clock.now_utc());
        if let Err(e) = noted {
            // Noted at the next run of `sink::owed` in this process. Without a note the next start
            // sends the checkpoint once more, which is harmless.
            tracing::warn!(error = %e, seq = cp.seq, "noting a delivery of the checkpoint sink failed");
        }
    });
}

/// Record each anchor `[audit.sink]` delivers (`shipped_at`, ADR-0015), and queue again every
/// anchor not delivered yet of the default chain: one queued before a restart, or before the sink
/// was set. The lane of a tenant's chain reads that chain's ([`read_lanes_anchors`]). Called
/// before the log's signer starts, so an anchor is queued before the checkpoints at or past its
/// prune's record. Weak, so the sink's thread does not keep the store alive.
fn ship_unshipped_anchors(
    sink: &crate::sink::CheckpointSink,
    audit: &Arc<dyn AuditStore>,
    clock: Arc<dyn attenuo_core::Clock>,
) -> anyhow::Result<()> {
    let weak = Arc::downgrade(audit);
    sink.on_anchor_delivered(move |a| {
        let Some(audit) = weak.upgrade() else { return };
        // The sink's thread is background work: on Postgres it takes the delivery job's own
        // connection, not a place of the tenant whose anchor it marks.
        let marked = attenuo_audit::BackgroundJob::Delivery
            .run(|| mark_anchor_shipped(audit.as_ref(), a, clock.now_utc()));
        if let Err(e) = marked {
            // Still owed at the next run of `sink::owed`, which records it again; the next start
            // ships it again, and a second copy is harmless.
            tracing::error!(error = %e, through_seq = a.through_seq, "recording an anchor's delivery failed");
        }
    });
    let unshipped = audit
        .unshipped_anchors()
        .context("reading the prune anchors not yet shipped")?;
    let handle = sink.handle();
    for a in &unshipped {
        handle.push_anchor(&a.anchor);
    }
    if !unshipped.is_empty() {
        tracing::warn!(
            anchors = unshipped.len(),
            "[audit.sink] queued again the prune anchors it had not delivered before the restart"
        );
    }
    Ok(())
}

/// Report the database's size on the metrics (`audit_db_size_bytes`, `audit_db_free_bytes`),
/// read at each scrape only when the store's reader is free, so a scrape never waits. Weak,
/// as for the WAL source.
fn watch_db_size(metrics: &Metrics, audit: &Arc<SqliteAudit>) {
    let weak = Arc::downgrade(audit);
    metrics.set_db_size_source(move || weak.upgrade().and_then(|a| a.try_db_size().ok().flatten()));
}

/// What [`open_storage`] opens: the audit log, the lease store, what the state and the stores
/// of a file keep until they are closed (the single-writer fence), and the node's leadership.
type OpenedStores = (
    Arc<dyn AuditStore>,
    Arc<dyn ServerStore>,
    Arc<dyn attenuo_audit::RecordedChangesIn>,
    Arc<StoreRelease>,
    crate::cluster::Leadership,
);

/// The change units of the SQLite stores: each change applies at once and its records are
/// appended after it (`attenuo_audit::TwoStep`), as the routes wrote them before units.
fn two_step(
    audit: &Arc<dyn AuditStore>,
    leases: &Arc<dyn ServerStore>,
) -> Arc<dyn attenuo_audit::RecordedChangesIn> {
    let log: Arc<dyn attenuo_audit::AuditLog> = audit.clone();
    let chains: Arc<dyn attenuo_audit::AuditChainsIn> = audit.clone();
    let leases: Arc<dyn attenuo_audit::LeaseStore> = leases.clone();
    // A unit of a tenant other than the default chains its records into that tenant's chain.
    Arc::new(attenuo_audit::TwoStep::new(leases, log).with_chains(chains))
}

/// The store [`AppState`] opens.
pub(crate) enum Storage {
    /// `[audit] sqlite_path`; with a leadership of the test's (`None`: the only node).
    Sqlite(Option<Box<crate::cluster::Leadership>>),
    /// Postgres, with a leader lease; `checks` from `[store]` (the tests' seam has none).
    #[cfg(feature = "postgres")]
    Postgres {
        config: Box<attenuo_audit::PostgresConfig>,
        leader: attenuo_audit::LeaderConfig,
        checks: Option<Box<StartChecks>>,
    },
}

impl Storage {
    /// The name the tests' reader seam knows this store by: the SQLite file's full path, or
    /// the Postgres schema.
    fn place(&self, sqlite_path: &str) -> String {
        match self {
            Storage::Sqlite(_) => std::fs::canonicalize(sqlite_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| sqlite_path.to_owned()),
            #[cfg(feature = "postgres")]
            Storage::Postgres { config, .. } => config.schema.clone(),
        }
    }

    /// The node's name in the rows of the store's keys: one node has no other.
    fn node_name(&self) -> &str {
        match self {
            Storage::Sqlite(_) => "attenuo",
            #[cfg(feature = "postgres")]
            Storage::Postgres { leader, .. } => &leader.node_name,
        }
    }

    /// The SQLite database's file, unless it is in memory.
    fn database<'a>(&self, sqlite_path: &'a str) -> Option<&'a Path> {
        let file = matches!(self, Storage::Sqlite(_)) && sqlite_path != ":memory:";
        file.then(|| Path::new(sqlite_path))
    }
}

/// What a start from `[store]` adds to the store seam (plan PR 11).
#[cfg(feature = "postgres")]
pub(crate) struct StartChecks {
    /// The prune login's settings (`[store] prune_url`), checked and given to the audit log.
    prune: Option<attenuo_audit::PostgresConfig>,
    /// The largest clock gap at which the node starts.
    start_skew_bound: std::time::Duration,
    /// `--accept-cluster-digests`.
    accept_cluster_digests: Option<String>,
}

/// Refuse a start whose clock is off by more than `bound` from the database's (ADR-0037
/// section 11: five times `[store] max_clock_skew_ms`), or whose gap could not be measured.
#[cfg(feature = "postgres")]
pub(crate) fn start_skew_verdict(
    skew: Option<attenuo_audit::ClockSkew>,
    bound: std::time::Duration,
) -> anyhow::Result<()> {
    let Some(skew) = skew else {
        anyhow::bail!(
            "the gap between this node's clock and the database's could not be measured at \
             start; the server does not start without it"
        );
    };
    if skew.exceeds(bound) {
        anyhow::bail!(
            "this node's clock is {:.3} s off the database's (more than {} ms, five times \
             [store] max_clock_skew_ms): the server does not start; fix the clock (NTP) on this \
             host or on the database",
            -skew.seconds(),
            bound.as_millis()
        );
    }
    if skew.micros.unsigned_abs() > 0 {
        tracing::info!(
            seconds = -skew.seconds(),
            uncertainty_ms = skew.uncertainty_micros / 1000,
            "clock gap to the database measured at start"
        );
    }
    Ok(())
}

#[cfg(feature = "postgres")]
/// The start-up line for `[store] replication`, and whether it is a warning: every mode that
/// rests on what attenuo cannot check (`storage`, an attestation about the storage below
/// Postgres; `async_accepted`, a known loss) is one.
fn replication_note(mode: attenuo_audit::ReplicationMode) -> (bool, &'static str) {
    use attenuo_audit::ReplicationMode;
    match mode {
        ReplicationMode::Synchronous => (
            false,
            "[store] replication = \"synchronous\": checked at every tick of the leader lease",
        ),
        ReplicationMode::Storage => (
            true,
            "[store] replication = \"storage\": the operator attests that the storage below \
             Postgres loses no acknowledged commit; this cannot be checked from Postgres, and \
             a failover to storage that lost commits loses revocations too",
        ),
        ReplicationMode::AsyncAccepted => (
            true,
            "[store] replication = \"async_accepted\": a failover can lose acknowledged \
             commits, revocations included; the rollback checks find it after the fact",
        ),
    }
}

/// What [`AppState::from_config_on_postgres`] refuses (ADR-0037 section 7, plan PR 8), and
/// what it logs at start:
///
/// - no replication mode: the operator must say how a commit survives the loss of the
///   primary;
/// - a file `[audit.sink]`: the file is on one node's disk, so after a failover the
///   checkpoints are split across the nodes' files, and no node can read the others' back as
///   the rollback reference;
/// - with `async_accepted`, no sink that can be read back (S3, or a webhook with
///   `reference_url`), or `rollback_reference = "none_attested"`;
/// - with the other modes, no sink that can be read back unless `none_attested`.
///
/// Fail closed: no start.
#[cfg(feature = "postgres")]
fn check_postgres_seam(config: &Config, pg: &attenuo_audit::PostgresConfig) -> anyhow::Result<()> {
    use crate::config::SinkKind;
    use attenuo_audit::{ReplicationMode, RollbackReference};
    let Some(mode) = pg.replication else {
        anyhow::bail!(
            "the Postgres store needs [store] replication: \"synchronous\", \"storage\" or \
             \"async_accepted\" (ADR-0037 section 7)"
        );
    };
    let sink = config.audit.sink.as_ref();
    if sink.is_some_and(|s| s.kind == SinkKind::File) {
        anyhow::bail!(
            "[audit.sink] kind = \"file\" is refused with the Postgres store: the file is on \
             one node's disk, so after a failover no one file holds every checkpoint and no \
             node can read it back to check the database for a rollback; use kind = \"s3\", or \
             kind = \"webhook\" with reference_url (ADR-0037 section 7)"
        );
    }
    let readable = sink.is_some_and(|s| {
        s.kind == SinkKind::S3 || (s.kind == SinkKind::Webhook && s.reference_url.is_some())
    });
    match (mode, pg.rollback_reference, readable) {
        (ReplicationMode::AsyncAccepted, RollbackReference::NoneAttested, _) => anyhow::bail!(
            "[store] replication = \"async_accepted\" needs a rollback reference: \
             rollback_reference = \"none_attested\" is refused with it (ADR-0037 section 7)"
        ),
        (_, RollbackReference::Required, false) => anyhow::bail!(
            "the Postgres store needs a rollback reference: an [audit.sink] it can read the \
             newest checkpoint back from (kind = \"s3\", or kind = \"webhook\" with \
             reference_url){}",
            if mode == ReplicationMode::AsyncAccepted {
                ""
            } else {
                "; or set [store] rollback_reference = \"none_attested\" to run without one"
            }
        ),
        _ => {}
    }
    match replication_note(mode) {
        (true, note) => tracing::warn!("{note}"),
        (false, note) => tracing::info!("{note}"),
    }
    if pg.rollback_reference == RollbackReference::NoneAttested {
        tracing::warn!(
            "[store] rollback_reference = \"none_attested\": no reference outside the database \
             is read, so a rollback that also lost what this node last saw is not found; every \
             promotion record says so"
        );
    }
    Ok(())
}

/// The store's tenancy rules before its signer starts (`crate::tenancy::platform`), on every
/// start: the state and what is left to do with the platform key. Without tenancy (`at_start`
/// is `None`) the store's state is read and checked, and nothing else is done. The
/// platform key read at start is taken from `at_start`, and the kids of the key to put on
/// the platform chain are kept there, so no tenant may claim them. The key is installed once
/// each tenant's chain has its keys ([`install_platform_at_start`]).
fn rules_before_signer(
    audit: &dyn AuditStore,
    rules: Option<&crate::tenancy::platform::StoreRules>,
    at_start: Option<&TenancyAtStart>,
) -> anyhow::Result<
    Option<(
        attenuo_audit::TenancyState,
        Option<crate::tenancy::platform::PlatformKey>,
    )>,
> {
    let Some(rules) = rules else {
        return Ok(None);
    };
    let (read, default, tenants) = match at_start {
        Some(t) => (
            t.take_platform_read(),
            t.default_kids.clone(),
            t.tenant_kids(),
        ),
        None => Default::default(),
    };
    let mut kids = std::collections::BTreeSet::new();
    let out =
        crate::tenancy::platform::before_signer(audit, rules, read, &default, &tenants, &mut kids)?;
    if let Some(t) = at_start {
        t.platform_kids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(kids);
    }
    Ok(Some(out))
}

/// Where the platform's records are at a start, for the name guard: the default chain with
/// tenancy off, the platform chain once the store is enabled, none while
/// it is pending.
fn records_at_start(
    rules: Option<&crate::tenancy::platform::StoreRules>,
    enable: Option<&(
        attenuo_audit::TenancyState,
        Option<crate::tenancy::platform::PlatformKey>,
    )>,
) -> crate::tenancy::names::PlatformRecords {
    use crate::tenancy::names::PlatformRecords;
    if !rules.is_some_and(|r| r.tenancy_on) {
        return PlatformRecords::Default;
    }
    match enable {
        Some((attenuo_audit::TenancyState::Enabled(_), _)) => PlatformRecords::Platform,
        _ => PlatformRecords::NotReady,
    }
}

/// Install the platform key that [`rules_before_signer`] answered to use, once each tenant's
/// chain has its keys: the store then refuses a key a tenant's chain holds, under a ceiling
/// too ([`crate::tenancy::platform::install`]).
fn install_platform_at_start(
    audit: &dyn AuditStore,
    enable: Option<&(
        attenuo_audit::TenancyState,
        Option<crate::tenancy::platform::PlatformKey>,
    )>,
    at_start: Option<&TenancyAtStart>,
) -> anyhow::Result<()> {
    let (Some((state, key)), Some(t)) = (enable, at_start) else {
        return Ok(());
    };
    crate::tenancy::platform::install_at_start(audit, state, key.as_ref(), &t.platform)
}

/// A SQLite start's end of turning tenancy on, once the signer runs
/// ([`crate::tenancy::platform::finish_at_start`]).
fn finish_enable_at_start(
    audit: &Arc<dyn AuditStore>,
    rules: Option<&crate::tenancy::platform::StoreRules>,
    enable: Option<(
        attenuo_audit::TenancyState,
        Option<crate::tenancy::platform::PlatformKey>,
    )>,
    at_start: Option<&TenancyAtStart>,
) -> anyhow::Result<()> {
    let (Some(rules), Some((state, key)), Some(t)) = (rules, enable, at_start) else {
        return Ok(());
    };
    crate::tenancy::platform::finish_at_start(
        audit,
        rules,
        &state,
        key,
        &t.tenancy,
        &t.metrics,
        &t.default_kids
            .iter()
            .chain(&t.tenant_kids())
            .cloned()
            .collect(),
        OffsetDateTime::now_utc(),
        &t.platform,
    )
}

// The store's settings, keys and the start's tenancy, each read once by the one caller.
// `before_signing` runs on the only node of a store (SQLite), with the log open and its signer not
// started.
#[allow(clippy::too_many_arguments)]
fn open_storage(
    cfg: &crate::config::AuditSection,
    signer: attenuo_token::DetachedSigner,
    metrics: Arc<Metrics>,
    sink: Option<crate::sink::SinkHandle>,
    storage: Storage,
    checkpoint_keys: &attenuo_audit::CheckpointKeys,
    at_start: Option<&TenancyAtStart>,
    rules: Option<&crate::tenancy::platform::StoreRules>,
    encryption: &crate::encryption::of_server::OfServer,
    before_signing: &dyn Fn(&Arc<dyn AuditStore>) -> anyhow::Result<()>,
) -> anyhow::Result<OpenedStores> {
    let (append_queue, append_timeout) = cfg.append_limits()?;
    let wal_metrics = Arc::clone(&metrics);
    // A prune's anchor, after its commit, between the two checkpoints of the prune.
    let anchor_sink = sink.clone();
    let ship_anchor = move |a: &attenuo_audit::Anchor| {
        if let Some(sink) = &anchor_sink {
            sink.push_anchor(a);
        }
    };
    // Runs after the commit that wrote the checkpoint was synced (SR-50); the sink only queues.
    let count = move |cp: &attenuo_audit::Checkpoint| {
        metrics.audit_checkpoint();
        if let Some(sink) = &sink {
            sink.push(cp);
        }
    };
    let leadership = match storage {
        Storage::Sqlite(leadership) => {
            leadership.map_or_else(crate::cluster::Leadership::single, |l| *l)
        }
        #[cfg(feature = "postgres")]
        Storage::Postgres {
            config,
            leader,
            checks,
        } => {
            return open_postgres(
                cfg,
                &config,
                leader,
                checks.map(|c| *c),
                signer,
                count,
                ship_anchor,
                checkpoint_keys,
                at_start,
                rules,
                encryption,
                &wal_metrics,
            );
        }
    };
    #[cfg(not(feature = "postgres"))]
    let _ = checkpoint_keys;
    let path = cfg.sqlite_path.as_str();
    if path == ":memory:" {
        tracing::warn!("audit.sqlite_path is :memory:; the audit log is lost on exit");
        // Encryption is turned on for a file, by a command: never for this store.
        if encryption.keys().is_some() {
            anyhow::bail!("[encryption] needs a store in a file: audit.sqlite_path is :memory:");
        }
        // Private to this process: nothing to fence.
        let audit = Arc::new(
            SqliteAudit::open_in_memory()?
                .with_append_limits(append_queue, append_timeout)
                .with_checkpointing(signer, cfg.checkpoint_every)
                .with_checkpoint_hook(count)
                .with_anchor_hook(ship_anchor)
                // The one store this server writes the log through (ADR-0038).
                .with_single_writer()?,
        );
        // A tenant's chain is signed by its own key only (plan PR 7): never by this signer.
        attenuo_audit::AuditChainsIn::chains_require_own_keys(&*audit);
        // The store's tenancy rules, then each tenant's chain gets its keys, before the
        // signer's first pass.
        let enable = rules_before_signer(&*audit, rules, at_start)?;
        if let Some(t) = at_start {
            t.guard_names(
                &*audit,
                crate::tenancy::names::Writes::Sqlite,
                records_at_start(rules, enable.as_ref()),
            )?;
            t.install_on(&*audit);
        }
        install_platform_at_start(&*audit, enable.as_ref(), at_start)?;
        let as_store: Arc<dyn AuditStore> = audit.clone();
        if leadership.is_single() {
            before_signing(&as_store)?;
        }
        audit.start_checkpoint_signer();
        finish_enable_at_start(&as_store, rules, enable, at_start)?;
        // The records of each imported tenant, before anything else of its chain.
        if let Some(t) = at_start {
            t.check_imports(&*as_store, true, OffsetDateTime::now_utc())?;
        }
        watch_append_shedding(&wal_metrics, &audit);
        watch_db_size(&wal_metrics, &audit);
        let leases = server_store(SqliteLeaseStore::open_in_memory()?);
        let audit: Arc<dyn AuditStore> = audit;
        let recorded = two_step(&audit, &leases);
        return Ok((audit, leases, recorded, StoreRelease::new(None), leadership));
    }
    let p = Path::new(path);
    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        // A directory created here is the server user's alone (SR-103); one that exists keeps
        // its mode.
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    // Before the lock and the file: on a network filesystem neither can be trusted.
    check_filesystem(p, cfg.allow_network_filesystem)
        .with_context(|| format!("checking the filesystem of {path}"))?;
    // Before the file is opened: a second server on the same file stops here, before it has
    // touched the database, recovered the outbox or started a writer (audit A-2).
    let fence = attenuo_audit::WriterFence::acquire(p)
        .with_context(|| format!("taking the single-writer fence of {path}"))?;
    tracing::info!(lock = %fence.path().display(), "single-writer fence held");
    // Each store keeps the fence until it is closed, whoever drops it last.
    let release = StoreRelease::new(Some(fence));
    let wal_interval = std::time::Duration::from_secs(cfg.wal_checkpoint_seconds);
    let mut audit = SqliteAudit::open_with(p, cfg.durability)
        .with_context(|| format!("opening audit log {path}"))?;
    // What the sink takes is noted in the file, under the sink's id.
    if let Some(sink) = &cfg.sink {
        audit = audit.with_delivery_sink(crate::sink::reference::sink_id(sink));
    }
    let audit = Arc::new(
        audit
            .with_append_limits(append_queue, append_timeout)
            .with_checkpointing(signer, cfg.checkpoint_every)
            .with_checkpoint_hook(count)
            .with_anchor_hook(ship_anchor)
            .with_wal_checkpoints(wal_interval)
            .with_context(|| format!("starting the WAL checkpointer for {path}"))?
            // The one store this server writes the log through: another process's append
            // latches it (ADR-0038). After the fence, so the head it takes is this server's.
            .with_single_writer()
            .with_context(|| format!("reading the audit log head of {path}"))?
            .hold_until_closed(release.clone()),
    );
    // Before anything signs, prunes or delivers.
    check_encryption(encryption, &*audit)?;
    // Its keys, before anything searches, signs, exports or appends.
    give_keys_to_sqlite(
        encryption,
        &audit,
        (p, cfg.durability),
        release.clone(),
        !wal_interval.is_zero(),
    )?;
    // A tenant's chain is signed by its own key only (plan PR 7): never by this signer, and
    // this signer's keys count for none of it.
    attenuo_audit::AuditChainsIn::chains_require_own_keys(&*audit);
    // The store's tenancy rules, then each tenant's chain gets its keys, before the signer's
    // first pass.
    let enable = rules_before_signer(&*audit, rules, at_start)?;
    if let Some(t) = at_start {
        t.guard_names(
            &*audit,
            crate::tenancy::names::Writes::Sqlite,
            records_at_start(rules, enable.as_ref()),
        )?;
        t.install_on(&*audit);
    }
    install_platform_at_start(&*audit, enable.as_ref(), at_start)?;
    let as_store: Arc<dyn AuditStore> = audit.clone();
    if leadership.is_single() {
        before_signing(&as_store)?;
    }
    // After the builders: its first pass signs what the file owes from before (a stop between
    // an append's commit and its checkpoint), with no append needed (ADR-0037 section 6).
    audit.start_checkpoint_signer();
    // A pending store: the enable records, before anything else is appended.
    finish_enable_at_start(&as_store, rules, enable, at_start)?;
    // The records of each imported tenant, before anything else of its chain.
    if let Some(t) = at_start {
        t.check_imports(&*as_store, true, OffsetDateTime::now_utc())?;
    }
    // Weak: the store's checkpoint hook holds the metrics, so a strong reference back would
    // keep the store (and its final WAL checkpoint on drop) alive forever.
    let weak = Arc::downgrade(&audit);
    wal_metrics.set_wal_source(move || weak.upgrade().and_then(|a| a.wal_stats()));
    watch_append_shedding(&wal_metrics, &audit);
    watch_db_size(&wal_metrics, &audit);
    let mut leases = match encryption.keys() {
        None => SqliteLeaseStore::open_with(p, cfg.durability),
        Some(keys) => SqliteLeaseStore::open_sealed(p, cfg.durability, Arc::new(keys.clone())),
    }
    .with_context(|| format!("opening lease store {path}"))?
    .hold_until_closed(release.clone());
    if encryption.keys().is_some() {
        leases.secure_delete()?;
    }
    if !wal_interval.is_zero() {
        // Same file: the audit store's checkpointer covers it.
        leases = leases.without_wal_autocheckpoint()?;
    }
    // The audit log opens first and migrates the file; the lease store finds it current.
    let schema = audit.schema();
    if let Some(from) = schema.migrated_from {
        tracing::info!(path, from, to = schema.version, "database schema migrated");
    }
    tracing::info!(
        path,
        durability = %cfg.durability,
        wal_checkpoint_seconds = cfg.wal_checkpoint_seconds,
        schema_version = schema.version,
        "audit store opened (WAL)"
    );
    // Before the server serves: it says at once when they do not open.
    encryption.watch_run_limits(vec![leases.run_limit_keys()])?;
    // Before the server serves, and once the log takes records: a restored backup brings back
    // access that was ended after it was taken (`crate::restored`).
    let now = OffsetDateTime::now_utc();
    if let Some(start) = leases
        .end_restored_access(now)
        .with_context(|| format!("ending the access in the restored backup {path}"))?
    {
        let platform = at_start
            .is_some_and(|t| t.platform.is_enabled())
            .then(TenantId::platform);
        crate::restored::record_at_start(path, &*audit, &start, platform.as_ref(), now, || {
            leases.forget_backup_mark()
        });
    }
    let leases = server_store(leases);
    #[cfg(test)]
    if let Some(see) = AUDIT_FOR_TESTS.take() {
        see(&audit);
    }
    let audit: Arc<dyn AuditStore> = audit;
    let recorded = two_step(&audit, &leases);
    Ok((audit, leases, recorded, release, leadership))
}

crate::encryption::start::answers!(SqliteAudit);

/// Give `audit`, the log just opened on the file `path` with `durability`, the server's keys,
/// which are kept in a handle of their own on the same file; and hold the key to the store's
/// ([`crate::encryption::service::Encryption::check_keys`]). Before anything of the log is
/// searched, signed, exported or appended. `held` is kept until that handle is closed;
/// `wal_checkpointed` says that the log checkpoints the file for every handle. Nothing without
/// `[encryption]`.
fn give_keys_to_sqlite(
    encryption: &crate::encryption::of_server::OfServer,
    audit: &Arc<SqliteAudit>,
    (path, durability): (&Path, attenuo_audit::Durability),
    held: Arc<dyn std::any::Any + Send + Sync>,
    wal_checkpointed: bool,
) -> anyhow::Result<()> {
    let Some(keys) = encryption.keys() else {
        return Ok(());
    };
    audit.secure_delete()?;
    let rows = key_rows_handle(path, durability, held, wal_checkpointed)?;
    let store = crate::encryption::of_server::KeyStore {
        rows: Arc::new(rows),
        log: Arc::downgrade(audit) as _,
        header_only: audit.header_only_counts(),
        epochs: crate::encryption::service::Epochs::one_node(),
    };
    encryption.give_keys(store, |keys| audit.set_record_sealing(keys))?;
    keys.check_keys()
}

/// The handle a server keeps its key rows in, beside those of the log and the leases on the
/// file `path`: see [`give_keys_to_sqlite`].
fn key_rows_handle(
    path: &Path,
    durability: attenuo_audit::Durability,
    held: Arc<dyn std::any::Any + Send + Sync>,
    wal_checkpointed: bool,
) -> anyhow::Result<SqliteLeaseStore> {
    let rows = SqliteLeaseStore::open_for_key_rows(path, durability)
        .context("opening the store's key rows")?
        .hold_until_closed(held);
    rows.secure_delete()?;
    Ok(if wal_checkpointed {
        rows.without_wal_autocheckpoint()?
    } else {
        rows
    })
}

/// Hold the store to the start rules of `[encryption]` ([`crate::encryption::start`]).
fn check_encryption(
    encryption: &crate::encryption::of_server::OfServer,
    store: &dyn crate::encryption::start::StoreAnswers,
) -> anyhow::Result<()> {
    #[cfg(test)]
    if sealed_by_the_test() {
        return Ok(());
    }
    encryption.check_store(store)
}

/// Tests: whether the next store of this thread gets keys from [`SHARE_FOR_TESTS`] or
/// [`AUDIT_FOR_TESTS`], which stand for an accepted `[encryption]`.
#[cfg(test)]
fn sealed_by_the_test() -> bool {
    let (share, see) = (SHARE_FOR_TESTS.take(), AUDIT_FOR_TESTS.take());
    let sealed = share.is_some() || see.is_some();
    SHARE_FOR_TESTS.set(share);
    AUDIT_FOR_TESTS.set(see);
    sealed
}

/// The SQLite lease store as the server shares it.
fn server_store(leases: SqliteLeaseStore) -> Arc<dyn ServerStore> {
    #[cfg(test)]
    if let Some(share) = SHARE_FOR_TESTS.take() {
        return share(leases, attenuo_core::TenantId::platform());
    }
    Arc::new(leases)
}

/// Tests: how a store is shared, given the store as it was opened and the platform's tenant,
/// whose keys seal the console's sessions.
#[cfg(test)]
pub(crate) type ShareStore =
    Box<dyn FnOnce(SqliteLeaseStore, attenuo_core::TenantId) -> Arc<dyn ServerStore>>;

/// Tests: see [`AUDIT_FOR_TESTS`].
#[cfg(test)]
pub(crate) type SeeAudit = Box<dyn FnOnce(&Arc<SqliteAudit>)>;

#[cfg(test)]
thread_local! {
    /// Tests: how the next lease store opened on this thread is shared, so that a test can
    /// seal its values: `[encryption]` is refused at start (`crate::encryption::store_tests`).
    pub(crate) static SHARE_FOR_TESTS: std::cell::Cell<Option<ShareStore>> =
        const { std::cell::Cell::new(None) };

    /// Tests: given the next SQLite audit log this thread opens for a server, so that a test
    /// can seal its records.
    pub(crate) static AUDIT_FOR_TESTS: std::cell::Cell<Option<SeeAudit>> =
        const { std::cell::Cell::new(None) };
}

/// The Postgres stores of a node with a leader lease of `leader` (ADR-0037 section 2): the
/// lease is made and ticked once (the node leads at once when the lease ran out), then the
/// stores are opened with its fence, so every write and enforcement read is fenced by the
/// database's epoch. The schema must be current (`attenuo store migrate`, plan PR 9); the
/// server never migrates Postgres.
#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
fn open_postgres(
    cfg: &crate::config::AuditSection,
    pg: &attenuo_audit::PostgresConfig,
    leader: attenuo_audit::LeaderConfig,
    checks: Option<StartChecks>,
    signer: attenuo_token::DetachedSigner,
    count: impl Fn(&attenuo_audit::Checkpoint) + Send + Sync + 'static,
    ship_anchor: impl Fn(&attenuo_audit::Anchor) + Send + Sync + 'static,
    checkpoint_keys: &attenuo_audit::CheckpointKeys,
    at_start: Option<&TenancyAtStart>,
    rules: Option<&crate::tenancy::platform::StoreRules>,
    encryption: &crate::encryption::of_server::OfServer,
    metrics: &Metrics,
) -> anyhow::Result<OpenedStores> {
    use attenuo_audit::postgres::privileges::{check_backend_pid, check_login, Login};
    use attenuo_audit::{ClusterStore, LeaderLease, PostgresAudit, PostgresLeaseStore};
    if checks.is_some() {
        // Before anything else: a pooler in transaction mode, then a login that could step
        // around the triggers or the role split (ADR-0037 sections 8 and 9).
        check_backend_pid(pg).context("[store] url: the pooler check")?;
        let report = check_login(pg, Login::Runtime).context("[store] url")?;
        for w in &report.warnings {
            tracing::warn!("{w}");
        }
        tracing::info!(login = %report.login, "the runtime login's privileges were checked");
    }
    if let Some(prune) = checks.as_ref().and_then(|c| c.prune.as_ref()) {
        let report = check_login(prune, Login::Prune).context("[store] prune_url")?;
        tracing::info!(login = %report.login, "the prune login's privileges were checked");
    }
    let mut lease = LeaderLease::new(pg, leader).context("the leader lease")?;
    let fence = lease.fence();
    // The cluster tables: each node's report, the digests in force, the key ceilings.
    let cluster = ClusterStore::open(pg, &fence, lease.node_id())
        .context("opening the Postgres cluster tables")?;
    // Opened before the first tick: a node that cannot open its stores never takes the lease.
    let leases = match encryption.keys() {
        None => PostgresLeaseStore::open(pg, &fence),
        Some(keys) => PostgresLeaseStore::open_sealed(pg, &fence, Arc::new(keys.clone())),
    }
    .context("opening the Postgres lease store")?;
    // A takeover compares `budget_meta` with the keys the stores that charge with them read
    // (this lease store and the audit log's units), not with the cluster store's own, read
    // before them: an import between the opens is seen either way.
    let cluster = cluster.with_lease_store(&leases);
    let mut audit = PostgresAudit::open(pg, &fence)
        .context("opening the Postgres audit log")?
        // The units of an issuance, a renewal or an approval write with the lease store's
        // quotas, which the server sets (ADR-0039 section 8).
        .with_tenant_quotas(attenuo_audit::LeaseRegistryIn::tenant_quotas(&leases).clone())
        // Every handle on one database gets every key, retired ones too (plan PR 6, note 14).
        .with_trusted_keys(checkpoint_keys)
        .with_checkpointing(signer, cfg.checkpoint_every)
        .with_checkpoint_hook(count)
        .with_anchor_hook(ship_anchor);
    if let Some(keys) = encryption.keys() {
        audit = audit.with_value_sealing(Arc::new(keys.clone()));
    }
    // Before the first tick, so a node that may not serve this store never takes its lease; a
    // node that would stand by is refused too.
    check_encryption(encryption, &audit)?;
    // With tenancy on, the steps that decide whether a tenant has keys have a connection of
    // their own, which no tenant's load takes, the default tenant's neither.
    if at_start.is_some() {
        audit = audit
            .with_platform_connection()
            .context("[store] pool_size")?;
    }
    // The prune login deletes pruned rows and marks anchors shipped: only the prune role may
    // (plan PR 6, note 14).
    if let Some(prune) = checks.as_ref().and_then(|c| c.prune.as_ref()) {
        audit = audit
            .with_prune_login(prune)
            .context("opening the Postgres prune login")?;
    }
    // What the sink delivers is kept in the database, under the sink's id, and the prune
    // guard reads it (plan PR 8).
    if let Some(sink) = &cfg.sink {
        audit = audit.with_delivery_sink(crate::sink::reference::sink_id(sink));
    }
    // A tenant's chain is signed by its own key only (plan PR 7): never by this signer, and
    // this signer's keys count for none of it, the full rollback check's included.
    attenuo_audit::AuditChainsIn::chains_require_own_keys(&audit);
    // The store's tenancy rules, and the platform chain's key when it has one: the platform
    // chain is judged under it below. A pending store is finished by the first takeover.
    let enable = rules_before_signer(&audit, rules, at_start)?;
    // With tenancy on, each registered tenant's chain gets its keys before the full rollback
    // check, so each tenant's chain is judged under its own keys (plan PR 13).
    if let Some(t) = at_start {
        // A node that does not lead yet only reads the names: its takeover's tenants reload
        // writes them.
        t.guard_names(
            &audit,
            crate::tenancy::names::Writes::None,
            records_at_start(rules, enable.as_ref()),
        )?;
        t.install_on(&audit);
    }
    install_platform_at_start(&audit, enable.as_ref(), at_start)?;
    // The signer and the drain stay quiet while the node does not lead (ADR-0037 section 2).
    let audit = Arc::new(audit);
    watch_signer(metrics, &audit, PostgresAudit::signer_stats);
    encryption.give_keys_to_postgres(&audit, pg, &fence)?;
    encryption.ask_again(audit.clone());
    encryption.watch_run_limits(vec![leases.run_limit_keys(), audit.run_limit_keys()])?;
    audit.start();
    // The full rollback check, before the lease is first ticked: a database behind the
    // sink's newest checkpoint never gets a leader from this node (plan PR 8).
    let reference = match &cfg.sink {
        Some(sink) => crate::sink::reference::from_config(sink)?,
        None => None,
    };
    let reference_kind = reference.as_ref().map(|r| r.kind());
    let facts = crate::rollback::SharedFacts::default();
    let start_check = crate::rollback::FullCheck::new(
        Arc::clone(&audit),
        reference,
        pg.rollback_reference == attenuo_audit::RollbackReference::Required,
        facts,
        // The tenants registered from files, with tenancy on: a chain the database lost has
        // no row to list it, and the sink is then its only witness.
        at_start.map(TenancyAtStart::registered).unwrap_or_default(),
    )
    // With tenancy on, a tenant whose chain cannot be judged under its keys is held, with no
    // keys, rather than failing the start (`TenancyAtStart::hold`).
    .holding(at_start.is_some())
    // The platform chain too: never held, never passed unjudged.
    .judging_platform(rules.is_some_and(|r| r.tenancy_on));
    if let Some(t) = at_start {
        let tenants = t.tenants.lock();
        let tenants = tenants
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        start_check.resting_by(Arc::new(move |t| {
            crate::tenancy::at_rest(&tenants, t.as_str())
        }));
    }
    match start_check.run(crate::rollback::When::Start) {
        Ok(seq) => {
            tracing::info!(
                reference = reference_kind.unwrap_or("none"),
                reference_seq = seq,
                "the full rollback check passed at start"
            );
            if let Some(t) = at_start {
                t.hold(&*audit, start_check.take_held());
                // This node does not lead yet: an import whose records are missing holds its
                // tenant until a takeover writes them.
                t.check_imports(&*audit, false, OffsetDateTime::now_utc())
                    .context("the tenants' imports")?;
            }
        }
        Err(attenuo_audit::RollbackVerdict::Rollback(why)) => anyhow::bail!(
            "{}: {why}; the server does not start. Follow the recovery steps in the Postgres \
             durability guide",
            crate::rollback::ROLLBACK_DETECTED
        ),
        Err(attenuo_audit::RollbackVerdict::Unavailable(why)) => anyhow::bail!(
            "the full rollback check could not be made at start ({why}); the server does not \
             start without it"
        ),
    }
    if let Some(c) = &checks {
        // The clock gap, measured by a look at the lease that takes nothing over: a node far
        // off the database's clock judges expiry wrongly, so it does not start (ADR-0037
        // section 11). A smaller gap past the bound only keeps it from taking over.
        let looked = lease.observe();
        start_skew_verdict(
            looked.ok().and_then(|_| lease.clock_skew()),
            c.start_skew_bound,
        )?;
    }
    let leadership =
        crate::cluster::Leadership::with_lease(lease).context("starting the leader lease")?;
    if let Some(c) = &checks {
        // `--accept-cluster-digests`: set before any takeover can run (the first one runs
        // when the node first serves, not in the tick above).
        if let Some(d) = &c.accept_cluster_digests {
            leadership
                .accept_cluster_digests(d)
                .map_err(|why| anyhow::anyhow!(why))?;
        }
    }
    leadership.note_reference(pg.rollback_reference, reference_kind);
    // The same check on the node's facts, with the start's run: at each takeover and when
    // the lease's connection was opened again.
    leadership
        .set_full_check(start_check.with_facts(leadership.shared_facts().unwrap_or_default()));
    // The rows of the digests in force and of the key ceilings commit with the records of the
    // reload or promotion that writes them (plan PR 7b-2c).
    leadership.set_cluster_store(cluster.with_records(Arc::clone(&audit)));
    tracing::info!(
        schema = %pg.schema,
        node = leadership.node_id().unwrap_or(""),
        leads = leadership.is_serving(),
        "Postgres store opened (experimental); this node holds the leader lease or waits for it"
    );
    // Rows signed by a key this node does not trust count as unsigned; name them (plan PR 6,
    // note 14). A standby cannot read them (its reads are fenced).
    match audit.unverified_kids() {
        Ok(kids) if !kids.is_empty() => tracing::warn!(
            kids = ?kids,
            "checkpoint or anchor rows name keys this node's keys file does not list: they \
             count as unsigned; list the key in the keys file, or remove the rows if they are \
             forged (see the high availability guide)"
        ),
        Ok(_) => {}
        Err(e) => tracing::debug!(error = %e, "unverified key ids not read at start"),
    }
    // Each change and its records commit in one transaction (plan PR 7b-2c).
    let recorded: Arc<dyn attenuo_audit::RecordedChangesIn> = audit.clone();
    let audit: Arc<dyn AuditStore> = audit;
    let leases: Arc<dyn ServerStore> = Arc::new(leases);
    Ok((audit, leases, recorded, StoreRelease::new(None), leadership))
}

/// Refuse a database whose directory is on a network filesystem, unless `allow` (the
/// `[audit] allow_network_filesystem` escape hatch, which logs a warning instead).
fn check_filesystem(database: &Path, allow: bool) -> Result<(), attenuo_audit::AuditError> {
    let probed = attenuo_audit::sqlite::filesystem::probe(database);
    filesystem_verdict(database, probed, allow)
}

/// What [`check_filesystem`] does with what the probe found. FUSE is logged and allowed: it
/// may be local or remote. Not knowing (a `statfs` error, a platform without the check) is
/// logged and allowed too: the check exists to stop a known-bad placement, not to make
/// start-up depend on it (multi-replica design, step 2).
fn filesystem_verdict(
    database: &Path,
    probed: std::io::Result<attenuo_audit::Filesystem>,
    allow: bool,
) -> Result<(), attenuo_audit::AuditError> {
    use attenuo_audit::Filesystem;
    let path = database.display().to_string();
    match probed {
        Ok(Filesystem::Network(fs)) if allow => {
            tracing::warn!(
                path,
                filesystem = fs,
                "the database is on a network filesystem and [audit] allow_network_filesystem \
                 is set: SQLite's WAL mode and the single-writer lock are not reliable there; \
                 make sure only this host ever mounts it"
            );
            Ok(())
        }
        Ok(Filesystem::Network(fs)) => Err(attenuo_audit::AuditError::NetworkFilesystem {
            dir: attenuo_audit::sqlite::filesystem::directory_of(database),
            fs,
        }),
        Ok(Filesystem::Fuse) => {
            tracing::warn!(
                path,
                "the database is on a FUSE filesystem; if it is a network filesystem (sshfs, \
                 s3fs, GlusterFS, ceph-fuse), SQLite's WAL mode and the single-writer lock are \
                 not reliable there: move it to a local disk"
            );
            Ok(())
        }
        Ok(Filesystem::Other) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            tracing::info!(path, "{e}; the database's filesystem was not checked");
            Ok(())
        }
        Err(e) => {
            tracing::warn!(
                path,
                error = %e,
                "could not tell the filesystem type of the database's directory; not checked \
                 for a network filesystem"
            );
            Ok(())
        }
    }
}

/// Serve the audit store's shed appends as `audit_append_shed_total`, and its checkpoint
/// signer's state. Weak, as for the WAL source: the metrics must not keep the store alive.
fn watch_append_shedding(metrics: &Metrics, audit: &Arc<SqliteAudit>) {
    let weak = Arc::downgrade(audit);
    metrics.set_append_source(move || weak.upgrade().map(|a| a.append_stats()));
    watch_signer(metrics, audit, SqliteAudit::signer_stats);
}

/// Serve the state of `audit`'s checkpoint signer (`audit_unsigned_tail`,
/// `audit_checkpoint_signer_failing`, the latch, which `/readyz` shows too, and the refused
/// rows). Weak, as above.
fn watch_signer<A: Send + Sync + 'static>(
    metrics: &Metrics,
    audit: &Arc<A>,
    stats: impl Fn(&A) -> attenuo_audit::SignerStats + Send + Sync + 'static,
) {
    let weak = Arc::downgrade(audit);
    metrics.set_signer_source(move || weak.upgrade().map(|a| stats(&a)));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One read is for the chains of many lanes. A name that is no chain's is refused for its
    /// own lane and left out of the read; each other lane gets the answer for its own chain.
    #[test]
    fn a_name_that_is_no_chains_fails_the_read_of_its_own_lane_only() {
        let tenants = ["acme", "No Chain!", "beta", "gamma"].map(String::from);
        let asked = std::cell::RefCell::new(Vec::new());
        let got = lanes_owed(&tenants, |chains| {
            asked
                .borrow_mut()
                .extend(chains.iter().map(ToString::to_string));
            Ok(vec![
                Ok(attenuo_audit::ChainOwed::default()),
                Err("beta cannot be read".into()),
            ])
        });
        assert_eq!(*asked.borrow(), ["acme", "beta", "gamma"]);
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], Ok(Vec::new()));
        assert!(got[1].is_err(), "{:?}", got[1]);
        assert_eq!(got[2], Err("beta cannot be read".into()));
        // An answer too short is no "nothing owed".
        assert_eq!(got[3], Err("the read gave no answer for this chain".into()));

        // A read that failed as a whole says nothing of any chain: each lane asks again.
        let got = lanes_owed(&tenants, |_| Err("no connection".into()));
        assert_eq!(got[0], Err("no connection".into()));
        assert!(got[1].is_err());
        assert_ne!(got[1], Err("no connection".into()));
        assert_eq!(got[2], Err("no connection".into()));
    }

    /// A prune of the default chain that commits while a new term reads what is owed: when the
    /// checkpoint of its record is among it, its anchor is too, and goes first.
    #[test]
    fn a_prune_during_the_reads_of_a_new_term_ships_its_anchor_first() {
        use attenuo_audit::AuditRetention as _;
        use std::sync::mpsc;
        struct Sent(Arc<std::sync::Mutex<Vec<(bool, u64)>>>);
        #[async_trait::async_trait]
        impl crate::sink::Deliver for Sent {
            async fn deliver(&self, s: &crate::sink::Shipped) -> Result<(), String> {
                self.0.lock().unwrap().push(match s {
                    crate::sink::Shipped::Checkpoint(c) => (false, c.checkpoint.seq),
                    crate::sink::Shipped::Anchor(a) => (true, a.anchor.prune_seq),
                });
                Ok(())
            }
        }
        let wait = |what: &str, f: &dyn Fn() -> bool| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !f() {
                assert!(std::time::Instant::now() < end, "{what}");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        };
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let second = std::time::Duration::from_secs(1);
        let sink = crate::sink::CheckpointSink::with_deliver(
            Box::new(Sent(sent.clone())),
            crate::sink::SinkLimits {
                capacity: 16,
                max_lag: second * 60,
                backoff: crate::sink::Backoff {
                    initial: second,
                    max: second,
                },
            },
            None,
            Metrics::new(),
        )
        .unwrap();
        let issuer = attenuo_token::Issuer::generate(issuer_config(&Config::default()).unwrap());
        let (checkpoints, anchors) = (sink.handle(), sink.handle());
        // The prune's anchor hook says that it began, and waits.
        let (began, begins) = mpsc::channel::<()>();
        let (go_on, goes_on) = mpsc::channel::<()>();
        let goes_on = std::sync::Mutex::new(goes_on);
        let log = Arc::new(
            SqliteAudit::open_in_memory()
                .unwrap()
                .with_checkpointing(issuer.detached_signer(), 1000)
                .with_checkpoint_hook(move |cp| checkpoints.push(cp))
                .with_anchor_hook(move |a| {
                    began.send(()).unwrap();
                    goes_on.lock().unwrap().recv().unwrap();
                    anchors.push_anchor(a);
                }),
        );
        let record = |arguments: serde_json::Value| {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                attenuo_audit::PRUNE_TOOL,
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                arguments,
                OffsetDateTime::now_utc(),
            )
        };
        for _ in 0..3 {
            attenuo_audit::AuditSink::append(&*log, record(serde_json::json!({}))).unwrap();
        }
        attenuo_audit::AuditLog::checkpoint_signed(&*log, OffsetDateTime::now_utc()).unwrap();
        let leadership = Arc::new(crate::cluster::Leadership::manual(Some(1)));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(leadership.ensure_ready());
        // Between the two reads: the prune commits, and a pass stores the checkpoint of its
        // record. Neither is with the sink yet: the pass waits for the prune's hooks.
        let (pruned, begins) = (log.clone(), std::sync::Mutex::new(Some(begins)));
        let between: DeliveredThrough = Arc::new(move || {
            let begins = begins.lock().unwrap().take()?;
            let (prunes, passes) = (pruned.clone(), pruned.clone());
            std::thread::spawn(move || {
                let limits = attenuo_audit::PruneLimits {
                    min_age: time::Duration::ZERO,
                    sink: None,
                    now: OffsetDateTime::now_utc(),
                };
                let by = |arguments: &serde_json::Value| record(arguments.clone());
                let expect = Default::default();
                prunes
                    .prune_through_expecting(3, None, &expect, &limits, &by)
                    .unwrap();
            });
            begins.recv().unwrap();
            std::thread::spawn(move || passes.settle_checkpoints());
            wait("the checkpoint of the prune's record", &|| {
                let newest = attenuo_audit::AuditLog::checkpoints_before(&*pruned, u64::MAX, 1);
                newest.unwrap()[0].seq == 4
            });
            None
        });
        let audit: Arc<dyn AuditStore> = log;
        gate_checkpoint_sink(
            &sink,
            &audit,
            &crate::cluster::Workers::of(&leadership),
            attenuo_core::clock::system_clock(),
            Some(between),
        );
        // What the reads found of the prune is sent before its anchor hook goes on.
        wait("nothing of the prune is sent", &|| {
            sent.lock().unwrap().iter().any(|(_, seq)| *seq == 4)
        });
        go_on.send(()).unwrap();
        let place = |item| sent.lock().unwrap().iter().position(|s| *s == item);
        wait("both are sent", &|| {
            place((true, 4)).is_some() && place((false, 4)).is_some()
        });
        assert!(place((true, 4)) < place((false, 4)), "{sent:?}");
        sink.shutdown(second);
    }

    /// The check that a section which accepts `token_signing = "delegated"` will meet: tenancy
    /// has its delegated keys not yet.
    #[test]
    fn delegated_keys_are_refused_with_tenancy() {
        let mut config = Config::default();
        refuse_with_delegated_keys(&config).unwrap();
        config.tenancy = Some(toml::from_str("enabled = true").unwrap());
        let e = refuse_with_delegated_keys(&config).unwrap_err();
        assert!(e.to_string().contains("[tenancy]"), "{e}");
        config.tenancy = Some(toml::from_str("enabled = false").unwrap());
        refuse_with_delegated_keys(&config).unwrap();
    }

    /// The handle of the key rows overwrites what it deletes, as those of the log and the
    /// leases do (`store_tests/server_tests.rs`), and holds the file until it is closed.
    #[test]
    fn the_handle_of_the_key_rows_overwrites_what_it_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite");
        drop(SqliteLeaseStore::open(&path).unwrap());
        for wal_checkpointed in [true, false] {
            let held = Arc::new(());
            let rows = key_rows_handle(
                &path,
                attenuo_audit::Durability::default(),
                held.clone(),
                wal_checkpointed,
            )
            .unwrap();
            assert!(rows.secure_delete_is_on_for_tests().unwrap());
            assert_eq!(Arc::strong_count(&held), 2);
            drop(rows);
            assert_eq!(Arc::strong_count(&held), 1);
        }
    }

    /// A start that cannot count the tenants' replay markers fails, unless it does not lead
    /// (Postgres), when its takeover counts them before it serves.
    #[test]
    fn a_start_fails_when_it_cannot_count_the_replay_markers_unless_it_does_not_lead() {
        use attenuo_audit::AuditError as E;
        assert!(super::seeded_at_start(Ok(())).is_ok());
        assert!(super::seeded_at_start(Err(E::NotLeader { epoch: Some(2) })).is_ok());
        assert!(super::seeded_at_start(Err(E::LeaderFenced { epoch: None })).is_ok());
        let failed = super::seeded_at_start(Err(E::Storage("unreadable".into())));
        assert!(
            format!("{:#}", failed.unwrap_err()).contains("unreadable"),
            "the store's error is kept"
        );
    }

    /// `replication = "storage"` and `"async_accepted"` rest on what attenuo cannot check:
    /// both are logged at warn at start; `"synchronous"` at info.
    #[cfg(feature = "postgres")]
    #[test]
    fn an_unchecked_replication_mode_is_a_warning() {
        use attenuo_audit::ReplicationMode;
        assert!(replication_note(ReplicationMode::Storage).0);
        assert!(replication_note(ReplicationMode::AsyncAccepted).0);
        assert!(!replication_note(ReplicationMode::Synchronous).0);
    }

    /// At start a node whose clock is more than five times `[store] max_clock_skew_ms` off
    /// the database's (beyond the measure's uncertainty) is refused, and so is one whose gap
    /// could not be measured (ADR-0037 section 11, plan PR 11).
    #[cfg(feature = "postgres")]
    #[test]
    fn the_start_refuses_a_clock_past_five_times_the_bound() {
        let bound = std::time::Duration::from_secs(10);
        let gap = |micros, uncertainty_micros| attenuo_audit::ClockSkew {
            micros,
            uncertainty_micros,
        };
        start_skew_verdict(Some(gap(0, 100)), bound).unwrap();
        start_skew_verdict(Some(gap(10_000_000, 0)), bound).unwrap();
        start_skew_verdict(Some(gap(-10_000_000, 0)), bound).unwrap();
        // Within the bound plus the uncertainty: not surely past it.
        start_skew_verdict(Some(gap(10_400_000, 500_000)), bound).unwrap();
        for micros in [10_000_001, -10_000_001, 60_000_000] {
            let e = start_skew_verdict(Some(gap(micros, 0)), bound)
                .unwrap_err()
                .to_string();
            assert!(e.contains("does not start"), "{e}");
        }
        let e = start_skew_verdict(None, bound).unwrap_err().to_string();
        assert!(e.contains("could not be measured"), "{e}");
    }

    /// A new term ships the newest checkpoint again unless a delivery of it, or of a later
    /// one, is recorded (plan PR 8).
    #[test]
    fn a_new_term_ships_again_only_a_checkpoint_not_delivered() {
        assert!(not_delivered(7, None));
        assert!(not_delivered(7, Some(6)));
        assert!(!not_delivered(7, Some(7)));
        assert!(!not_delivered(7, Some(8)));
    }

    #[cfg(feature = "postgres")]
    fn pg(
        mode: Option<attenuo_audit::ReplicationMode>,
        reference: attenuo_audit::RollbackReference,
    ) -> attenuo_audit::PostgresConfig {
        let mut pg = attenuo_audit::PostgresConfig::new("postgres://attenuo@127.0.0.1/attenuo");
        pg.replication = mode;
        pg.rollback_reference = reference;
        pg
    }

    #[cfg(feature = "postgres")]
    const S3_SINK: &str = "[audit.sink]\nkind = \"s3\"\nendpoint = \"https://s3.example.com\"\n\
                           bucket = \"b\"\n";
    #[cfg(feature = "postgres")]
    const WEBHOOK_SINK: &str =
        "[audit.sink]\nkind = \"webhook\"\nurl = \"https://sink.example.com/a\"\n";

    /// On Postgres every section a new leader takes over starts (plan PR 7b-2b), but a file
    /// `[audit.sink]`: it would split the shipped copy across the nodes' disks, and no node
    /// could read it back as the rollback reference (plan PR 8).
    #[cfg(feature = "postgres")]
    #[test]
    fn the_postgres_store_refuses_a_file_sink() {
        use attenuo_audit::{ReplicationMode as M, RollbackReference as R};
        let ok = [
            "[token]\ndpop = \"off\"\n".to_owned(),
            "[token]\ndpop = \"required\"\ndpop_nonce = \"required\"\n".to_owned(),
            WEBHOOK_SINK.to_owned(),
            S3_SINK.to_owned(),
            "[[audit.export]]\nname = \"p\"\nformat = \"webhook\"\n\
             url = \"https://logs.example.com/a\"\ntoken_env = \"P\"\n"
                .to_owned(),
            "[approvals.notify]\nurl = \"https://hooks.example.com/a\"\n".to_owned(),
            "[leases.notify]\nurl = \"https://hooks.example.com/a\"\n".to_owned(),
        ];
        for text in ok {
            let cfg = Config::from_toml(&text).unwrap();
            assert!(
                check_postgres_seam(&cfg, &pg(Some(M::Storage), R::NoneAttested)).is_ok(),
                "{text}"
            );
        }
        let file = "[audit.sink]\nkind = \"file\"\npath = \"/var/lib/a.jsonl\"\n";
        for reference in [R::NoneAttested, R::Required] {
            let err = check_postgres_seam(
                &Config::from_toml(file).unwrap(),
                &pg(Some(M::Synchronous), reference),
            )
            .expect_err("a file sink")
            .to_string();
            assert!(
                err.starts_with("[audit.sink] kind = \"file\" is refused"),
                "{err}"
            );
            assert!(!err.contains("plan PR"), "{err}");
        }
    }

    /// The Postgres store needs a replication mode (ADR-0037 section 7).
    #[cfg(feature = "postgres")]
    #[test]
    fn the_postgres_store_needs_a_replication_mode() {
        let cfg = Config::from_toml(S3_SINK).unwrap();
        let err = check_postgres_seam(&cfg, &pg(None, attenuo_audit::RollbackReference::Required))
            .expect_err("no mode")
            .to_string();
        assert!(err.contains("[store] replication"), "{err}");
    }

    /// A rollback reference is required unless `none_attested`, and always with
    /// `async_accepted`; a webhook sink is a reference only with `reference_url`.
    #[cfg(feature = "postgres")]
    #[test]
    fn the_postgres_store_needs_a_reference_unless_none_is_attested() {
        use attenuo_audit::{ReplicationMode as M, RollbackReference as R};
        let with_reference =
            format!("{WEBHOOK_SINK}reference_url = \"https://sink.example.com/n\"\n");
        let none = "[token]\ndpop = \"off\"\n";
        let cases: &[(&str, M, R, bool)] = &[
            (S3_SINK, M::Synchronous, R::Required, true),
            (&with_reference, M::Storage, R::Required, true),
            (&with_reference, M::AsyncAccepted, R::Required, true),
            (S3_SINK, M::AsyncAccepted, R::Required, true),
            (WEBHOOK_SINK, M::Synchronous, R::Required, false),
            (none, M::Storage, R::Required, false),
            (none, M::Storage, R::NoneAttested, true),
            (WEBHOOK_SINK, M::Synchronous, R::NoneAttested, true),
            (WEBHOOK_SINK, M::AsyncAccepted, R::Required, false),
            (none, M::AsyncAccepted, R::NoneAttested, false),
            (S3_SINK, M::AsyncAccepted, R::NoneAttested, false),
        ];
        for (text, mode, reference, ok) in cases {
            let cfg = Config::from_toml(text).unwrap();
            let got = check_postgres_seam(&cfg, &pg(Some(*mode), *reference));
            assert_eq!(got.is_ok(), *ok, "{text} {mode} {reference:?}: {got:?}");
        }
    }

    /// `[encryption]` is refused by the start itself, whatever its values (ADR-0040, plan PR 4):
    /// the key ring is not reachable from a config until plan PR 7.
    #[test]
    fn a_start_with_encryption_is_refused() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("config/example.toml")).unwrap();
        let mut cfg = Config::from_toml(&format!(
            "{text}\n[encryption]\nbackend = \"file\"\nkey_path = \"/run/attenuo/kek\"\n"
        ))
        .unwrap();
        cfg.policy.policies_path = Some(root.join("config/policies/default.cedar"));
        cfg.issuer.private_key_pem_path = None;
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.encryption.as_ref().unwrap().check().unwrap();
        let err = AppState::from_config(&cfg).err().expect("refused");
        assert!(
            format!("{err:#}").contains("[encryption] is not accepted yet"),
            "{err:#}"
        );
        cfg.encryption = None;
        AppState::from_config(&cfg).unwrap();
    }

    /// The shipped example config and policy file load together (the policy validates against
    /// the example catalog).
    #[test]
    fn example_config_builds_state() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("config/example.toml")).unwrap();
        let mut cfg = Config::from_toml(&text).unwrap();
        cfg.policy.policies_path = Some(root.join("config/policies/default.cedar"));
        cfg.issuer.private_key_pem_path = None;
        cfg.audit.sqlite_path = ":memory:".into();
        let state = AppState::from_config(&cfg).unwrap();
        let ids = state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot()
            .policy_ids();
        assert!(ids.contains(&"permit_readonly_tools".to_string()));
        assert!(state.admin_credentials.snapshot().is_empty());
    }

    /// The example config's agent secrets are published: the start refuses them when the
    /// server listens off loopback, after the admin token check, and starts once the entries
    /// hold other secrets. On loopback the same config starts (`example_config_builds_state`).
    #[test]
    fn a_start_off_loopback_refuses_the_example_client_secrets() {
        use sha2::Digest as _;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("config/example.toml")).unwrap();
        let mut cfg = Config::from_toml(&text).unwrap();
        cfg.policy.policies_path = Some(root.join("config/policies/default.cedar"));
        cfg.issuer.private_key_pem_path = None;
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
        cfg.server.public_url = Some("https://attenuo.example.com".into());
        cfg.admin.listen = Some("127.0.0.1:9102".parse().unwrap());
        cfg.admin.token = Some(hex::encode(sha2::Sha256::digest(b"admin token for a test")));
        cfg.approvals.allow_unset_client_id = true;
        let err = AppState::from_config(&cfg).err().expect("refused");
        let err = format!("{err:#}");
        assert!(err.contains("published example secret"), "{err}");
        assert!(
            err.contains("[[agents]] `planner`, [[agents]] `coder`"),
            "{err}"
        );
        for (n, agent) in cfg.agents.iter_mut().enumerate() {
            agent.secret_sha256 = Some(hex::encode(sha2::Sha256::digest(
                format!("a secret of this test, {n}").as_bytes(),
            )));
        }
        AppState::from_config(&cfg).unwrap();
    }

    /// The leak demo's agent secrets (`demo-coder-secret`, `demo-tester-secret`) are published
    /// too: its loopback config is refused at a start off loopback. Its docker variant, which
    /// listens off loopback, holds a placeholder: unrendered it does not start, and rendered
    /// with the digest of a secret made at run time, as run-docker.sh does, it starts.
    #[test]
    fn a_start_off_loopback_refuses_the_leak_demo_client_secrets() {
        use sha2::Digest as _;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let demo = root.join("examples/github-leak-demo");
        let prepare = |text: &str| {
            let mut cfg = Config::from_toml(text).unwrap();
            cfg.policy.policies_path = Some(demo.join("policy.cedar"));
            cfg.audit.sqlite_path = ":memory:".into();
            cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
            cfg.server.public_url = Some("http://127.0.0.1:8080".into());
            cfg.admin.token = Some(hex::encode(sha2::Sha256::digest(b"admin token for a test")));
            cfg.dev.allow_root_mint_off_loopback = true;
            if cfg.admin.listen.is_none() {
                cfg.admin.listen = Some("127.0.0.1:9102".parse().unwrap());
            }
            cfg
        };
        let text = std::fs::read_to_string(demo.join("config.toml")).unwrap();
        let err = format!(
            "{:#}",
            AppState::from_config(&prepare(&text))
                .err()
                .expect("refused")
        );
        assert!(err.contains("published example secret"), "{err}");
        assert!(
            err.contains("[[agents]] `coder`, [[agents]] `tester`"),
            "{err}"
        );
        let docker = std::fs::read_to_string(demo.join("config.docker.toml")).unwrap();
        let err = format!(
            "{:#}",
            AppState::from_config(&prepare(&docker))
                .err()
                .expect("refused")
        );
        assert!(
            err.contains("[[agents]] `coder`: secret_sha256 must be 64 hex characters"),
            "{err}"
        );
        for published in ["demo-coder-secret", "demo-tester-secret"] {
            let digest = hex::encode(sha2::Sha256::digest(published.as_bytes()));
            let cfg = prepare(&docker.replace("@CODER_SECRET_SHA256@", &digest));
            let err = format!("{:#}", AppState::from_config(&cfg).err().expect("refused"));
            assert!(
                err.contains("[[agents]] `coder`: secret_sha256 is the digest"),
                "{err}"
            );
        }
        let digest = hex::encode(sha2::Sha256::digest(b"a secret made at run time"));
        AppState::from_config(&prepare(&docker.replace("@CODER_SECRET_SHA256@", &digest))).unwrap();
    }

    /// SR-64: a policy that asks for approvals with `[approvals] client_id` unset warns on a
    /// loopback listener, refuses to start off loopback, and starts there with
    /// `allow_unset_client_id`. Setting `client_id`, or loading no approval policy, is quiet.
    #[test]
    fn unset_approval_client_id_warns_or_refuses_sr64() {
        let dir = tempfile::tempdir().unwrap();
        let asks = dir.path().join("asks.cedar");
        std::fs::write(
            &asks,
            "@id(\"ask_everything\")\n@obligation(\"approval\")\n\
             forbid (principal, action, resource) unless { context.approval.present };\n\
             @id(\"permit_all\")\npermit (principal, action, resource);\n",
        )
        .unwrap();
        let plain = dir.path().join("plain.cedar");
        std::fs::write(&plain, "permit (principal, action, resource);\n").unwrap();
        let config = |listen: &str, policies: &Path, client_id: Option<&str>, allow: bool| {
            let mut cfg = Config::default();
            cfg.server.listen = listen.parse().unwrap();
            cfg.server.public_url = Some("https://attenuo.example".into());
            cfg.admin.token = Some("0123456789abcdef0123456789abcdef".into());
            cfg.policy.policies_path = Some(policies.to_path_buf());
            cfg.approvals.client_id = client_id.map(str::to_string);
            cfg.approvals.allow_unset_client_id = allow;
            // Off loopback the admin API needs a listener of its own (S-1).
            cfg.admin.listen = Some("127.0.0.1:9102".parse().unwrap());
            cfg
        };
        let state = AppState::from_config(&config("127.0.0.1:8080", &asks, None, false)).unwrap();
        assert!(state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot()
            .asks_for_approval());
        // Loopback: starts, and the check says to warn.
        let cfg = config("127.0.0.1:8080", &asks, None, false);
        assert!(cfg
            .approvals
            .audience_check(true, cfg.server.listen)
            .unwrap());
        // Off loopback: refuses, naming the key.
        let err = AppState::from_config(&config("0.0.0.0:8080", &asks, None, false))
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("[approvals] client_id"), "{err}");
        assert!(err.contains("allow_unset_client_id"), "{err}");
        assert!(err.contains("SR-64"), "{err}");
        // The override starts it, still with the warning.
        let cfg = config("0.0.0.0:8080", &asks, None, true);
        AppState::from_config(&cfg).unwrap();
        assert!(cfg
            .approvals
            .audience_check(true, cfg.server.listen)
            .unwrap());
        // A client id, or no approval policy, needs neither.
        let cfg = config("0.0.0.0:8080", &asks, Some("attenuo-approvals"), false);
        AppState::from_config(&cfg).unwrap();
        assert!(!cfg
            .approvals
            .audience_check(true, cfg.server.listen)
            .unwrap());
        let cfg = config("0.0.0.0:8080", &plain, None, false);
        let state = AppState::from_config(&cfg).unwrap();
        assert!(!state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot()
            .asks_for_approval());
        assert!(!cfg
            .approvals
            .audience_check(false, cfg.server.listen)
            .unwrap());
    }

    /// A catalog input declared `decimal` in the config: a fractional amount reaches the policy
    /// as a Cedar decimal, and a string where it is declared is refused before Cedar with
    /// `input_type_mismatch`, the reason the proxy relays in its `-32003` error. User
    /// attributes cannot be declared `decimal`.
    #[test]
    fn a_decimal_catalog_input_from_the_config() {
        use attenuo_core::{
            AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, ToolCall,
        };
        let dir = tempfile::tempdir().unwrap();
        let policies = dir.path().join("bank.cedar");
        std::fs::write(
            &policies,
            "permit (principal, action == Action::\"banking/send_money\", resource) when {\n\
             context.input has amount && context.input.amount.lessThan(decimal(\"100.0\")) };\n",
        )
        .unwrap();
        let mut cfg = Config::from_toml(
            r#"
            [policy.catalog.banking.send_money]
            inputs = { recipient = "string", amount = "decimal" }
            "#,
        )
        .unwrap();
        cfg.policy.policies_path = Some(policies);
        let (engine, ..) = build_engine(&cfg, &PolicyBounds::default()).unwrap();
        let now = OffsetDateTime::now_utc();
        let chain = DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("banking", "send_money")]),
            now,
            Duration::hours(1),
            LeaseId::new("l1"),
        )
        .unwrap();
        let send = |amount: serde_json::Value| {
            let call = ToolCall::new(
                "banking",
                "send_money",
                serde_json::json!({"recipient": "A", "amount": amount}),
            );
            engine.authorize(&chain, &call, now)
        };
        assert_eq!(send(serde_json::json!(12.5)).reason, "policy_allow");
        assert_eq!(send(serde_json::json!(150)).reason, "policy_deny");
        let out = send(serde_json::json!("12.5"));
        assert_eq!(out.reason, attenuo_policy::REASON_INPUT_TYPE_MISMATCH);
        assert_eq!(
            out.diagnostics,
            vec!["input.amount: expected decimal, got string".to_string()]
        );

        cfg.policy
            .user_attributes
            .insert("limit".into(), "decimal".into());
        let err = build_engine(&cfg, &PolicyBounds::default())
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("decimal is a catalog input type only"),
            "{err}"
        );
    }

    #[test]
    fn lease_interval_defaults_to_300_and_must_be_positive() {
        let mut cfg = Config::default();
        assert_eq!(cfg.issuer.lease_interval_seconds, 300);
        let state = AppState::from_config(&cfg).unwrap();
        assert_eq!(
            state.tenants().default_tenant().lease_interval,
            Duration::seconds(300)
        );
        let now = OffsetDateTime::now_utc();
        // The token's expiry wins when it is sooner than one interval.
        let soon = now + Duration::seconds(10);
        assert_eq!(
            state
                .tenants()
                .default_tenant()
                .initial_lease_expiry(now, soon),
            soon
        );
        let late = now + Duration::hours(1);
        assert_eq!(
            state
                .tenants()
                .default_tenant()
                .initial_lease_expiry(now, late),
            now + Duration::seconds(300)
        );
        cfg.issuer.lease_interval_seconds = 0;
        assert!(AppState::from_config(&cfg).is_err());
    }

    /// `[issuer] max_ttl_seconds`: `default_ttl_seconds` when unset, refused below it, and
    /// what the keys in force cap a root token at.
    #[test]
    fn max_ttl_defaults_to_the_default_ttl_and_may_not_be_below_it() {
        let mut cfg = Config::default();
        cfg.issuer.default_ttl_seconds = 600;
        assert_eq!(cfg.issuer.max_ttl_seconds, None);
        let keys = AppState::from_config(&cfg)
            .unwrap()
            .tenants()
            .default_tenant()
            .keys();
        assert_eq!(keys.max_ttl(), Duration::seconds(600));
        assert_eq!(keys.root_ttl(None), Duration::seconds(600));
        assert_eq!(keys.root_ttl(Some(601)), Duration::seconds(600));
        assert_eq!(keys.root_ttl(Some(u64::MAX)), Duration::seconds(600));
        assert_eq!(keys.root_ttl(Some(5)), Duration::seconds(5));

        cfg.issuer.max_ttl_seconds = Some(600);
        AppState::from_config(&cfg).unwrap();
        cfg.issuer.max_ttl_seconds = Some(7200);
        let keys = AppState::from_config(&cfg)
            .unwrap()
            .tenants()
            .default_tenant()
            .keys();
        assert_eq!(keys.max_ttl(), Duration::seconds(7200));
        assert_eq!(keys.root_ttl(None), Duration::seconds(600));
        assert_eq!(keys.root_ttl(Some(7201)), Duration::seconds(7200));

        for below in [599, 0] {
            cfg.issuer.max_ttl_seconds = Some(below);
            let err = AppState::from_config(&cfg).err().unwrap();
            assert!(
                format!("{err:#}").contains(&format!(
                    "max_ttl_seconds ({below}) is below issuer.default_ttl_seconds (600)"
                )),
                "{err:#}"
            );
        }
        cfg.issuer.max_ttl_seconds = Some(u64::MAX);
        let err = AppState::from_config(&cfg).err().unwrap();
        assert!(
            format!("{err:#}").contains("max_ttl_seconds is too large"),
            "{err:#}"
        );
    }

    /// The key is read from `[issuer]` in a config file, and is unset when absent.
    #[test]
    fn max_ttl_is_read_from_the_issuer_table() {
        let cfg: Config =
            toml::from_str("[issuer]\ndefault_ttl_seconds = 60\nmax_ttl_seconds = 120\n").unwrap();
        assert_eq!(cfg.issuer.max_ttl_seconds, Some(120));
        let cfg: Config = toml::from_str("[issuer]\n").unwrap();
        assert_eq!(cfg.issuer.max_ttl_seconds, None);
    }

    #[test]
    fn authzen_max_batch_defaults_to_64_and_must_be_positive() {
        let mut cfg = Config::default();
        assert_eq!(cfg.authzen.max_batch, 64);
        assert_eq!(AppState::from_config(&cfg).unwrap().authzen_max_batch, 64);
        cfg.authzen.max_batch = 0;
        let err = AppState::from_config(&cfg).err().unwrap();
        assert!(err.to_string().contains("max_batch"), "{err}");
    }

    #[test]
    fn actor_token_only_needs_a_trusted_issuer() {
        let mut cfg = Config::default();
        cfg.token.actor_auth = ActorAuth::ActorToken;
        let err = AppState::from_config(&cfg).err().unwrap();
        assert!(err.to_string().contains("[[actor_trust]]"), "{err}");
    }

    /// SR-08: unsigned AuthZEN chains cannot be switched on without a PEP to authenticate.
    #[test]
    fn unsigned_authzen_chains_need_peps() {
        let mut cfg = Config::default();
        cfg.authzen.allow_unsigned_chain = true;
        let err = AppState::from_config(&cfg).err().unwrap();
        assert!(err.to_string().contains("[[peps]]"), "{err}");
    }

    #[test]
    fn declared_user_attributes_extend_the_schema() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("p.cedar");
        std::fs::write(
            &policy,
            r#"@id("eng") permit(principal, action, resource)
               when { context.originating_user.attributes has groups &&
                      context.originating_user.attributes.groups.contains("eng") &&
                      context.originating_user.attributes has department &&
                      context.originating_user.attributes.department == "platform" };"#,
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.policy.policies_path = Some(policy);

        let warnings = |cfg: &Config| {
            let state = AppState::from_config(cfg).unwrap();
            let engine = state
                .tenants()
                .default_tenant()
                .pipeline
                .policy()
                .snapshot();
            engine.validation_warnings().to_vec()
        };
        assert!(!warnings(&cfg).is_empty(), "undeclared attributes warn");

        cfg.policy.user_attributes = [
            ("groups".to_string(), "set<string>".to_string()),
            ("department".to_string(), "string".to_string()),
        ]
        .into();
        assert!(warnings(&cfg).is_empty());
        let state = AppState::from_config(&cfg).unwrap();
        let schema = state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot()
            .schema_text()
            .to_string();
        assert!(schema.contains("\"groups\"?: Set<String>"), "{schema}");
        assert!(schema.contains("\"department\"?: String"), "{schema}");

        cfg.policy.user_attributes = [("groups".to_string(), "list".to_string())].into();
        let err = AppState::from_config(&cfg).err().unwrap().to_string();
        assert!(err.contains("user_attributes.groups"), "{err}");
    }

    #[test]
    fn a_custom_base_schema_is_used_and_checked_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("p.cedar");
        std::fs::write(
            &policy,
            r#"@id("owned") permit(principal, action, resource)
               when { resource has owner && resource.owner == "alice" };"#,
        )
        .unwrap();
        let schema = dir.path().join("base.cedarschema");
        let extended = attenuo_policy::DEFAULT_SCHEMA.replace(
            "    destructive: Bool,\n",
            "    destructive: Bool,\n    owner?: String,\n",
        );
        std::fs::write(&schema, &extended).unwrap();
        let mut cfg = Config::default();
        cfg.policy.policies_path = Some(policy);

        // Against the default base the policy reads an undeclared attribute: impossible.
        let state = AppState::from_config(&cfg).unwrap();
        let warned = !state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot()
            .validation_warnings()
            .is_empty();
        assert!(warned);

        cfg.policy.schema_path = Some(schema.clone());
        let state = AppState::from_config(&cfg).unwrap();
        let engine = state
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot();
        assert!(engine.validation_warnings().is_empty());
        assert!(engine.schema_text().contains("owner?: String"));
        drop(engine);

        // A base without what the engine needs refuses to start, and says why.
        std::fs::write(
            &schema,
            extended.replace("sensitive: Bool", "sensitive?: Bool"),
        )
        .unwrap();
        let err = format!("{:#}", AppState::from_config(&cfg).err().unwrap());
        assert!(err.contains("custom base schema"), "{err}");
        assert!(err.contains("sensitive"), "{err}");

        cfg.policy.schema_path = Some(dir.path().join("missing.cedarschema"));
        let err = format!("{:#}", AppState::from_config(&cfg).err().unwrap());
        assert!(err.contains("[policy] schema_path"), "{err}");
    }

    /// The single-writer fence (audit A-2): a second server on the same SQLite file refuses
    /// to start, naming the lock file and the holder, and starts once the first is gone.
    #[test]
    fn a_second_server_on_one_file_is_refused_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir
            .path()
            .join("data/audit.sqlite")
            .to_string_lossy()
            .into_owned();
        let (router, first) = crate::build(&cfg).unwrap();
        let lock = first.store_fence().unwrap().to_path_buf();
        assert!(
            lock.ends_with("data/audit.sqlite.lock"),
            "{}",
            lock.display()
        );

        let err = crate::build(&cfg)
            .err()
            .expect("a second server must not start");
        let text = format!("{err:#}");
        assert!(text.contains("single-writer fence"), "{text}");
        assert!(text.contains("audit.sqlite.lock"), "{text}");
        assert!(
            text.contains(&format!("pid {}", std::process::id())),
            "{text}"
        );
        assert!(text.contains("strategy: Recreate"), "{text}");
        assert!(matches!(
            err.downcast_ref::<attenuo_audit::AuditError>(),
            Some(attenuo_audit::AuditError::Fenced { .. })
        ));

        drop(router);
        drop(first);
        let (_router, second) = crate::build(&cfg).unwrap();
        assert_eq!(second.store_fence(), Some(lock.as_path()));
    }

    /// A database file written by a newer attenuo (a higher schema version) stops start-up
    /// with an error naming both versions, before anything in it is changed, and the fence is
    /// released so that the newer binary can start on it.
    #[test]
    fn a_database_from_a_newer_build_refuses_to_start() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
        let (router, state) = crate::build(&cfg).unwrap();
        drop((router, state));
        let newer = attenuo_audit::SCHEMA_VERSION + 1;
        rusqlite::Connection::open(&db)
            .unwrap()
            .pragma_update(None, "user_version", newer)
            .unwrap();

        let err = crate::build(&cfg)
            .err()
            .expect("an older binary must not open a newer file");
        let text = format!("{err:#}");
        assert!(text.contains("opening audit log"), "{text}");
        assert!(text.contains(&format!("schema version {newer}")), "{text}");
        assert!(
            text.contains(&format!("up to {}", attenuo_audit::SCHEMA_VERSION)),
            "{text}"
        );
        assert!(matches!(
            err.downcast_ref::<attenuo_audit::AuditError>(),
            Some(attenuo_audit::AuditError::SchemaTooNew { .. })
        ));
        let version: u32 = rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, newer, "the refused file is left as it was");
        // The failed start released the fence.
        drop(attenuo_audit::WriterFence::acquire(&db).unwrap());
    }

    /// A start that cannot end the access of a restored backup is refused, and changes nothing:
    /// its last write fails here, so what it had ended by then is back, and the mark is still
    /// there for the next start.
    #[test]
    fn a_start_that_cannot_end_the_restored_access_is_refused() {
        use attenuo_audit::BackupMarkAsk::{EndAccess, Show};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
        drop(crate::build(&cfg).unwrap());
        let sql = |text: &str| {
            let c = rusqlite::Connection::open(&db).unwrap();
            c.execute_batch(text).unwrap();
        };
        sql("INSERT INTO leases (tenant, id, expires_at) \
               VALUES ('default', 'l', '2100-01-01T00:00:00Z'); \
             INSERT INTO run_spans (chain_id, hash, seq, tenant) \
               VALUES ('l', x'01', 1, 'default'); \
             INSERT INTO run_span_counts (chain_id, spans, tenant) VALUES ('l', 1, 'default'); \
             INSERT INTO console_sessions (id_sha256, issuer, subject, display, claims, role, \
               csrf_sha256, created_at, last_seen, expires_at) \
               VALUES (zeroblob(32), 'i', 's', 'd', '{}', 'viewer', zeroblob(32), 1, 1, 2);");
        let marked = attenuo_audit::backup_mark(&db, EndAccess).unwrap().mark;
        // The new mark is the last write of the ending.
        sql(
            "CREATE TRIGGER kept BEFORE UPDATE ON audit_meta WHEN NEW.key = 'backup_copy' \
             BEGIN SELECT RAISE(ABORT, 'no new mark'); END;",
        );
        // The live leases, the spans and the sessions.
        let left = || -> [i64; 3] {
            let c = rusqlite::Connection::open(&db).unwrap();
            [
                "leases WHERE revoked_at IS NULL",
                "run_spans",
                "console_sessions",
            ]
            .map(|t| {
                let count = format!("SELECT count(*) FROM {t}");
                c.query_row(&count, [], |r| r.get(0)).unwrap()
            })
        };

        let err = crate::build(&cfg).err().expect("the start is refused");
        let text = format!("{err:#}");
        assert!(text.contains("ending the access"), "{text}");
        assert!(text.contains("no new mark"), "{text}");
        assert_eq!(left(), [1, 1, 1]);
        let mark = attenuo_audit::backup_mark(&db, Show).unwrap().mark;
        assert!(mark.is_some() && mark == marked, "{mark:?}");

        sql("DROP TRIGGER kept");
        drop(crate::build(&cfg).unwrap());
        assert_eq!(left(), [0, 0, 0]);
        assert_eq!(attenuo_audit::backup_mark(&db, Show).unwrap().mark, None);
    }

    /// The stores of a file outlive the state when something else holds them: a router's
    /// copy of the default tenant's pipeline (the proxy's authorizer) is dropped after the
    /// server's routes, and with it the stores, whose close still writes the file (the last
    /// WAL checkpoint). Until the last of them (the audit log, the lease store) is closed the
    /// fence is held and `released` waits; then the file is closed, its WAL checkpointed.
    #[tokio::test(flavor = "multi_thread")]
    async fn released_waits_for_the_stores_a_tenant_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let mut wal = db.clone().into_os_string();
        wal.push("-wal");
        let wal = std::path::PathBuf::from(wal);
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
        let open_files = || -> Vec<std::path::PathBuf> {
            if cfg!(target_os = "linux") {
                std::fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
                    .filter(|p| p.starts_with(dir.path()))
                    .collect()
            } else {
                Vec::new()
            }
        };
        let fenced = || {
            matches!(
                attenuo_audit::WriterFence::acquire(&db),
                Err(attenuo_audit::AuditError::Fenced { .. })
            )
        };
        let wait = std::time::Duration::from_millis(300);
        for audit_last in [true, false] {
            let (router, state) = crate::build(&cfg).unwrap();
            drop(router);
            let tenant = Arc::clone(state.tenants().default_tenant());
            let leases = Arc::clone(&tenant.stores.leases);
            let audit = Arc::clone(&tenant.stores.audit);
            drop(tenant);
            let mut released = Box::pin(state.released());
            drop(state);
            let (first, last): (Box<dyn std::any::Any>, Box<dyn std::any::Any>) = if audit_last {
                (Box::new(leases), Box::new(audit))
            } else {
                (Box::new(audit), Box::new(leases))
            };
            for held in [Some(first), None] {
                assert!(
                    tokio::time::timeout(wait, &mut released).await.is_err(),
                    "released while a store is held (audit last: {audit_last})"
                );
                assert!(fenced(), "the fence is held while a store is open");
                if cfg!(target_os = "linux") {
                    assert!(open_files().contains(&db), "a store is still open");
                }
                drop(held);
            }
            drop(last);
            tokio::time::timeout(std::time::Duration::from_secs(10), &mut released)
                .await
                .expect("released once the stores are closed");
            // Closed: the last checkpoint emptied the WAL, and no file of the store is open.
            assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);
            assert!(
                open_files().is_empty(),
                "open after the release: {:?}",
                open_files()
            );
            assert!(!fenced(), "the fence is released");
        }
    }

    /// An in-memory store is private to its process: no fence, and any number of them.
    #[test]
    fn in_memory_stores_take_no_fence() {
        let cfg = Config::default();
        assert_eq!(cfg.audit.sqlite_path, ":memory:");
        let a = AppState::from_config(&cfg).unwrap();
        let b = AppState::from_config(&cfg).unwrap();
        assert!(a.store_fence().is_none() && b.store_fence().is_none());
    }

    #[test]
    fn audit_append_limits_are_range_checked() {
        for (queue, timeout, bad) in [
            (15, 10, Some("append_queue_max")),
            (1_000_001, 10, Some("append_queue_max")),
            (1024, 0, Some("append_timeout_seconds")),
            (1024, 301, Some("append_timeout_seconds")),
            (16, 1, None),
            (1_000_000, 300, None),
        ] {
            let mut cfg = Config::default();
            cfg.audit.append_queue_max = queue;
            cfg.audit.append_timeout_seconds = timeout;
            match (AppState::from_config(&cfg), bad) {
                (Ok(_), None) => {}
                (Err(e), Some(key)) => assert!(e.to_string().contains(key), "{e}"),
                (Ok(_), Some(key)) => panic!("{key}: {queue}/{timeout} accepted"),
                (Err(e), None) => panic!("{queue}/{timeout} refused: {e}"),
            }
        }
    }

    #[test]
    fn upstream_timeouts_are_range_checked() {
        for (connect, response, bad) in [
            (0, 30, Some("upstream_connect_timeout_seconds")),
            (301, 30, Some("upstream_connect_timeout_seconds")),
            (5, 0, Some("upstream_response_timeout_seconds")),
            (5, 3601, Some("upstream_response_timeout_seconds")),
            (1, 1, None),
            (300, 3600, None),
        ] {
            let mut cfg = Config::default();
            cfg.proxy.upstream_connect_timeout_seconds = connect;
            cfg.proxy.upstream_response_timeout_seconds = response;
            match (AppState::from_config(&cfg), bad) {
                (Ok(_), None) => {}
                (Err(e), Some(key)) => assert!(e.to_string().contains(key), "{e}"),
                (Ok(_), Some(key)) => panic!("{key}: {connect}/{response} accepted"),
                (Err(e), None) => panic!("{connect}/{response} refused: {e}"),
            }
        }
    }

    /// SR-103: the data directory the server creates for `sqlite_path`, the database, its
    /// lock file and SQLite's `-wal` and `-shm` files are the server user's alone.
    #[cfg(unix)]
    #[test]
    fn storage_files_are_owner_only_sr103() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data/attenuo");
        let db = data.join("audit.sqlite");
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = db.display().to_string();
        let state = AppState::from_config(&cfg).unwrap();
        assert_eq!(mode(&data), 0o700);
        for name in [
            "audit.sqlite",
            "audit.sqlite.lock",
            "audit.sqlite-wal",
            "audit.sqlite-shm",
        ] {
            assert_eq!(mode(&data.join(name)), 0o600, "{name}");
        }
        drop(state);
    }

    #[test]
    fn issuer_key_is_written_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("k/issuer.pem"));
        let a = AppState::from_config(&cfg).unwrap();
        let b = AppState::from_config(&cfg).unwrap();
        assert_eq!(
            a.tenants().default_tenant().keys().issuer.public_key_pem(),
            b.tenants().default_tenant().keys().issuer.public_key_pem()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("k/issuer.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// Multi-replica step 2: a database on a network filesystem stops start-up with the
    /// stable error, naming the filesystem and the escape hatch.
    #[test]
    fn a_network_filesystem_refuses_to_start() {
        use attenuo_audit::{AuditError, Filesystem};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        for fs in ["nfs", "cifs", "smb2", "9p", "ceph", "lustre", "smbfs"] {
            let err = filesystem_verdict(&db, Ok(Filesystem::Network(fs)), false).unwrap_err();
            let text = err.to_string();
            assert!(matches!(err, AuditError::NetworkFilesystem { fs: f, .. } if f == fs));
            let shown = std::fs::canonicalize(dir.path()).unwrap();
            assert!(
                text.starts_with(&format!(
                    "{} is on a network filesystem ({fs}): ",
                    shown.display()
                )),
                "{text}"
            );
            assert!(
                text.contains("`[audit] allow_network_filesystem = true`"),
                "{text}"
            );
            assert!(text.contains("ReadWriteOnce"), "{text}");
        }
    }

    /// The escape hatch, FUSE, a local filesystem and a failed or unsupported probe all
    /// start: only a known network filesystem without the setting is refused.
    #[test]
    fn everything_but_a_known_network_filesystem_starts() {
        use attenuo_audit::Filesystem;
        let db = Path::new("/var/lib/attenuo/audit.sqlite");
        assert!(filesystem_verdict(db, Ok(Filesystem::Network("nfs")), true).is_ok());
        for allow in [false, true] {
            assert!(filesystem_verdict(db, Ok(Filesystem::Fuse), allow).is_ok());
            assert!(filesystem_verdict(db, Ok(Filesystem::Other), allow).is_ok());
            let failed = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
            assert!(filesystem_verdict(db, Err(failed), allow).is_ok());
            let unsupported = std::io::Error::from(std::io::ErrorKind::Unsupported);
            assert!(filesystem_verdict(db, Err(unsupported), allow).is_ok());
        }
    }

    /// The real probe on a temp directory (local on any test machine) lets the server start
    /// on a file there, with the setting at its default.
    #[test]
    fn a_local_temp_dir_passes_the_filesystem_check() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data/audit.sqlite");
        std::fs::create_dir(dir.path().join("data")).unwrap();
        check_filesystem(&db, false).unwrap();
        let mut cfg = Config::default();
        assert!(!cfg.audit.allow_network_filesystem);
        cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
        let (_router, state) = crate::build(&cfg).unwrap();
        assert!(state.store_fence().is_some());
    }
}
