//! Server configuration, read from a TOML file.
//!
//! The file path comes from `--config` or, if that is absent, the `ATTENUO_CONFIG`
//! environment variable. See `config/example.toml` for an annotated example. Relative paths in
//! the file are resolved against the current working directory.
//!
//! `ATTENUO__<SECTION>__<KEY>` variables override scalar keys of the file before the startup
//! checks run ([`Config::load_with_env`], `overrides`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use attenuo_core::{Capability, CapabilitySet};
use attenuo_policy::{AnnotationImport, ToolAttrs, ToolCatalog, UnknownTools};
use attenuo_proxy::UpstreamConfig;
use attenuo_token::{MayAct, UserKeyClaim};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod connect;
mod console_oidc;
mod console_scim;
mod gcp_kms;
mod overrides;
mod pkcs11;
pub(crate) mod start_digest;
mod store;
mod tenancy;
mod token_brokers;
mod token_signing;
mod upstream_providers;

pub use attenuo_encryption::section::{
    EncryptionBackend, EncryptionSection, EncryptionVaultSection, DEFAULT_DEK_MAX_AGE_SECONDS,
    DEFAULT_INDEX_KEY_MAX_AGE_SECONDS, DEFAULT_MAX_UNWRAPS_PER_REQUEST, DEK_MAX_AGE_RANGE,
    INDEX_KEY_MAX_AGE_RANGE, MAX_UNWRAPS_PER_REQUEST_RANGE, MIN_CACHED_KEYS,
};
pub use connect::UserConnections;
pub(crate) use connect::MAX_SIGN_INS as MAX_CONNECT_SIGN_INS;
pub use connect::{
    ConnectSection, ConnectSignIn, DEFAULT_MAX_CONNECTION_DAYS, MAX_CONNECTION_DAYS_RANGE,
};
pub use console_oidc::{
    check_roles, claim_name_ok, roles_from_toml, CheckedOidc, ConsoleOidcSection,
    ConsoleRoleMapping, CALLBACK_PATH, DEFAULT_SIGN_IN_CALLS_PER_SECOND, MAX_IDLE_MINUTES,
    MAX_SESSION_HOURS, MAX_SIGN_IN_CALLS_PER_SECOND, MAX_STEP_UP_SECONDS,
};
pub(crate) use console_scim::check_scim_tokens;
pub use console_scim::{
    scim_tokens_from_toml, ConsoleScimSection, ConsoleScimToken, UnknownAccountsRule,
    MAX_ACCOUNTS_RANGE, MAX_GROUPS_RANGE, MAX_MEMBERS_RANGE, MAX_SCIM_TOKENS, SCIM_REQUESTS_RANGE,
};
pub use gcp_kms::{GcpCredentials, GcpKmsSignerSection, GcpProtectionLevel};
pub use overrides::{EnvOverride, OVERRIDE_PREFIX};
pub use pkcs11::{Pkcs11Mechanism, Pkcs11SignerSection};
pub use store::{
    StoreBackend, StoreReplication, StoreRollbackReference, StoreSection, StoreTls,
    MAX_LEADER_TTL_SECONDS, MAX_POOL_SIZE, MAX_TIMEOUT_MS, START_SKEW_FACTOR,
};
pub(crate) use tenancy::check_idp_skews;
pub use tenancy::{
    default_shares_fit, share_part, tenants_total, DefaultSplit, ExplicitShares, PinnedImport,
    ReuseName, TenancySection, TenancyVaultSection, TenantCaps, TenantOverride, TenantTotals,
    TenantVaultKey, Unfit, DEFAULT_MAX_POLICY_BYTES, DEFAULT_MAX_POLICY_CHECKS,
    DEFAULT_TENANT_AUDIT_QUEUE, DEFAULT_TENANT_STREAMS, MAX_KEY_PREFIX, MAX_POLICY_BYTES,
    MAX_POLICY_CHECKS,
};
pub(crate) use token_brokers::MAX_BROKERS as MAX_TOKEN_BROKERS;
pub(crate) use token_brokers::{check_exchange_keys, exchanges};
pub use token_brokers::{
    BrokerClientAuth, BrokerGrant, BrokerSecrets, TokenBroker, DEFAULT_MAX_CACHE_SECONDS,
    MAX_CACHE_SECONDS_RANGE,
};
pub use token_signing::{
    DelegatedKeyTimes, TokenSigning, TokenSigningKeys, DEFAULT_DELEGATED_KEY_LIFETIME,
    DEFAULT_PUBLISH_AHEAD, DELEGATED_KEY_LIFETIME_RANGE, MIN_PUBLISH_AHEAD,
};
pub(crate) use upstream_providers::{
    check_connection_keys, MAX_PROVIDERS as MAX_UPSTREAM_PROVIDERS,
};
pub use upstream_providers::{UpstreamProvider, UpstreamProviderKind};

/// Environment variable that names the config file when `--config` is not given.
pub const CONFIG_ENV: &str = "ATTENUO_CONFIG";

/// Environment variable that, when set, replaces `[admin] token` (so the secret need not be in
/// the file). The CLI reads the same variable.
pub const ADMIN_TOKEN_ENV: &str = "ATTENUO_ADMIN_TOKEN";

/// Minimum length of `[admin] token` of a server that another host can reach.
pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

/// Admin tokens that have appeared in examples and docs. Refused when another host can reach the
/// server, whatever their length.
pub const PLACEHOLDER_ADMIN_TOKENS: &[&str] = &[
    "dev-admin-token-change-me",
    "demo-admin-token",
    "test-admin-token",
    "change-me",
    "changeme",
    "admin",
    "secret",
    "password",
];

/// Client secrets that shipped configs, examples and docs use for `[[agents]]` entries. An
/// `[[agents]]` or `[[peps]]` entry whose `secret_sha256` is the SHA-256 of one of them is
/// refused when another host can reach the server, as [`PLACEHOLDER_ADMIN_TOKENS`] are.
///
/// The shipped configs that listen off loopback inside a container (the docker-compose demo,
/// the compose high-availability demo and the Helm chart's CI config) hold a placeholder where
/// the digest goes, which their scripts replace with the digest of a secret made at run time.
pub const PLACEHOLDER_CLIENT_SECRETS: &[&str] = &[
    "planner-secret-change-me",
    "coder-secret-change-me",
    "demo-planner-secret",
    "demo-reviewer-secret",
    "demo-auditor-secret",
    "demo-coder-secret",
    "demo-tester-secret",
    "bench-secret",
];

/// Whether `secret_sha256`, as written in an `[[agents]]` or `[[peps]]` entry (hex, in either
/// case), is the SHA-256 of one of [`PLACEHOLDER_CLIENT_SECRETS`].
pub fn is_placeholder_client_secret(secret_sha256: &str) -> bool {
    use sha2::Digest as _;
    let written = secret_sha256.trim();
    PLACEHOLDER_CLIENT_SECRETS
        .iter()
        .any(|s| hex::encode(sha2::Sha256::digest(s.as_bytes())).eq_ignore_ascii_case(written))
}

/// The `[[agents]]` and `[[peps]]` entries whose `secret_sha256` is the digest of a published
/// example secret ([`is_placeholder_client_secret`]), in file order, each as its section and
/// its id (escaped, and at most 200 characters of it).
pub fn placeholder_client_secrets(agents: &[AgentConfig], peps: &[AgentConfig]) -> Vec<String> {
    [("[[agents]]", agents), ("[[peps]]", peps)]
        .into_iter()
        .flat_map(|(section, list)| {
            list.iter()
                .filter(|a| {
                    a.secret_sha256
                        .as_deref()
                        .is_some_and(is_placeholder_client_secret)
                })
                .map(move |a| format!("{section} `{}`", crate::clientauth::shown(&a.id)))
        })
        .collect()
}

/// Refuse an `[[agents]]` or `[[peps]]` entry whose `secret_sha256` is the digest of a
/// published example secret ([`PLACEHOLDER_CLIENT_SECRETS`]) when the server is reached from
/// another host (`exposure`, what [`Config::exposed`] finds, as for the admin token check). On
/// loopback only, such an entry is accepted and the warning to log is returned. Run at start and
/// by `POST /admin/agents/reload`, both through `ClientRules::check`.
///
/// # Errors
///
/// When such an entry exists and `exposure` is `Some`. The message names the entries, never a
/// digest. It and the warning name at most 16 of them, and count the others.
pub(crate) fn check_client_secrets(
    agents: &[AgentConfig],
    peps: &[AgentConfig],
    exposure: Option<&Exposure>,
) -> anyhow::Result<Option<String>> {
    const NAMED: usize = 16;
    let mut found = placeholder_client_secrets(agents, peps);
    if found.is_empty() {
        return Ok(None);
    }
    let more = found.len().saturating_sub(NAMED);
    if more > 0 {
        found.truncate(NAMED);
        found.push(format!("{more} more"));
    }
    let problem = format!(
        "{}: secret_sha256 is the digest of a published example secret",
        found.join(", ")
    );
    let Some(exposure) = exposure else {
        return Ok(Some(format!(
            "{problem}; accepted because the server only listens on loopback. Give each \
             agent a random secret before the server is reached from another host."
        )));
    };
    anyhow::bail!(
        "{problem}, and {exposure} is not loopback. Give each such entry a random \
         secret (`openssl rand -hex 32`) and set secret_sha256 to its digest \
         (`printf %s \"$SECRET\" | sha256sum`)."
    )
}

/// The key of the admin API's own listener, as an [`Exposure`] names it.
const ADMIN_LISTEN: &str = "[admin] listen";
/// The key of the main listener, as an [`Exposure`] names it.
const SERVER_LISTEN: &str = "[server] listen";
/// The key of the public URL, as an [`Exposure`] names it.
const PUBLIC_URL: &str = "[server] public_url";
/// The key of the console listener, as an [`Exposure`] names it.
const ADMIN_UI_LISTEN: &str = "[admin_ui] listen";
/// The key of the console's address in a browser, as an [`Exposure`] names it.
const ADMIN_UI_REDIRECT: &str = "[admin_ui.oidc] redirect_uri";

/// A setting that says the server is reached from another host, for the message of a check that
/// refuses it. Written `[server] listen = 0.0.0.0:8080`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Exposure {
    key: &'static str,
    value: String,
}

impl std::fmt::Display for Exposure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} = {}", self.key, self.value)
    }
}

/// The whole configuration file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `[server]`: listen address and public URL.
    #[serde(default)]
    pub server: ServerSection,
    /// `[outgoing_tls]`: the TLS connections the server makes itself. Never serialized at its
    /// default, so the section digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "OutgoingTlsSection::is_default")]
    pub outgoing_tls: OutgoingTlsSection,
    /// `[issuer]`: token issuer identity, signing key, chain depth and lifetimes.
    #[serde(default)]
    pub issuer: IssuerSection,
    /// `[policy]`: the Cedar policy file and the tool catalog.
    #[serde(default)]
    pub policy: PolicySection,
    /// `[audit]`: the audit log database, checkpoints, durability and the optional external sink.
    #[serde(default)]
    pub audit: AuditSection,
    /// `[store]`: SQLite (the default) or the experimental Postgres store with a leader
    /// lease. See [`StoreSection`].
    #[serde(default)]
    pub store: StoreSection,
    /// MCP servers mounted at `/mcp/{name}`.
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
    /// `[[ext_authz]]`: servers an external gateway (agentgateway's HTTP `extAuthz`) may ask
    /// about at `/ext-authz/v1/mcp/{server}`. Empty by default, and then the route is not
    /// mounted. Checked by [`Config::check_ext_authz`].
    #[serde(default)]
    pub ext_authz: Vec<attenuo_proxy::ExtAuthzRoute>,
    /// `[admin]`: the bearer token for `/admin/*`.
    #[serde(default)]
    pub admin: AdminSection,
    /// Trusted identity providers for hop-0 intake (OIDC ID tokens and ID-JAG). See [`IdpConfig`].
    #[serde(default)]
    pub idps: Vec<IdpConfig>,
    /// `[[wag_issuers]]`: Workload Identity Providers whose Workload Authorization Grants are
    /// accepted at hop 0 (experimental, ADR-0042). See [`WagIssuerConfig`]. Never serialized
    /// when empty, so the section digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wag_issuers: Vec<WagIssuerConfig>,
    /// `[[token_brokers]]`: token endpoints of the company that give a user's own token for an
    /// upstream (experimental, ADR-0046). See [`TokenBroker`]. Never serialized when empty, so
    /// the section digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_brokers: Vec<TokenBroker>,
    /// `[connect]`: the pages on which users sign in once at each tool (ADR-0046 section 8).
    /// Absent by default, and then nothing changes; any `[connect]` section is refused at start
    /// until a later release accepts it. Never serialized when absent, so the section digests of
    /// a config without it are as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<ConnectSection>,
    /// `[[upstream_providers]]`: the tools at which users sign in on those pages. See
    /// [`UpstreamProvider`]. Refused at start as [`connect`](Self::connect), and never serialized
    /// when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_providers: Vec<UpstreamProvider>,
    /// Agents (OAuth clients) that may present user credentials at `POST /token`. When empty,
    /// every IdP intake request is rejected with `invalid_client`.
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    /// The ceiling of what a root token may carry, per (IdP issuer, agent[, subject]). Used by
    /// IdP intake and by the dev root mint. See [`RootGrant`].
    #[serde(default)]
    pub root_grants: Vec<RootGrant>,
    /// `[dev]`: development-only switches, all off by default.
    #[serde(default)]
    pub dev: DevSection,
    /// `[metrics]`: the Prometheus listener.
    #[serde(default)]
    pub metrics: MetricsSection,
    /// The opt-in admin console listener. See [`AdminUiSection`].
    #[serde(default)]
    pub admin_ui: AdminUiSection,
    /// `[proxy]`: the MCP proxy at `/mcp/{server}`.
    #[serde(default)]
    pub proxy: ProxySection,
    /// `[authzen]`: the AuthZEN evaluation endpoints.
    #[serde(default)]
    pub authzen: AuthzenSection,
    /// `[token]`: the `POST /token` exchange endpoint.
    #[serde(default)]
    pub token: TokenSection,
    /// `[oauth_discovery]`: OAuth discovery for MCP clients, the Protected Resource Metadata
    /// of each `/mcp/{server}` (RFC 9728) and the metadata of the token endpoint (RFC 8414).
    /// See [`OAuthDiscoverySection`] and [`crate::discovery`].
    #[serde(default)]
    pub oauth_discovery: OAuthDiscoverySection,
    /// Approvals of calls gated by `@obligation("approval")` (ADR-0009). See
    /// [`ApprovalsSection`].
    #[serde(default)]
    pub approvals: ApprovalsSection,
    /// Retention of session bindings (revoke by session). See [`LeasesSection`].
    #[serde(default)]
    pub leases: LeasesSection,
    /// Policy enforcement points allowed to send unsigned chains to the AuthZEN endpoint when
    /// `[authzen] allow_unsigned_chain = true`. Same shape as `[[agents]]`.
    #[serde(default)]
    pub peps: Vec<PepConfig>,
    /// Workload-identity issuers whose JWTs are accepted as RFC 8693 `actor_token` on an
    /// exchange (hop n to n+1). See [`ActorTrustConfig`].
    #[serde(default)]
    pub actor_trust: Vec<ActorTrustConfig>,
    /// `[telemetry]`: OpenTelemetry trace export, off by default
    /// ([`crate::telemetry::TelemetrySection`]).
    #[serde(default)]
    pub telemetry: crate::telemetry::TelemetrySection,
    /// `[logging]`: the log format and subject redaction ([`crate::logging::LoggingSection`]).
    #[serde(default)]
    pub logging: crate::logging::LoggingSection,
    /// `[limits]`: the in-flight cap, request timeouts and per-caller rate limits of the main
    /// listener. See [`LimitsSection`].
    #[serde(default)]
    pub limits: LimitsSection,
    /// `[tenancy]`: many tenants in one deployment (ADR-0039). Absent by default, and then
    /// nothing changes; `enabled = true` needs a store `attenuo store enable-tenancy` turned
    /// tenancy on for ([`TenancySection::enabled`]). Never serialized when absent, so the section
    /// digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancySection>,
    /// `[encryption]`: stored content sealed under a key the customer holds (ADR-0040).
    /// Absent by default, and then nothing changes; any `[encryption]` section is refused at
    /// start until a later release accepts it ([`EncryptionSection::refuse_at_start`]). Never
    /// serialized when absent, so the section digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionSection>,
    /// The file this configuration was read from: set by [`Config::load`] and
    /// [`Config::load_with_env`], `None` for a configuration built in code or parsed from text.
    /// Not a key of the file. `POST /admin/operators/reload` re-reads `[[admin.operators]]`
    /// from it, and refuses with 409 `reload_unavailable` when there is none.
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
    /// Whether the settings of a sign-in at a tool are accepted. Not a key of the file, and
    /// nothing but a test can say yes.
    #[doc(hidden)]
    #[serde(skip)]
    pub user_connections: UserConnections,
}

/// `[authzen]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzenSection {
    /// Accept `subject.properties.chain` from the request body when there is no bearer token.
    /// Default `false`: `POST /access/v1/evaluation` requires `Authorization: Bearer <attenuo
    /// token>`. When `true`, a body-only request must also authenticate as a `[[peps]]` entry
    /// (HTTP Basic, or `pep_id` / `pep_secret` in the body), and every hop of the body chain
    /// must match what this server issued for its lease.
    #[serde(default)]
    pub allow_unsigned_chain: bool,
    /// Most evaluations one `POST /access/v1/evaluations` request may carry. Default 64.
    /// Larger requests are refused with 400 `batch_too_large` before anything is decided or
    /// audited. Also the most candidate tools one page of `POST /access/v1/search/action`
    /// evaluates, and that page's default size. Must be at least 1.
    #[serde(default = "default_max_batch")]
    pub max_batch: usize,
    /// Who gets `context.diagnostics` (the effective capabilities a call fell outside, lease
    /// ids, Cedar evaluation errors) in evaluation responses: `"peps"` (default; only callers
    /// that authenticated as a `[[peps]]` entry), `"always"` or `"never"`. Everyone else gets
    /// an empty list; the reason code, policy ids and decision id are always returned (SR-17).
    #[serde(default)]
    pub diagnostics: AuthzenDiagnostics,
}

impl Default for AuthzenSection {
    fn default() -> Self {
        Self {
            allow_unsigned_chain: false,
            max_batch: default_max_batch(),
            diagnostics: AuthzenDiagnostics::default(),
        }
    }
}

/// `[authzen] diagnostics`: who sees `context.diagnostics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzenDiagnostics {
    /// Every caller, including one that only holds a delegation token.
    Always,
    /// Only a caller that authenticated as a `[[peps]]` entry (HTTP Basic, or `pep_id` and
    /// `pep_secret` in the body, which may accompany a bearer token).
    #[default]
    Peps,
    /// Nobody.
    Never,
}

impl AuthzenDiagnostics {
    /// Should a caller get diagnostics, given whether it authenticated as a PEP?
    pub fn allows(self, authenticated_pep: bool) -> bool {
        match self {
            AuthzenDiagnostics::Always => true,
            AuthzenDiagnostics::Peps => authenticated_pep,
            AuthzenDiagnostics::Never => false,
        }
    }
}

/// Default for `[authzen] max_batch`.
pub const DEFAULT_MAX_BATCH: usize = 64;

fn default_max_batch() -> usize {
    DEFAULT_MAX_BATCH
}

/// `[token]`: the `POST /token` exchange endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSection {
    /// Require the caller of an exchange (hop n to n+1) to authenticate as the `actor` it
    /// names, with `[[agents]]` client credentials. Default `true`. When `false` the actor is
    /// asserted, not authenticated (the server logs a warning at startup), though credentials
    /// that are presented are still checked.
    #[serde(default = "default_true")]
    pub require_actor_auth: bool,
    /// How the actor of an exchange, and the agent of a hop-0 intake, may authenticate:
    /// `"secret"` (`[[agents]]` client credentials only: the client secret or a
    /// `private_key_jwt` assertion, whichever the agent's entry holds), `"actor_token"` (a JWT
    /// from an `[[actor_trust]]` issuer only) or `"either"` (default). With
    /// `require_actor_auth = true` one accepted method is mandatory for an exchange; hop 0
    /// always needs one.
    #[serde(default)]
    pub actor_auth: ActorAuth,
    /// Sender-constrained tokens (DPoP, RFC 9449; SR-24): `"off"`, `"optional"` (default) or
    /// `"required"`. See [`crate::dpop`]. Tokens already bound to a key need a proof whatever
    /// this says.
    #[serde(default)]
    pub dpop: DpopMode,
    /// How far a DPoP proof's `iat` may be behind the server's clock, in seconds. Default 300.
    #[serde(default = "default_dpop_max_age")]
    pub dpop_max_age_seconds: u64,
    /// How far a DPoP proof's `iat` may be ahead of the server's clock (a client clock that
    /// runs fast), in seconds: 0 to `dpop_max_age_seconds`. Unset: 10, or
    /// `dpop_max_age_seconds` when that is smaller ([`TokenSection::dpop_future_skew`]). Also
    /// sets how long proofs are refused after a quick restart ([`crate::dpop`], "Restart
    /// fence").
    #[serde(default)]
    pub dpop_future_skew_seconds: Option<u64>,
    /// Most DPoP proofs remembered for replay detection (each until its `iat` plus
    /// `dpop_max_age_seconds`). When full of live proofs, new ones get 503. Default 1000000.
    #[serde(default = "default_dpop_replay_capacity")]
    pub dpop_replay_capacity: usize,
    /// Server-provided DPoP nonces (RFC 9449 §8): `"off"` (default) or `"required"`. When
    /// required, every proof the server checks must carry a `nonce` the server issued in a
    /// `DPoP-Nonce` response header within the last one to two `dpop_max_age_seconds`; see
    /// [`crate::dpop`].
    #[serde(default)]
    pub dpop_nonce: DpopNonceMode,
    /// How far in the future a `private_key_jwt` client assertion's `exp` may be, in seconds
    /// from the server's clock (RFC 7523 §3: the server may limit how long an assertion it
    /// accepts lives). Default 300; between 1 and 3600.
    #[serde(default = "default_client_assertion_max_lifetime")]
    pub client_assertion_max_lifetime_seconds: u64,
    /// Clock skew allowed for a client assertion's `exp`, `nbf` and `iat`, in seconds. Default
    /// 60, the default `clock_skew_seconds` of `[[idps]]` and `[[actor_trust]]`; at most 600.
    #[serde(default = "default_clock_skew")]
    pub client_assertion_clock_skew_seconds: u64,
    /// Certificate-bound access tokens (RFC 8705 §3): bind a token that `POST /token` issues to
    /// an agent that authenticated with its TLS client certificate to that certificate
    /// (`cnf.x5t#S256`). Default `false`. Needs `[server.tls] client_certificates =
    /// "optional"` or `[server.forwarded_client_cert]`, and does not go with `dpop =
    /// "required"`. Tokens already bound to a certificate need it whatever this says. See
    /// `crate::cert_binding`.
    #[serde(default)]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// RFC 8707 resource indicators (ADR-0032): `"off"`, `"optional"` (default) or
    /// `"required"`. With `"optional"` and `"required"`, `POST /token` takes `resource`, the
    /// canonical URL of an MCP endpoint, and binds the new token to it; a bound token is
    /// accepted only there. `"required"` also refuses, at the proxy and in AuthZEN and gateway
    /// decisions, a token bound to no resource, and needs OAuth discovery on
    /// (`[oauth_discovery]`). `"off"` refuses `resource` at `POST /token`. A token already
    /// bound is held to its resources whatever this says. See `crate::resources`.
    #[serde(default)]
    pub resource_indicators: ResourceIndicatorsMode,
}

/// `[token] resource_indicators`: whether tokens are bound to RFC 8707 resources (ADR-0032).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceIndicatorsMode {
    /// `resource` at `POST /token` is refused (`invalid_target` / `resource_unavailable`).
    /// Tokens already bound are still accepted only at their resources.
    Off,
    /// `resource` at `POST /token` binds the new token; a token bound to no resource is
    /// accepted everywhere, as before.
    #[default]
    Optional,
    /// As `optional`, and a token bound to no resource is refused wherever it is used for an
    /// MCP server (`resource_required`).
    Required,
}

/// Default for `[token] dpop_max_age_seconds`.
pub const DEFAULT_DPOP_MAX_AGE_SECONDS: u64 = 300;
/// Default for `[token] dpop_future_skew_seconds`.
pub const DEFAULT_DPOP_FUTURE_SKEW_SECONDS: u64 = 10;
/// Default for `[token] dpop_replay_capacity`.
pub const DEFAULT_DPOP_REPLAY_CAPACITY: usize = 1_000_000;

fn default_dpop_max_age() -> u64 {
    DEFAULT_DPOP_MAX_AGE_SECONDS
}

fn default_dpop_replay_capacity() -> usize {
    DEFAULT_DPOP_REPLAY_CAPACITY
}

/// Default for `[token] client_assertion_max_lifetime_seconds`.
pub const DEFAULT_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS: u64 = 300;

fn default_client_assertion_max_lifetime() -> u64 {
    DEFAULT_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS
}

impl Default for TokenSection {
    fn default() -> Self {
        Self {
            require_actor_auth: true,
            actor_auth: ActorAuth::default(),
            dpop: DpopMode::default(),
            dpop_max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            dpop_future_skew_seconds: None,
            dpop_replay_capacity: DEFAULT_DPOP_REPLAY_CAPACITY,
            dpop_nonce: DpopNonceMode::default(),
            client_assertion_max_lifetime_seconds: DEFAULT_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS,
            client_assertion_clock_skew_seconds: default_clock_skew(),
            tls_client_certificate_bound_access_tokens: false,
            resource_indicators: ResourceIndicatorsMode::default(),
        }
    }
}

impl TokenSection {
    /// `dpop_future_skew_seconds` as applied: the value set, else 10 or
    /// `dpop_max_age_seconds` when that is smaller.
    pub fn dpop_future_skew(&self) -> u64 {
        self.dpop_future_skew_seconds
            .unwrap_or_else(|| DEFAULT_DPOP_FUTURE_SKEW_SECONDS.min(self.dpop_max_age_seconds))
    }

    /// Startup check of the DPoP settings.
    ///
    /// # Errors
    ///
    /// When `dpop_max_age_seconds` is outside 1..=3600, `dpop_future_skew_seconds` is above
    /// `dpop_max_age_seconds`, or `dpop_replay_capacity` is 0.
    pub fn check_dpop(&self) -> anyhow::Result<()> {
        if !(1..=3600).contains(&self.dpop_max_age_seconds) {
            anyhow::bail!("[token] dpop_max_age_seconds must be between 1 and 3600");
        }
        if self
            .dpop_future_skew_seconds
            .is_some_and(|f| f > self.dpop_max_age_seconds)
        {
            anyhow::bail!(
                "[token] dpop_future_skew_seconds must be between 0 and dpop_max_age_seconds ({})",
                self.dpop_max_age_seconds
            );
        }
        if self.dpop_replay_capacity == 0 {
            anyhow::bail!("[token] dpop_replay_capacity must be at least 1");
        }
        Ok(())
    }

    /// Startup check of `tls_client_certificate_bound_access_tokens` against the rest of the
    /// config: `takes_client_certificates` is [`ServerSection::takes_client_certificates`].
    ///
    /// # Errors
    ///
    /// When it is on and no listener takes client certificates (the setting could never bind
    /// a token), or when it is on with `dpop = "required"` (an agent that authenticates with
    /// its certificate could then get no token: a DPoP proof would bind it a second time).
    pub fn check_certificate_binding(&self, takes_client_certificates: bool) -> anyhow::Result<()> {
        if !self.tls_client_certificate_bound_access_tokens {
            return Ok(());
        }
        if !takes_client_certificates {
            anyhow::bail!(
                "[token] tls_client_certificate_bound_access_tokens = true needs a listener that \
                 takes client certificates: [server.tls] client_certificates = \"optional\" or \
                 [server.forwarded_client_cert]"
            );
        }
        if self.dpop == DpopMode::Required {
            anyhow::bail!(
                "[token] tls_client_certificate_bound_access_tokens = true does not go with \
                 dpop = \"required\": \"required\" means every token is bound to a DPoP key, \
                 and a token holds one binding only, so a certificate-bound token would break \
                 that rule"
            );
        }
        Ok(())
    }

    /// Startup check of the client assertion settings.
    ///
    /// # Errors
    ///
    /// When `client_assertion_max_lifetime_seconds` is outside 1..=3600 or
    /// `client_assertion_clock_skew_seconds` is above 600.
    pub fn check_client_assertion(&self) -> anyhow::Result<()> {
        if !(1..=3600).contains(&self.client_assertion_max_lifetime_seconds) {
            anyhow::bail!(
                "[token] client_assertion_max_lifetime_seconds must be between 1 and 3600"
            );
        }
        if self.client_assertion_clock_skew_seconds > 600 {
            anyhow::bail!("[token] client_assertion_clock_skew_seconds must be at most 600");
        }
        Ok(())
    }
}

/// `[token] dpop`: when tokens are bound to a key with DPoP (RFC 9449).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpopMode {
    /// Never bind new tokens; `DPoP` headers on issuance are ignored. Bound tokens still need
    /// proofs.
    Off,
    /// Bind a new token when the request carries a valid proof.
    #[default]
    Optional,
    /// Every issuance needs a proof, and unbound tokens are refused wherever a token is
    /// presented.
    Required,
}

/// `[token] dpop_nonce`: whether DPoP proofs must carry a server-provided nonce (RFC 9449 §8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpopNonceMode {
    /// No nonces: a proof's `nonce` claim, if any, is ignored.
    #[default]
    Off,
    /// Every DPoP response carries a `DPoP-Nonce` header, and every proof the server checks
    /// must carry a current one; otherwise 401 `use_dpop_nonce`.
    Required,
}

/// `[token] actor_auth`: which credentials authenticate the actor of an exchange and the agent
/// of a hop-0 intake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorAuth {
    /// `[[agents]]` client credentials only: the client secret (HTTP Basic or `client_id` /
    /// `client_secret`) or a `private_key_jwt` client assertion, per agent as its entry
    /// allows. An `actor_token` is refused.
    Secret,
    /// An `actor_token` verified against `[[actor_trust]]` only. Client credentials of
    /// either kind (secret or assertion) are refused.
    ActorToken,
    /// Either; when both are sent, both are checked.
    #[default]
    Either,
}

/// One `[[actor_trust]]` entry: an issuer of workload identities (a SPIFFE trust domain, or any
/// JWT issuer with a JWKS) whose tokens authenticate the actor of an exchange, or the agent
/// at hop 0.
///
/// Exactly one key source: `jwks_url` (with `issuer`), or `spiffe_trust_domain` with
/// `spiffe_bundle_url` (the SPIRE server's bundle endpoint, which serves a JWKS; never
/// discovered). A verified token's `sub` is turned into an attenuo agent id by
/// `subject_to_agent`, and that id must equal the exchange's `actor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorTrustConfig {
    /// Exact `iss` the tokens must carry. Required with `jwks_url`. Optional for a SPIFFE trust
    /// domain (JWT-SVIDs often have no `iss`); when set, it is required and checked.
    #[serde(default)]
    pub issuer: Option<String>,
    /// JWKS location of a generic JWT issuer.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// SPIFFE trust domain (`example.org`): `sub` must be a SPIFFE ID in it.
    #[serde(default)]
    pub spiffe_trust_domain: Option<String>,
    /// The trust domain's bundle endpoint (SPIRE `federation.bundle_endpoint`), serving the
    /// JWT-SVID signing keys as a JWKS. Required with `spiffe_trust_domain`.
    #[serde(default)]
    pub spiffe_bundle_url: Option<String>,
    /// PEM file of CA certificates trusted, for this entry's key fetches only, in addition to
    /// the built-in web PKI roots: for a key URL whose certificate a private CA issued. Read
    /// once at start; a file that is missing, unreadable or holds no certificate refuses to
    /// start. Verification and the hostname check are unchanged. See [`IdpConfig::ca_pem_path`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// `aud` the token must carry (string, or an array containing it). Pick a value that no
    /// other relying party uses, such as attenuo's own URL.
    pub audience: String,
    /// How `sub` becomes an agent id. Default `"sub"`.
    #[serde(default)]
    pub subject_to_agent: SubjectToAgent,
    /// JWS algorithms accepted. Only asymmetric algorithms are allowed.
    #[serde(default = "default_idp_algs")]
    pub allowed_algs: Vec<String>,
    /// How long a fetched JWKS is used before it is fetched again. Default 300.
    #[serde(default = "default_jwks_ttl")]
    pub jwks_ttl_seconds: u64,
    /// Allowed clock skew for `exp`, `nbf` and `iat`. Default 60.
    #[serde(default = "default_clock_skew")]
    pub clock_skew_seconds: u64,
    /// Header `typ` values this issuer sets, accepted besides `JWT`, `JOSE` and none; any other
    /// `typ` is refused. Each without `application/`. Letter case does not count. Not for a
    /// SPIFFE trust domain, and never a kind of token that is not an actor token (what attenuo
    /// signs, an ID-JAG, an access token, a Workload Authorization Grant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_types: Option<Vec<String>>,
}

/// `[[actor_trust]] subject_to_agent`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SubjectToAgentWire", into = "SubjectToAgentWire")]
pub enum SubjectToAgent {
    /// The agent id is `sub` itself (for SPIFFE, the whole `spiffe://...` ID).
    #[default]
    Sub,
    /// The agent id is the SPIFFE ID's path without the leading `/`
    /// (`spiffe://example.org/agents/coder` is `agents/coder`). Needs `spiffe_trust_domain`.
    SpiffePath,
    /// An explicit table from `sub` to agent id. A `sub` missing from it is refused.
    Map(BTreeMap<String, String>),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum SubjectToAgentWire {
    Mode(String),
    Map(BTreeMap<String, String>),
}

impl TryFrom<SubjectToAgentWire> for SubjectToAgent {
    type Error = String;

    fn try_from(w: SubjectToAgentWire) -> Result<Self, String> {
        match w {
            SubjectToAgentWire::Mode(m) => match m.as_str() {
                "sub" => Ok(SubjectToAgent::Sub),
                "spiffe_path" => Ok(SubjectToAgent::SpiffePath),
                other => Err(format!(
                    "subject_to_agent must be \"sub\", \"spiffe_path\" or a table, not `{other}`"
                )),
            },
            SubjectToAgentWire::Map(m) => Ok(SubjectToAgent::Map(m)),
        }
    }
}

impl From<SubjectToAgent> for SubjectToAgentWire {
    fn from(s: SubjectToAgent) -> Self {
        match s {
            SubjectToAgent::Sub => SubjectToAgentWire::Mode("sub".into()),
            SubjectToAgent::SpiffePath => SubjectToAgentWire::Mode("spiffe_path".into()),
            SubjectToAgent::Map(m) => SubjectToAgentWire::Map(m),
        }
    }
}

fn default_true() -> bool {
    true
}

/// One `[[peps]]` entry: `id` with `secret_sha256`, `jwks` or both, as for [`AgentConfig`].
pub type PepConfig = AgentConfig;

/// `[server]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Address to bind. Default `127.0.0.1:8080`.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Externally visible base URL (e.g. `https://attenuo.example.com`), the only source of
    /// the URLs in discovery documents. Required when `listen` is not a loopback address (the
    /// server refuses to start without it, SR-19). On loopback it may be left out: discovery
    /// then uses `http://<Host>`, and only a `Host` of `localhost`, `127.0.0.1` or `[::1]`
    /// (with an optional port) is accepted.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Accept an `http://` `public_url` whose host is not a loopback name. Default `false`:
    /// such a URL means tokens and admin bearers cross the network in cleartext, and the server
    /// refuses to start (S-9). Terminate TLS at a reverse proxy, or turn on `[server.tls]`, and
    /// set an `https://` `public_url` instead. Set this only when the plain-HTTP hop is on a
    /// network you trust; a warning is still logged at startup. Refused together with
    /// `[server.tls]`, where the listener speaks no plain HTTP.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// `[server.tls]`: serve `listen` over TLS with this certificate and key. Unset by default:
    /// the main listener speaks plain HTTP. The admin and metrics listeners always speak plain
    /// HTTP; the admin console speaks TLS with `[admin_ui.tls]` only.
    #[serde(default)]
    pub tls: Option<ServerTlsSection>,
    /// `[server.forwarded_client_cert]`: a listener of its own that takes TLS client
    /// certificates a trusted reverse proxy forwards in the RFC 9440 `Client-Cert` and
    /// `Client-Cert-Chain` headers. Unset by default: the headers are never read.
    #[serde(default)]
    pub forwarded_client_cert: Option<ForwardedClientCertSection>,
}

/// `[server.forwarded_client_cert]`: where the forwarding listener binds and which proxies may
/// connect to it ([ADR-0021](../../docs/decisions/0021-forwarded-client-certificates.md)).
///
/// The listener speaks plain HTTP (the proxy ended TLS) and serves the routes of the main
/// listener except `/admin/*`. It reads `Client-Cert` and `Client-Cert-Chain` only from
/// connections whose TCP peer is in `trusted_peers`; every other peer gets `403`. With this
/// section set, any other listener refuses a request with either header (`400`). Read at
/// startup only, never from environment overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardedClientCertSection {
    /// Address to bind. Required. Not the address of `[server] listen`, `[admin] listen`, the
    /// console or the metrics listener.
    pub listen: SocketAddr,
    /// The proxy's IP addresses or CIDRs (`127.0.0.1`, `10.0.3.0/24`, `fd00::/64`). Required,
    /// not empty, at most 64 entries, none wider than `/8`, no unspecified address.
    pub trusted_peers: Vec<String>,
}

/// `[server.tls]`: the certificate and private key of the main listener (`[server] listen`).
/// `[admin_ui.tls]` has the same keys and checks, for the console listener, with
/// `client_certificates` refused there unless `"off"` ([`AdminUiSection::check_tls`]).
///
/// The files are read at startup, and again by `POST /admin/tls/reload` from the same paths
/// (`tls.rs`); a path change takes a restart. The listener
/// speaks TLS 1.3 only, offers ALPN `http/1.1` and keeps no sessions for resumption
/// (`tls.rs`). It asks for a client certificate only with `client_certificates = "optional"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsSection {
    /// PEM file with the server certificate first, then any intermediate certificates.
    pub cert_pem_path: PathBuf,
    /// PEM file with the one private key of the certificate (PKCS#8, SEC1 or PKCS#1, not
    /// encrypted). On Unix, PostgreSQL's `ssl_key_file` rule: owned by the server's effective user or
    /// root, no access for others, no group write or execute, and group read only when root
    /// owns the file.
    pub key_pem_path: PathBuf,
    /// Whether the listener asks clients for a certificate, for RFC 8705
    /// `self_signed_tls_client_auth` (`[[agents]]` and `[[peps]]` `tls_client_cert_sha256`
    /// or `tls_client_cert_from_jwks`) and `tls_client_auth` (`tls_client_ca_pem_path`).
    /// `"off"` (the default): no certificate is asked for. `"optional"`: one is asked for and
    /// never required, so clients without one connect as before.
    #[serde(default)]
    pub client_certificates: ClientCertificates,
    /// The key exchange the listener accepts (ADR-0048). `"prefer_post_quantum"` (the
    /// default): `X25519MLKEM768` with a client that knows it, P-384, X25519 or P-256 with
    /// one that does not. `"require_post_quantum"`: the first only, and other clients are
    /// refused in the handshake. Never serialized at its default, so the section digests of a
    /// config without it are as before.
    #[serde(default, skip_serializing_if = "KeyExchange::is_default")]
    pub key_exchange: KeyExchange,
}

/// `[outgoing_tls]`: the TLS connections the server makes itself, to upstreams, identity
/// providers, key services, webhooks, audit sinks, collectors and Postgres (ADR-0048).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutgoingTlsSection {
    /// The key exchange those connections accept. `"prefer_post_quantum"` (the default):
    /// `X25519MLKEM768` with a peer that knows it, P-384, X25519 or P-256 with one that does
    /// not. `"require_post_quantum"`: the first only, and a connection to another peer fails.
    #[serde(default, skip_serializing_if = "KeyExchange::is_default")]
    pub key_exchange: KeyExchange,
}

impl OutgoingTlsSection {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Put the section in force for this process, before it makes its first client. It holds
    /// for the whole process and is set only once ([`attenuo_tls::set_outgoing`]).
    ///
    /// # Errors
    ///
    /// The process already makes its connections with another `key_exchange`, or was given a
    /// default `rustls` provider with other groups while the section requires the
    /// post-quantum one.
    pub fn apply(&self) -> anyhow::Result<()> {
        attenuo_tls::set_outgoing(self.key_exchange.into())
            .map_err(|e| anyhow::anyhow!("[outgoing_tls] key_exchange: {e}"))
    }
}

/// `key_exchange` of `[server.tls]`, `[admin_ui.tls]`, `[admin_ui.scim.tls]` and
/// `[outgoing_tls]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchange {
    /// Post-quantum with a client that knows it, an older group with one that does not.
    #[default]
    PreferPostQuantum,
    /// Post-quantum only.
    RequirePostQuantum,
}

impl KeyExchange {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl From<KeyExchange> for attenuo_tls::KeyExchange {
    fn from(k: KeyExchange) -> Self {
        match k {
            KeyExchange::PreferPostQuantum => Self::PreferPostQuantum,
            KeyExchange::RequirePostQuantum => Self::RequirePostQuantum,
        }
    }
}

/// `[server.tls] client_certificates`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCertificates {
    /// The listener asks for no client certificate.
    #[default]
    Off,
    /// The listener asks for a client certificate and accepts a connection without one. A
    /// certificate whose handshake signature verifies is taken to the request; whether it
    /// authenticates anyone is decided there, against `tls_client_cert_sha256`,
    /// `tls_client_cert_from_jwks` or `tls_client_ca_pem_path`.
    Optional,
}

impl ServerSection {
    /// Whether the main listener asks for client certificates: `[server.tls]` with
    /// `client_certificates = "optional"`.
    pub fn asks_for_client_certificates(&self) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|t| t.client_certificates == ClientCertificates::Optional)
    }

    /// Whether any listener takes client certificates: the main listener asks for them
    /// ([`Self::asks_for_client_certificates`]), or `[server.forwarded_client_cert]` is set.
    pub fn takes_client_certificates(&self) -> bool {
        self.asks_for_client_certificates() || self.forwarded_client_cert.is_some()
    }
}

impl ServerSection {
    /// Startup check (SR-19): `public_url`, when set, is an absolute `http(s)://` URL with a
    /// host; when unset, `listen` must be a loopback address, because discovery would
    /// otherwise build its URLs from a `Host` header any client can choose.
    ///
    /// # Errors
    ///
    /// An `http://` `public_url` must name a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`)
    /// unless `allow_insecure_http` is set (S-9).
    ///
    /// # Errors
    ///
    /// When `public_url` does not start with `https://` or `http://`, has no host, or contains
    /// whitespace, a control character, `?` or `#`; when it is `http://` with a host that is not
    /// loopback and `allow_insecure_http` is not set; or when it is unset and `listen` is not a
    /// loopback address.
    pub fn check_public_url(&self) -> anyhow::Result<()> {
        if self.tls.is_some() {
            self.check_public_url_with_tls()?;
        }
        match self.public_url.as_deref() {
            Some(url) => {
                let rest = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "[server] public_url = {url:?} must start with https:// or http://"
                        )
                    })?;
                let host = rest.split('/').next().unwrap_or_default();
                let bad_char =
                    |c: char| c.is_whitespace() || c.is_control() || c == '?' || c == '#';
                if host.is_empty() || url.chars().any(bad_char) {
                    anyhow::bail!(
                        "[server] public_url = {url:?} must be a base URL such as \
                         https://attenuo.example.com (a host, no query or fragment)"
                    );
                }
                if url.starts_with("http://") && !url_host_is_loopback(url) {
                    if !self.allow_insecure_http {
                        anyhow::bail!(
                            "[server] public_url = {url:?} is plain http:// on a host that is not \
                             loopback, so tokens and the admin bearer would cross the network in \
                             cleartext. Terminate TLS at a reverse proxy or turn on [server.tls], \
                             and set an https:// public_url, or set \
                             [server] allow_insecure_http = true if this hop is on a network you \
                             trust."
                        );
                    }
                    tracing::warn!(
                        public_url = %url,
                        "[server] allow_insecure_http = true: public_url is plain http:// off \
                         loopback, so tokens cross the network in cleartext"
                    );
                }
                Ok(())
            }
            None if self.listen.ip().is_loopback() => Ok(()),
            None => anyhow::bail!(
                "[server] listen = {} is not a loopback address and [server] public_url is not \
                 set. Set public_url to the URL clients use (for example \
                 https://attenuo.example.com): without it the AuthZEN discovery document would \
                 be built from the request's Host header, which any client can choose.",
                self.listen
            ),
        }
    }
}

impl ServerSection {
    /// The [`ServerSection::check_public_url`] rules of `[server.tls]`: the listener speaks
    /// TLS only, so `public_url` must be set and `https://`, and `allow_insecure_http` (which
    /// only ever lets an `http://` URL through) is refused as a contradiction. A `public_url`
    /// left unset would make discovery and DPoP build `http://<Host>` URLs for a listener
    /// that answers no plain HTTP.
    fn check_public_url_with_tls(&self) -> anyhow::Result<()> {
        if self.allow_insecure_http {
            anyhow::bail!(
                "[server] allow_insecure_http = true cannot be combined with [server.tls]: the \
                 listener then speaks TLS only. Remove allow_insecure_http."
            );
        }
        match self.public_url.as_deref() {
            Some(url) if url.starts_with("https://") => Ok(()),
            Some(url) => anyhow::bail!(
                "[server] public_url = {url:?} must start with https:// when [server.tls] is \
                 set: the listener speaks TLS only."
            ),
            None => anyhow::bail!(
                "[server.tls] is set but [server] public_url is not. Set public_url to the \
                 https:// URL clients use (for example https://localhost:{} on this machine): \
                 without it discovery and DPoP would name http:// URLs.",
                self.listen.port()
            ),
        }
    }
}

/// Is `host` (a `Host` header value) a loopback name, `localhost`, `127.0.0.1` or `[::1]`,
/// with an optional numeric port? Discovery accepts only these when `[server] public_url` is
/// unset (SR-19).
pub fn is_loopback_host(host: &str) -> bool {
    let (name, port) = match host.strip_prefix("[::1]") {
        Some(rest) => ("[::1]", rest),
        None => match host.find(':') {
            Some(i) => host.split_at(i),
            None => (host, ""),
        },
    };
    let port_ok = match port.strip_prefix(':') {
        None => port.is_empty(),
        Some(p) => !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()),
    };
    port_ok && (name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "[::1]")
}

pub(crate) use attenuo_kms::net::direct_to_loopback;

/// Does an absolute URL name a loopback host: `localhost`, an address in `127.0.0.0/8` or
/// `[::1]`?
///
/// Used where plain `http://` is accepted only on the machine itself: `[server] public_url`
/// (S-9) and the JWKS and SPIFFE bundle fetches (S-8). `localhost` passes on its name; the
/// key-fetch client connects it to `127.0.0.1` or `[::1]` itself rather than ask the system
/// resolver, which could send it to DNS (`idp::jwks::fetch_client`, SR-107). Nothing is
/// fetched from `public_url`.
pub use attenuo_kms::net::url_host_is_loopback;

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            public_url: None,
            allow_insecure_http: false,
            tls: None,
            forwarded_client_cert: None,
        }
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

/// `[issuer]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSection {
    /// `iss` of every token this server mints.
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// `aud` of every token this server mints (and requires on verification).
    #[serde(default = "default_audience")]
    pub audience: String,
    /// Most hops a chain may have, checked at exchange and at every call. Default
    /// [`attenuo_core::chain::DEFAULT_MAX_DEPTH`].
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Lifetime of a minted token, in seconds (default 900); an exchanged hop never outlives its
    /// parent. Must be positive.
    #[serde(default = "default_ttl")]
    pub default_ttl_seconds: u64,
    /// The longest lifetime a root token (hop 0) may have, in seconds, whatever the request
    /// asks for: a longer request is cut down to it, and the response's `expires_in` says so.
    /// It applies to every first mint: an ID token or an ID-JAG at `POST /token`, a workload
    /// grant (which also has its own `max_token_ttl_seconds`; the lower one wins) and
    /// `POST /admin/root-token`. Unset: `default_ttl_seconds`. A value below
    /// `default_ttl_seconds` is refused at start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_seconds: Option<u64>,
    /// How long a hop's lease lives after issuance or renewal (default 300). Revocation takes
    /// effect immediately; this bounds how long a lease the holder stopped renewing (for
    /// example a crashed agent) keeps authorizing calls. Always capped by the token's `exp`.
    #[serde(default = "default_lease_interval")]
    pub lease_interval_seconds: u64,
    /// PKCS#8 Ed25519 private key. Generated (and written with mode 0600) if the file does not
    /// exist. When unset, an ephemeral key is generated at every start.
    #[serde(default)]
    pub private_key_pem_path: Option<PathBuf>,
    /// Retired signing keys (PEM files, private or public) that stay trusted for verification
    /// and are published in the JWKS, so tokens signed before a rotation keep working until
    /// they expire. They never sign. Remove an entry once its tokens have expired.
    #[serde(default)]
    pub previous_key_paths: Vec<PathBuf>,
    /// Keys that verify the audit log and no token (PEM files, private or public): a key that
    /// signed checkpoints and whose tokens have all expired, or the next key that will sign them.
    /// They are published in `/.well-known/attenuo-audit-keys.json`, never in the JWKS, and never
    /// sign. A key is here or in `previous_key_paths`, not in both.
    #[serde(default)]
    pub previous_audit_key_paths: Vec<PathBuf>,
    /// Keys that signed the audit log and must not be trusted any more, such as a stolen one, by
    /// `kid`. A start and a keys reload do not ask for the keys listed here, though the log holds
    /// what they signed: `audit verify` reports that as signed by an unknown key. Keep an entry
    /// for as long as the log holds a checkpoint or an anchor of the key. A key among the
    /// signing key and the retired keys is refused here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_audit_kids: Vec<String>,
    /// `[issuer.vault]`: the signing key is held by HashiCorp Vault's Transit engine, never on
    /// this host (ADR-0035). Exclusive with `private_key_pem_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultSignerSection>,
    /// `[issuer.gcp_kms]`: the signing key is held by Google Cloud KMS (ADR-0041). At most one
    /// of `private_key_pem_path` and the sections of external signers is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_kms: Option<GcpKmsSignerSection>,
    /// `[issuer.pkcs11]`: the signing key is held by an HSM, reached through its PKCS#11 module
    /// (ADR-0041). At most one of `private_key_pem_path` and the sections of external signers is
    /// set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs11: Option<Pkcs11SignerSection>,
}

impl IssuerSection {
    /// The times of the delegated keys that sign the tokens, when the section of the key service
    /// asks for such keys; `None` when the issuer key signs them.
    ///
    /// # Errors
    ///
    /// As [`TokenSigningKeys::check`].
    pub fn delegated_key_times(&self) -> anyhow::Result<Option<DelegatedKeyTimes>> {
        // `[issuer.pkcs11]` takes no times: its own check refuses every value but "direct".
        match (&self.vault, &self.gcp_kms) {
            (Some(vault), _) => vault.token_signing_keys().check("[issuer.vault]"),
            (None, Some(kms)) => kms.token_signing_keys().check("[issuer.gcp_kms]"),
            (None, None) => Ok(None),
        }
    }
}

/// `[issuer.vault]`: sign with an Ed25519 key of HashiCorp Vault's Transit secrets engine
/// (ADR-0035, `crate::external_signer::vault`). Holds no secret: the Vault token is read from
/// the variable `token_env` names or the file `token_path` names.
///
/// `token_env` should be a variable's name, but a token can be written there by mistake, so it
/// is never shown: `Debug` prints `[redacted]`, and serialization writes `sha256:<hex>` of it,
/// as `[upstreams.credential] secret_env`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSignerSection {
    /// The Vault address: `https://vault.example:8200`, or `http://` to a loopback host only
    /// (a Vault Agent on the same host).
    pub address: String,
    /// The path the Transit engine is mounted at (default `transit`).
    #[serde(default = "default_vault_mount")]
    pub mount: String,
    /// The name of the Transit key. It must be of type `ed25519` and not derived.
    pub key: String,
    /// The key version that signs: a number, or `"latest"` for the key's `latest_version` as
    /// Vault lists it at start and at each keys reload. Required, so that signing with a
    /// version nobody has published yet is a choice someone wrote down: with replicas, pin a
    /// number.
    pub key_version: VaultKeyVersion,
    /// The `kid` of every version of the key that may be trusted (ADR-0035): the signing
    /// version's must be listed, or the start and the reload are refused, and a version Vault
    /// lists whose `kid` is not here is left out of the JWKS. Required. Vault is not trusted
    /// to say which keys are the issuer's: whoever can change the Transit key, or answer in
    /// Vault's place, could otherwise publish a key of their choosing.
    pub expected_kids: Vec<String>,
    /// The Vault Enterprise namespace (`X-Vault-Namespace`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The name of the environment variable that holds the Vault token.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_name_digest"
    )]
    pub token_env: Option<String>,
    /// The file that holds the Vault token (a Vault Agent sink, a mounted secret). Read at
    /// start, and again when Vault refuses the token, so a token the agent renews is picked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_path: Option<PathBuf>,
    /// PEM file of the CA certificates that Vault's TLS certificate is checked against, in
    /// place of the built-in web PKI roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// How long one request to Vault may take, in milliseconds (default 1000).
    #[serde(default = "default_vault_timeout_ms")]
    pub timeout_ms: u64,
    /// How many times one signature is asked for when Vault cannot be reached, times out or
    /// answers `5xx` (default 2: one retry).
    #[serde(default = "default_vault_max_attempts")]
    pub max_attempts: u32,
    /// How many signatures this server asks Vault for each second, retries included (at least
    /// 5). A fifth of it, at least 2, is kept for the audit log. Unset (the default): no limit.
    /// One limit for the server: with `[tenancy.vault]` the default tenant, the platform chain
    /// and every tenant sign through it. A keys reload changes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_signatures_per_second: Option<u32>,
    /// Who signs the tokens: this key at each token (`"direct"`, the default), or a short-lived
    /// key in memory that it certifies (`"delegated"`, which no section takes yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_signing: Option<TokenSigning>,
    /// With `token_signing = "delegated"`: how long one such key signs (600 to 86,400,
    /// default 3,600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_key_lifetime_seconds: Option<u64>,
    /// With `token_signing = "delegated"`: how long the next key is in the JWKS before it signs
    /// (60 to half of the lifetime, default 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_publish_ahead_seconds: Option<u64>,
}

impl std::fmt::Debug for VaultSignerSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSignerSection")
            .field("address", &self.address)
            .field("mount", &self.mount)
            .field("key", &self.key)
            .field("key_version", &self.key_version)
            .field("expected_kids", &self.expected_kids)
            .field("namespace", &self.namespace)
            .field("token_env", &self.token_env.as_ref().map(|_| "[redacted]"))
            .field("token_path", &self.token_path)
            .field("ca_pem_path", &self.ca_pem_path)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_attempts", &self.max_attempts)
            .field("max_signatures_per_second", &self.max_signatures_per_second)
            .field("token_signing", &self.token_signing)
            .field(
                "delegated_key_lifetime_seconds",
                &self.delegated_key_lifetime_seconds,
            )
            .field(
                "jwks_publish_ahead_seconds",
                &self.jwks_publish_ahead_seconds,
            )
            .finish()
    }
}

impl VaultSignerSection {
    /// A section for `address` and `key` with every other key at its default and no token
    /// source.
    pub fn new(address: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            mount: default_vault_mount(),
            key: key.into(),
            key_version: VaultKeyVersion::Latest,
            expected_kids: Vec::new(),
            namespace: None,
            token_env: None,
            token_path: None,
            ca_pem_path: None,
            timeout_ms: default_vault_timeout_ms(),
            max_attempts: default_vault_max_attempts(),
            max_signatures_per_second: None,
            token_signing: None,
            delegated_key_lifetime_seconds: None,
            jwks_publish_ahead_seconds: None,
        }
    }

    /// The keys that say who signs the tokens, for the check every key service section has in
    /// common ([`TokenSigningKeys::check`]).
    pub fn token_signing_keys(&self) -> TokenSigningKeys {
        TokenSigningKeys {
            token_signing: self.token_signing,
            delegated_key_lifetime_seconds: self.delegated_key_lifetime_seconds,
            jwks_publish_ahead_seconds: self.jwks_publish_ahead_seconds,
        }
    }
}

/// `[issuer.vault] key_version`: a version number, or `"latest"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKeyVersion {
    /// The key's `latest_version`, read at start and at each keys reload.
    Latest,
    /// This version (from 1).
    Number(u64),
}

impl Serialize for VaultKeyVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Latest => serializer.serialize_str("latest"),
            Self::Number(n) => serializer.serialize_u64(*n),
        }
    }
}

impl<'de> Deserialize<'de> for VaultKeyVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = VaultKeyVersion;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a key version number (1 or more) or \"latest\"")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<Self::Value, E> {
                if n == 0 {
                    return Err(E::custom(
                        "key_version starts at 1; write \"latest\" for the latest version",
                    ));
                }
                Ok(VaultKeyVersion::Number(n))
            }
            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<Self::Value, E> {
                u64::try_from(n)
                    .map_err(|_| E::custom("key_version is a version number, 1 or more"))
                    .and_then(|n| self.visit_u64(n))
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "latest" => Ok(VaultKeyVersion::Latest),
                    // An environment override arrives as text.
                    _ => match s.parse::<u64>() {
                        Ok(n) => self.visit_u64(n),
                        Err(_) => Err(E::custom(
                            "key_version is a version number (1 or more) or \"latest\"",
                        )),
                    },
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn default_vault_mount() -> String {
    "transit".into()
}
fn default_vault_timeout_ms() -> u64 {
    1000
}
fn default_vault_max_attempts() -> u32 {
    2
}

/// `sha256:<hex>` of a variable's name, for [`VaultSignerSection::token_env`].
fn serialize_name_digest<S: serde::Serializer>(
    name: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use sha2::Digest as _;
    match name {
        Some(n) => serializer.serialize_some(&format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(n.as_bytes()))
        )),
        None => serializer.serialize_none(),
    }
}

impl Default for IssuerSection {
    fn default() -> Self {
        Self {
            issuer: default_issuer(),
            audience: default_audience(),
            max_depth: default_max_depth(),
            default_ttl_seconds: default_ttl(),
            max_ttl_seconds: None,
            lease_interval_seconds: default_lease_interval(),
            private_key_pem_path: None,
            previous_key_paths: Vec::new(),
            previous_audit_key_paths: Vec::new(),
            dropped_audit_kids: Vec::new(),
            vault: None,
            gcp_kms: None,
            pkcs11: None,
        }
    }
}

fn default_issuer() -> String {
    "http://127.0.0.1:8080".into()
}
fn default_audience() -> String {
    "attenuo".into()
}
fn default_max_depth() -> usize {
    attenuo_core::chain::DEFAULT_MAX_DEPTH
}
fn default_ttl() -> u64 {
    900
}
fn default_lease_interval() -> u64 {
    300
}

/// `[policy]`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// Cedar policy file. Reloaded by `POST /admin/policies/reload`. When unset, the
    /// policy set is empty, so Cedar denies every call, and reload is unavailable.
    #[serde(default)]
    pub policies_path: Option<PathBuf>,
    /// Inline tool catalog: `[policy.catalog.<server>.<tool>]` tables with `readonly`,
    /// `sensitive` and `inputs = { arg = "string" | "long" | "bool" | "decimal" }`.
    #[serde(default)]
    pub catalog: BTreeMap<String, BTreeMap<String, ToolAttrs>>,
    /// JSON file with the same shape as `catalog`: `{ "<server>": { "<tool>": { ... } } }`.
    /// Merged over the inline catalog.
    #[serde(default)]
    pub catalog_path: Option<PathBuf>,
    /// Cedar schema file (Cedar schema syntax) that replaces the built-in base schema, the
    /// entity types the policies are validated against. Actions, context types and
    /// `UserAttributes` are still generated and appended. It must keep the entity types,
    /// attributes and hierarchy of the default (`attenuo_policy::DEFAULT_SCHEMA`), or the server
    /// refuses to start; it may add entity types and optional attributes. Read once at start.
    #[serde(default)]
    pub schema_path: Option<PathBuf>,
    /// Extra attributes of `originating_user.attributes` to declare in the Cedar schema, as
    /// `name = "string" | "long" | "bool" | "set<string>"` (any scalar inside `set<...>`).
    /// Merged over the built-in `mfa`, `roles`, `tenant` and `email`. Without a declaration, a
    /// policy that tests an attribute fails validation instead of silently never matching.
    #[serde(default)]
    pub user_attributes: BTreeMap<String, String>,
    /// What a `tools/call` for a `(server, tool)` pair missing from the catalog gets:
    /// `"deny"` (default; reason `tool_not_in_catalog`, audited like any decision),
    /// `"sensitive"` (evaluated with `resource.sensitive = true`) or `"allow"` (evaluated with
    /// default attributes, so `forbid ... when { resource.sensitive }` does not apply).
    #[serde(default)]
    pub unknown_tools: UnknownTools,
    /// **Deprecated.** Evaluate with the pre-SR-13 action ids, the bare tool name
    /// (`Action::"read_file"`), instead of `Action::"<server>/<tool>"`. A bare action matches
    /// that tool on every server. Default `false`; the server logs a warning when it is on.
    #[serde(default)]
    pub legacy_bare_actions: bool,
    /// Whether MCP tool annotations from `tools/list` (`readOnlyHint`, `destructiveHint`)
    /// change catalog entries: `"never"` (default) or `"narrowing"`, where an explicit
    /// `readOnlyHint: false` clears `readonly` and `destructiveHint: true` sets `destructive`,
    /// and nothing an annotation says makes a tool less restricted (ADR-0009).
    #[serde(default)]
    pub import_annotations: AnnotationImport,
    /// Whether run usage (`context.usage`) is kept for calls to destructive tools: `"auto"`
    /// (default) keeps it only when some loaded policy reads `context.usage` or the catalog
    /// declares `amount` or `destination` for some tool, re-decided on every policy reload;
    /// `true` always keeps it. Keeping it costs one lease-store write per allowed destructive
    /// call. `false` is refused.
    #[serde(default)]
    pub track_usage: attenuo_policy::TrackUsage,
}

impl PolicySection {
    /// The effective catalog: the inline table, then `catalog_path` on top.
    ///
    /// # Errors
    ///
    /// When `catalog_path` is set and the file cannot be read or does not parse as a catalog.
    pub fn load_catalog(&self) -> anyhow::Result<ToolCatalog> {
        self.read_catalog().map(|(catalog, _)| catalog)
    }

    /// [`load_catalog`](Self::load_catalog), with the text of `catalog_path` it was made from
    /// (`None` without the key).
    ///
    /// # Errors
    ///
    /// As [`load_catalog`](Self::load_catalog).
    pub(crate) fn read_catalog(&self) -> anyhow::Result<(ToolCatalog, Option<String>)> {
        let mut catalog = ToolCatalog::new();
        let mut add = |tables: &BTreeMap<String, BTreeMap<String, ToolAttrs>>| {
            for (server, tools) in tables {
                for (tool, attrs) in tools {
                    catalog.insert(server.clone(), tool.clone(), attrs.clone());
                }
            }
        };
        add(&self.catalog);
        let mut read = None;
        if let Some(path) = &self.catalog_path {
            let text = crate::tenancy::files::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("reading catalog {}: {e}", path.display()))?;
            let tables: BTreeMap<String, BTreeMap<String, ToolAttrs>> = serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("parsing catalog {}: {e}", path.display()))?;
            add(&tables);
            read = Some(text);
        }
        Ok((catalog, read))
    }
}

/// `[audit]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSection {
    /// SQLite file holding the audit log and the lease registry. `":memory:"` keeps both in
    /// memory (lost on exit).
    #[serde(default = "default_sqlite_path")]
    pub sqlite_path: String,
    /// Sign a checkpoint (`{seq, head_hash, at, kid, signature}`, Ed25519 by the issuer key)
    /// every this many appended entries. Default 1000; 0 turns the count trigger off.
    #[serde(default = "default_checkpoint_every")]
    pub checkpoint_every: u64,
    /// Also sign one at least this often (in seconds) while entries are being appended, so a
    /// quiet log still gets its tail covered. Default 300; 0 turns the timer off. The two
    /// triggers are independent: whichever fires first writes the checkpoint.
    #[serde(default = "default_checkpoint_interval_seconds")]
    pub checkpoint_interval_seconds: u64,
    /// `"normal"` (default) or `"full"`: SQLite `synchronous` for a file-backed store, which
    /// always runs in WAL mode. `normal` does not sync on commit, so a power failure (not a
    /// process crash) can lose the newest decisions, never tear one or break the chain; `full`
    /// syncs every commit. Lease revocations and the record of a key bundle always sync.
    /// Ignored for `":memory:"`.
    #[serde(default)]
    pub durability: attenuo_audit::Durability,
    /// How often (in seconds) a background thread checkpoints SQLite's write-ahead log into
    /// the database file (`PRAGMA wal_checkpoint(PASSIVE)`), so appends do not wait while a
    /// checkpoint copies and syncs. It also runs after every 256 commits; under continuous
    /// load, once the WAL passes 64 MB, appends pause for a short catch-up pass so the
    /// WAL starts over instead of growing. It truncates the WAL when the writer is idle, and
    /// once more at shutdown. Default 5; 0 leaves checkpoints to SQLite on the
    /// writer (every 1,000 pages, the behaviour before this setting). Unrelated to the signed
    /// audit checkpoints above. Ignored for `":memory:"`.
    #[serde(default = "default_wal_checkpoint_seconds")]
    pub wal_checkpoint_seconds: u64,
    /// Most audit appends that may wait for the writer thread at once. One more fails at once,
    /// and its decision is denied with `audit_error` (metric
    /// `audit_append_shed_total{cause="queue_full"}`). Default 1024, between 16 and 1000000.
    #[serde(default = "default_append_queue_max")]
    pub append_queue_max: u64,
    /// How long, in seconds, an audit append waits for the writer thread before it fails and
    /// its decision is denied with `audit_error` (metric
    /// `audit_append_shed_total{cause="timeout"}`), so a hung disk denies calls instead of
    /// piling up blocked threads. Default 10, between 1 and 300.
    #[serde(default = "default_append_timeout_seconds")]
    pub append_timeout_seconds: u64,
    /// Start even when `sqlite_path`'s directory is on a network filesystem (NFS, SMB/CIFS,
    /// 9p, CephFS, Lustre, AFS, ...). Default `false`: the server refuses to start there,
    /// because SQLite in WAL mode needs every process on one host and file locks there may
    /// not keep a second writer out (multi-replica design, step 2). Set it only when one host
    /// ever mounts the filesystem and its locking is known to work; the server then logs a
    /// warning at every start. Ignored for `":memory:"`.
    #[serde(default)]
    pub allow_network_filesystem: bool,
    /// `[audit.sink]`: ship every signed checkpoint off the host as it is created (SR-21).
    /// Unset by default.
    #[serde(default)]
    pub sink: Option<SinkSection>,
    /// `[audit.retention]`: whether and how the admin may prune the oldest part of the log
    /// behind a signed anchor (ADR-0015). Off by default: the log is never pruned.
    #[serde(default)]
    pub retention: RetentionSection,
    /// `[[audit.export]]`: stream audit records to a SIEM, one table per sink (ADR-0036).
    /// None by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export: Vec<crate::audit_export::config::ExportSinkConfig>,
}

/// `[audit.retention] prune`: who may prune the audit log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PruneMode {
    /// Never pruned (the default). The prune routes answer 409 `prune_disabled`.
    #[default]
    Off,
    /// Pruned only when the admin asks (`POST /admin/audit/prune`).
    Manual,
    /// Pruned by the server on a timer (`interval_seconds`), of what is older than
    /// `keep_seconds` and already delivered by `[audit.sink]`. The admin may still prune by
    /// hand, as with `"manual"`.
    Auto,
}

impl<'de> Deserialize<'de> for PruneMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "off" => Ok(Self::Off),
            "manual" => Ok(Self::Manual),
            "auto" => Ok(Self::Auto),
            other => Err(serde::de::Error::custom(format!(
                "[audit.retention] prune must be \"off\", \"manual\" or \"auto\", not {other:?}"
            ))),
        }
    }
}

impl std::fmt::Display for PruneMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Manual => "manual",
            Self::Auto => "auto",
        })
    }
}

/// Default `[audit.retention] min_age_seconds`: 90 days.
pub const DEFAULT_PRUNE_MIN_AGE_SECONDS: u64 = 7_776_000;
/// Default `[audit.retention] batch_rows`, from a measurement: one batch of 10000 rows took
/// about 0.35 s on a 200000-row file, far below `[audit] append_timeout_seconds`.
pub const DEFAULT_PRUNE_BATCH_ROWS: u64 = 10_000;
/// Largest `[audit.retention] batch_rows`.
pub const MAX_PRUNE_BATCH_ROWS: u64 = 1_000_000;
/// Largest `[audit.retention] min_age_seconds`: 100 years (of 365 days).
pub const MAX_PRUNE_MIN_AGE_SECONDS: u64 = 3_153_600_000;
/// Smallest `[audit.retention] keep_seconds`: a day, whatever `min_age_seconds` allows, so
/// that a value meant in days (`keep_seconds = 90`) does not start.
pub const MIN_AUTO_KEEP_SECONDS: u64 = 86_400;
/// Default `[audit.retention] interval_seconds`: an hour.
pub const DEFAULT_AUTO_INTERVAL_SECONDS: u64 = 3_600;
/// Largest `[audit.retention] interval_seconds`: a day.
pub const MAX_AUTO_INTERVAL_SECONDS: u64 = 86_400;
/// Default `[audit.retention] max_entries_per_run`: a million entries, so that the first
/// automatic prune of a large old log is split into several smaller ones.
pub const DEFAULT_AUTO_MAX_ENTRIES_PER_RUN: u64 = 1_000_000;

/// `[audit.retention]`: pruning the oldest entries of the audit log (ADR-0015). A prune
/// writes a signed anchor naming the last pruned seq and its hash, so the retained log still
/// verifies; the pruned rows are then deleted in batches by the maintenance task. See
/// `docs/design/audit-retention.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionSection {
    /// `"off"` (default), `"manual"` or `"auto"`.
    #[serde(default)]
    pub prune: PruneMode,
    /// Nothing younger than this, in seconds, is pruned: the entry at the boundary must be
    /// older. Default 7776000 (90 days), at most 3153600000 (100 years). May not be below the
    /// run-state retentions of `[leases]`.
    #[serde(default = "default_prune_min_age_seconds")]
    pub min_age_seconds: u64,
    /// Rows deleted per transaction once a prune is committed. Default 10000, between 1 and
    /// 1000000.
    #[serde(default = "default_prune_batch_rows")]
    pub batch_rows: u64,
    /// With `prune = "auto"` only, and required there: the server prunes what is older than
    /// this, in seconds. At least `min_age_seconds` and a day, at most 100 years.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_seconds: Option<u64>,
    /// With `prune = "auto"` only: seconds between two checks for something to prune.
    /// Default 3600, between 1 and 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    /// With `prune = "auto"` only: a directory where each automatic prune first writes the
    /// entries it removes, as an export file. It must exist and be writable. Unset: the
    /// entries are deleted and no copy is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_dir: Option<std::path::PathBuf>,
    /// With `prune = "auto"` only: at most this many entries per automatic prune (more when
    /// no checkpoint falls inside the limit). Default 1000000, at least 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries_per_run: Option<u64>,
}

fn default_prune_min_age_seconds() -> u64 {
    DEFAULT_PRUNE_MIN_AGE_SECONDS
}
fn default_prune_batch_rows() -> u64 {
    DEFAULT_PRUNE_BATCH_ROWS
}

impl Default for RetentionSection {
    fn default() -> Self {
        Self {
            prune: PruneMode::Off,
            min_age_seconds: DEFAULT_PRUNE_MIN_AGE_SECONDS,
            batch_rows: DEFAULT_PRUNE_BATCH_ROWS,
            keep_seconds: None,
            interval_seconds: None,
            archive_dir: None,
            max_entries_per_run: None,
        }
    }
}

impl RetentionSection {
    /// The prune routes answer (`"manual"` and `"auto"`).
    pub fn allows_prune(&self) -> bool {
        self.prune != PruneMode::Off
    }

    /// `keep_seconds` as a duration, with `prune = "auto"`; `None` otherwise (start-up
    /// refuses `"auto"` without it).
    pub fn keep(&self) -> Option<time::Duration> {
        if self.prune != PruneMode::Auto {
            return None;
        }
        let secs = self.keep_seconds?.min(MAX_PRUNE_MIN_AGE_SECONDS);
        Some(time::Duration::seconds(
            i64::try_from(secs).unwrap_or(i64::MAX),
        ))
    }

    /// `interval_seconds` (default an hour) as a duration.
    pub fn interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.interval_seconds
                .unwrap_or(DEFAULT_AUTO_INTERVAL_SECONDS)
                .clamp(1, MAX_AUTO_INTERVAL_SECONDS),
        )
    }

    /// `max_entries_per_run` (default [`DEFAULT_AUTO_MAX_ENTRIES_PER_RUN`]), at least 1.
    pub fn max_entries_per_run(&self) -> u64 {
        self.max_entries_per_run
            .unwrap_or(DEFAULT_AUTO_MAX_ENTRIES_PER_RUN)
            .max(1)
    }

    /// `min_age_seconds` as a duration, at most [`MAX_PRUNE_MIN_AGE_SECONDS`] (start-up
    /// refuses more).
    pub fn min_age(&self) -> time::Duration {
        let secs = self.min_age_seconds.min(MAX_PRUNE_MIN_AGE_SECONDS);
        time::Duration::seconds(i64::try_from(secs).unwrap_or(i64::MAX))
    }
}

/// Where `[audit.sink]` ships checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkKind {
    /// `POST` each checkpoint to `url`.
    Webhook,
    /// Append each checkpoint as one JSON line to `path`.
    File,
    /// `PUT` each checkpoint as one object to an S3-compatible bucket (SigV4).
    S3,
}

impl std::fmt::Display for SinkKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Webhook => "webhook",
            Self::File => "file",
            Self::S3 => "s3",
        })
    }
}

/// Environment variable read for `[audit.sink] bearer_token` when the file leaves it unset.
pub const SINK_TOKEN_ENV: &str = "ATTENUO_AUDIT_SINK_TOKEN";

/// `[audit.sink]`: the checkpoint sink (SR-21). A signed checkpoint is only as trustworthy as
/// the host holding the signing key; a copy that has left the host cannot be re-signed. Every
/// checkpoint the log creates is queued (bounded, never blocking an append) and delivered by a
/// background thread with retries and jittered exponential backoff. See
/// `docs/concepts/audit-log.md#shipping-checkpoints-off-the-host`.
///
/// Only the fields of the chosen `kind` may be set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkSection {
    /// `"webhook"`, `"file"` or `"s3"`.
    pub kind: SinkKind,
    /// webhook: the URL to `POST` to. Any 2xx is success; redirects are not followed.
    #[serde(default)]
    pub url: Option<String>,
    /// webhook: sent as `Authorization: Bearer <token>`. Falls back to
    /// [`SINK_TOKEN_ENV`].
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// webhook: a URL that answers, on `GET` (with the same bearer token), the newest
    /// checkpoint the receiver took, as the body the sink posted, or 404 or 204 when it holds
    /// none. With the Postgres store it is the rollback reference (ADR-0037 section 7); with
    /// SQLite it is not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_url: Option<String>,
    /// file: the JSON Lines file to append to (created if missing, synced after each line).
    /// Put it on another mount than the SQLite file, ideally append-only (`chattr +a`) and
    /// shipped by the operator's own agent.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// s3: endpoint base URL, e.g. `https://s3.eu-west-1.amazonaws.com` or
    /// `https://minio:9000`. Requests are path-style: `<endpoint>/<bucket>/<key>`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// s3: bucket name.
    #[serde(default)]
    pub bucket: Option<String>,
    /// s3: signing region. Default `us-east-1`.
    #[serde(default)]
    pub region: Option<String>,
    /// s3: key prefix; objects are `<prefix><seq, 20 digits>-<first 16 hex of
    /// checkpoint_sha256>.json`. Default `attenuo/checkpoints/`.
    #[serde(default)]
    pub prefix: Option<String>,
    /// s3: access key id. Falls back to `AWS_ACCESS_KEY_ID`.
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// s3: secret access key. Falls back to `AWS_SECRET_ACCESS_KEY`.
    #[serde(default)]
    pub secret_access_key: Option<String>,
    /// s3: session token for temporary credentials. Falls back to `AWS_SESSION_TOKEN`.
    /// Like the keys, read once at start: when the temporary credentials expire, every PUT is
    /// refused until the server is restarted with new ones.
    #[serde(default)]
    pub session_token: Option<String>,
    /// webhook and s3: PEM file of CA certificates trusted, for the sink's requests only, in
    /// addition to the built-in web PKI roots: for a receiver or an S3-compatible store whose
    /// certificate a private CA issued. Read once at start; a file that is missing, unreadable
    /// or holds no certificate refuses to start. Verification and the hostname check are
    /// unchanged. As `[[idps]] ca_pem_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// webhook and s3: accept a plain `http://` `url`, `reference_url` or `endpoint` whose host
    /// is not a literal loopback address. The checkpoints, and the bearer token or session token
    /// when one is set, then cross the network in cleartext, and the answers are not
    /// authenticated; the server logs a warning at start. Default `false`: such a URL refuses to
    /// start.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Checkpoints waiting to be delivered, at most. When full, the oldest queued one is
    /// dropped (a later checkpoint covers every entry an earlier one does) and
    /// `attenuo_audit_sink_dropped_total` counts it. Default 1024.
    #[serde(default = "default_sink_queue_capacity")]
    pub queue_capacity: usize,
    /// `/readyz` reports the sink degraded once the oldest undelivered checkpoint is older
    /// than this, or the queue is full. Default 300.
    #[serde(default = "default_sink_max_lag_seconds")]
    pub max_lag_seconds: u64,
    /// Turn a degraded sink into a failed readiness check (503). Default `false`: `/readyz`
    /// stays 200 and reports `"degraded": true`.
    #[serde(default)]
    pub fail_readiness: bool,
    /// Per-request timeout for webhook and s3, in seconds. Default 10.
    #[serde(default = "default_sink_timeout_seconds")]
    pub timeout_seconds: u64,
    /// First retry delay in milliseconds; doubles per attempt, with jitter. Default 500.
    #[serde(default = "default_sink_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Longest retry delay in seconds. Default 60.
    #[serde(default = "default_sink_max_backoff_seconds")]
    pub max_backoff_seconds: u64,
}

fn default_sink_queue_capacity() -> usize {
    1024
}
fn default_sink_max_lag_seconds() -> u64 {
    300
}
fn default_sink_timeout_seconds() -> u64 {
    10
}
fn default_sink_initial_backoff_ms() -> u64 {
    500
}
fn default_sink_max_backoff_seconds() -> u64 {
    60
}

impl SinkSection {
    /// A section of `kind` with every other field at its default.
    pub fn new(kind: SinkKind) -> Self {
        Self {
            kind,
            url: None,
            bearer_token: None,
            reference_url: None,
            path: None,
            endpoint: None,
            bucket: None,
            region: None,
            prefix: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            ca_pem_path: None,
            allow_insecure_http: false,
            queue_capacity: default_sink_queue_capacity(),
            max_lag_seconds: default_sink_max_lag_seconds(),
            fail_readiness: false,
            timeout_seconds: default_sink_timeout_seconds(),
            initial_backoff_ms: default_sink_initial_backoff_ms(),
            max_backoff_seconds: default_sink_max_backoff_seconds(),
        }
    }

    /// Startup check: the fields `kind` needs are set, no other kind's fields are, and the
    /// limits are positive.
    ///
    /// # Errors
    ///
    /// When a field `kind` needs is missing or another kind's field is set; when `url`,
    /// `reference_url` or `endpoint` is not an `http(s)://` URL, `endpoint` has a user name, a
    /// password, a path, a query or a fragment, or `bucket` is not a bucket name; when a URL is
    /// plain `http://` to a host that is not a literal loopback address without
    /// `allow_insecure_http`, or that key is set with no such URL; or when `queue_capacity` is 0
    /// or a lag, timeout or backoff is 0.
    pub fn validate(&self) -> anyhow::Result<()> {
        let set = |name: &'static str, present: bool| present.then_some(name);
        let webhook = [
            set("url", self.url.is_some()),
            set("bearer_token", self.bearer_token.is_some()),
            set("reference_url", self.reference_url.is_some()),
        ];
        let file = [set("path", self.path.is_some())];
        let http = [
            set("ca_pem_path", self.ca_pem_path.is_some()),
            set("allow_insecure_http", self.allow_insecure_http),
        ];
        let s3 = [
            set("endpoint", self.endpoint.is_some()),
            set("bucket", self.bucket.is_some()),
            set("region", self.region.is_some()),
            set("prefix", self.prefix.is_some()),
            set("access_key_id", self.access_key_id.is_some()),
            set("secret_access_key", self.secret_access_key.is_some()),
            set("session_token", self.session_token.is_some()),
        ];
        let kind = self.kind;
        let foreign: Vec<&str> = match kind {
            SinkKind::Webhook => file.iter().chain(&s3).flatten().copied().collect(),
            SinkKind::File => webhook
                .iter()
                .chain(&s3)
                .chain(&http)
                .flatten()
                .copied()
                .collect(),
            SinkKind::S3 => webhook.iter().chain(&file).flatten().copied().collect(),
        };
        if !foreign.is_empty() {
            anyhow::bail!(
                "[audit.sink] kind = \"{kind}\" does not use {}",
                foreign.join(", ")
            );
        }
        let need = |name: &str, present: bool| {
            if present {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "[audit.sink] kind = \"{kind}\" needs `{name}`"
                ))
            }
        };
        // No message quotes a URL: its user info or query may hold a credential.
        let http_url = |name: &str, v: &str| {
            if !v.starts_with("https://") && !v.starts_with("http://") {
                anyhow::bail!("[audit.sink] {name} must start with https:// or http://");
            }
            match reqwest::Url::parse(v) {
                Ok(_) => Ok(()),
                Err(e) => Err(anyhow::anyhow!(
                    "[audit.sink] {name} is not a URL ({e}); in a user name or a password write \
                     each reserved character percent-encoded (`/` as %2F)"
                )),
            }
        };
        match kind {
            SinkKind::Webhook => {
                need("url", self.url.is_some())?;
                http_url("url", self.url.as_deref().unwrap_or_default())?;
                if let Some(r) = &self.reference_url {
                    http_url("reference_url", r)?;
                }
            }
            SinkKind::File => need("path", self.path.is_some())?,
            SinkKind::S3 => {
                need("endpoint", self.endpoint.is_some())?;
                need("bucket", self.bucket.is_some())?;
                let ep = self.endpoint.as_deref().unwrap_or_default();
                http_url("endpoint", ep)?;
                let rest = ep.split_once("://").map_or("", |(_, r)| r);
                if rest.trim_end_matches('/').contains('/') || rest.contains(['?', '#']) {
                    anyhow::bail!(
                        "[audit.sink] endpoint must be a base URL without a path \
                         (requests are path-style: <endpoint>/<bucket>/<key>)"
                    );
                }
                // As the HTTP client reads it (SR-119): `http://` has no host, and the
                // request URL `http:///<bucket>/<key>` would take the bucket as its host; a
                // backslash is a `/` to the URL parser, so a path the check above missed.
                crate::sink::check_s3_endpoint(ep)
                    .map_err(|e| anyhow::anyhow!("[audit.sink] endpoint {e}"))?;
                let bucket = self.bucket.as_deref().unwrap_or_default();
                if bucket.is_empty() || bucket.contains('/') {
                    anyhow::bail!("[audit.sink] bucket = {bucket:?} is not a bucket name");
                }
            }
        }
        let cleartext = self.cleartext_urls().map(|(key, _)| key);
        let cleartext = cleartext.collect::<Vec<_>>().join(", ");
        if self.allow_insecure_http && cleartext.is_empty() {
            anyhow::bail!(
                "[audit.sink] allow_insecure_http is only for a plain http:// URL whose host is \
                 not a literal loopback address; remove it"
            );
        }
        if !self.allow_insecure_http && !cleartext.is_empty() {
            anyhow::bail!(
                "[audit.sink] {cleartext}: plain http:// to a host that is not a literal loopback \
                 address (127.0.0.0/8 or [::1]; localhost is a name and does not count), so the \
                 checkpoints, and the bearer token or session token when one is set, would cross \
                 the network in cleartext. Use an https:// URL (ca_pem_path for a private CA), or \
                 set allow_insecure_http = true in [audit.sink] if this network is one you trust"
            );
        }
        if self.queue_capacity == 0 {
            anyhow::bail!("[audit.sink] queue_capacity must be at least 1");
        }
        if self.max_lag_seconds == 0 || self.timeout_seconds == 0 {
            anyhow::bail!("[audit.sink] max_lag_seconds and timeout_seconds must be positive");
        }
        if self.initial_backoff_ms == 0 || self.max_backoff_seconds == 0 {
            anyhow::bail!(
                "[audit.sink] initial_backoff_ms and max_backoff_seconds must be positive"
            );
        }
        Ok(())
    }

    /// Each URL that is plain `http://` to a host that is not a literal loopback address, by the
    /// rule of the `[[audit.export]]` sinks, with its key. A message names the key only: the
    /// URL's user info or query may hold a credential.
    pub(crate) fn cleartext_urls(&self) -> impl Iterator<Item = (&'static str, reqwest::Url)> + '_ {
        [
            ("url", &self.url),
            ("reference_url", &self.reference_url),
            ("endpoint", &self.endpoint),
        ]
        .into_iter()
        .filter_map(|(key, url)| Some((key, reqwest::Url::parse(url.as_deref()?).ok()?)))
        .filter(|(_, url)| crate::audit_export::config::cleartext_off_loopback(url))
    }
}

impl Default for AuditSection {
    fn default() -> Self {
        Self {
            sqlite_path: default_sqlite_path(),
            checkpoint_every: default_checkpoint_every(),
            checkpoint_interval_seconds: default_checkpoint_interval_seconds(),
            durability: attenuo_audit::Durability::default(),
            wal_checkpoint_seconds: default_wal_checkpoint_seconds(),
            append_queue_max: default_append_queue_max(),
            append_timeout_seconds: default_append_timeout_seconds(),
            allow_network_filesystem: false,
            sink: None,
            retention: RetentionSection::default(),
            export: Vec::new(),
        }
    }
}

/// Smallest `[audit] append_queue_max`.
pub const MIN_APPEND_QUEUE_MAX: u64 = 16;
/// Largest `[audit] append_queue_max`.
pub const MAX_APPEND_QUEUE_MAX: u64 = 1_000_000;
/// Largest `[audit] append_timeout_seconds`.
pub const MAX_APPEND_TIMEOUT_SECONDS: u64 = 300;

fn default_append_queue_max() -> u64 {
    attenuo_audit::DEFAULT_APPEND_QUEUE as u64
}

fn default_append_timeout_seconds() -> u64 {
    attenuo_audit::DEFAULT_APPEND_TIMEOUT.as_secs()
}

impl AuditSection {
    /// The bounds on audit appends waiting for the writer: (`append_queue_max`,
    /// `append_timeout_seconds`). Checked at startup.
    ///
    /// # Errors
    ///
    /// When `append_queue_max` is outside `MIN_APPEND_QUEUE_MAX` to `MAX_APPEND_QUEUE_MAX`
    /// or `append_timeout_seconds` outside 1 to `MAX_APPEND_TIMEOUT_SECONDS`; the message
    /// names the first.
    pub fn append_limits(&self) -> anyhow::Result<(usize, std::time::Duration)> {
        for (name, value, min, max) in [
            (
                "append_queue_max",
                self.append_queue_max,
                MIN_APPEND_QUEUE_MAX,
                MAX_APPEND_QUEUE_MAX,
            ),
            (
                "append_timeout_seconds",
                self.append_timeout_seconds,
                1,
                MAX_APPEND_TIMEOUT_SECONDS,
            ),
        ] {
            if !(min..=max).contains(&value) {
                anyhow::bail!("[audit] {name} must be between {min} and {max}, not {value}");
            }
        }
        Ok((
            usize::try_from(self.append_queue_max)?,
            std::time::Duration::from_secs(self.append_timeout_seconds),
        ))
    }
}

fn default_wal_checkpoint_seconds() -> u64 {
    attenuo_audit::DEFAULT_WAL_CHECKPOINT_INTERVAL.as_secs()
}

fn default_checkpoint_every() -> u64 {
    1000
}

fn default_checkpoint_interval_seconds() -> u64 {
    300
}

fn default_sqlite_path() -> String {
    ":memory:".into()
}

/// `[approvals]`: pending approvals for calls the policy gates with `@obligation("approval")`
/// (ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsSection {
    /// How long a pending or granted approval stays usable, in seconds. Default 120 (the
    /// output-labelling design, section 3.7). The approval also ends with the calling hop's
    /// lease or token, whichever comes first. 1 to 86400.
    #[serde(default = "default_approval_ttl_seconds")]
    pub ttl_seconds: u64,
    /// The `aud` an ID token presented at `POST /approvals/{id}` must carry. Default: the same
    /// client id hop-0 intake expects for the run's root agent (`[[idps]] client_ids`, else
    /// the agent id). Set it to a client the agent does not control, such as the approval
    /// page's own OAuth client, so that an ID token the agent can obtain for itself cannot
    /// approve its calls.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Start a server that clients reach from another host although a loaded policy asks for
    /// approvals and `client_id` is unset (SR-64). Default `false`: such a server refuses to
    /// start, because the root agent's own OAuth client could then obtain ID tokens that
    /// approve its gated calls. Set it only where the agent cannot obtain ID tokens for the
    /// user by itself.
    #[serde(default)]
    pub allow_unset_client_id: bool,
    /// After an approval is declined, how many seconds the same hop, proving the same DPoP key
    /// or TLS client certificate (or none), may not ask again for the same call (ADR-0029).
    /// Such a call is denied `approval_declined`: no approval is opened and nobody is
    /// notified. Default 0: off, a declined call may be asked for again at once. 0 to
    /// [`MAX_DECLINE_BLOCK_SECONDS`].
    #[serde(default)]
    pub decline_blocks_retry_seconds: u64,
    /// `[approvals.notify]`: `POST` a signed notice to a webhook when an approval becomes
    /// pending, is decided, or expires. Unset by default.
    #[serde(default)]
    pub notify: Option<NotifySection>,
}

/// Environment variable `[approvals.notify] secret_env` names by default.
pub const NOTIFY_SECRET_ENV: &str = "ATTENUO_APPROVAL_NOTIFY_SECRET";

/// Environment variable `[leases.notify] secret_env` names by default.
pub const LEASE_NOTIFY_SECRET_ENV: &str = "ATTENUO_LEASE_NOTIFY_SECRET";

/// Fewest bytes the signing secret of `[approvals.notify]` or `[leases.notify]` may have.
pub const NOTIFY_SECRET_MIN_LEN: usize = 32;

/// Which notifier a [`NotifySection`] configures: the section's name in messages and the
/// default of its `secret_env`. Everything else the two sections share.
pub trait NotifyTarget:
    std::fmt::Debug + Clone + Copy + PartialEq + Eq + Default + Send + Sync + 'static
{
    /// The section, as messages name it (`[approvals.notify]`).
    const SECTION: &'static str;
    /// The default of `secret_env`.
    const SECRET_ENV: &'static str;
}

/// [`NotifySection`] of `[approvals.notify]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForApprovals;

impl NotifyTarget for ForApprovals {
    const SECTION: &'static str = "[approvals.notify]";
    const SECRET_ENV: &'static str = NOTIFY_SECRET_ENV;
}

/// [`NotifySection`] of `[leases.notify]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForLeases;

impl NotifyTarget for ForLeases {
    const SECTION: &'static str = "[leases.notify]";
    const SECRET_ENV: &'static str = LEASE_NOTIFY_SECRET_ENV;
}

/// `[leases.notify]`: the revocation notifier's section, the same keys as
/// `[approvals.notify]` with its own `secret_env` default ([`LEASE_NOTIFY_SECRET_ENV`]).
pub type LeaseNotifySection = NotifySection<ForLeases>;

/// The startup warning when `[approvals.notify]` and `[leases.notify]` read their signing
/// secret from the same variable; `None` when they do not. Not an error: it works, but then a
/// receiver of one kind of notice can sign notices of the other. Names the variable, never
/// its value.
pub fn shared_notify_secret(
    approvals: &NotifySection<ForApprovals>,
    leases: &LeaseNotifySection,
) -> Option<String> {
    (approvals.secret_env == leases.secret_env).then(|| {
        format!(
            "[approvals.notify] and [leases.notify] both sign with ${}: a receiver of one kind \
             of notice can then sign the other; give [leases.notify] a secret_env of its own",
            leases.secret_env
        )
    })
}

/// `[approvals.notify]`, and with `K` = [`ForLeases`] `[leases.notify]`: a notifier. For
/// `[approvals.notify]`, every approval that becomes pending, and again when it is decided or
/// expires; for `[leases.notify]`, every revocation request that revoked at least one lease.
/// Each notice is queued (bounded, never blocking a decision or a revocation) and `POST`ed to
/// `url` by a background thread with jittered retries, on the `[audit.sink]` queue
/// ([`crate::sink::Queue`]). The body is signed with HMAC-SHA-256 under the secret in the
/// environment variable `secret_env` (header `X-Attenuo-Signature`). Each notice is stored in
/// the lease store's `notice_outbox` table first, so a restart delivers what was left
/// undelivered ([`crate::notify`]). Best effort: a notification that fails `max_attempts`
/// times is dropped and counted. See `docs/design/server.md` ("Approvals").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySection<K: NotifyTarget = ForApprovals> {
    /// The URL to `POST` to (`https://` or `http://`, with a host and no user info or
    /// fragment). Any 2xx is success; redirects are not followed.
    pub url: String,
    /// Extra request headers, as header name to the name of the environment variable that
    /// holds its value (for example `authorization = "ATTENUO_NOTIFY_AUTH"`). Read at
    /// startup; an unset or empty variable fails startup. `content-type`, `content-length`,
    /// `host`, `transfer-encoding` and `x-attenuo-*` are refused.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// The environment variable holding the HMAC signing secret, at least
    /// [`NOTIFY_SECRET_MIN_LEN`] bytes. Required at startup. Default [`NOTIFY_SECRET_ENV`]
    /// (`[approvals.notify]`) or [`LEASE_NOTIFY_SECRET_ENV`] (`[leases.notify]`).
    #[serde(default = "default_notify_secret_env::<K>")]
    pub secret_env: String,
    /// The file holding the HMAC signing secret, in a tenant's directory: the secret source of
    /// a tenant's notifier, which may not name the platform's environment (`secret_env` and
    /// `headers` are refused in a `tenant.toml`). Required there. Refused in the platform's
    /// own config, whose notifiers read `secret_env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_path: Option<std::path::PathBuf>,
    /// Per-request timeout in seconds. Default 5.
    #[serde(default = "default_notify_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Notifications waiting to be delivered, at most; when full, the oldest queued one is
    /// dropped and `attenuo_approval_notify_dropped_total` (or
    /// `attenuo_lease_notify_dropped_total`) counts it. Default 256.
    #[serde(default = "default_notify_queue_capacity")]
    pub queue_capacity: usize,
    /// Attempts per notification before it is dropped (and counted). Default 5.
    #[serde(default = "default_notify_max_attempts")]
    pub max_attempts: u32,
    /// First retry delay in milliseconds; doubles per attempt, with jitter. Default 500.
    #[serde(default = "default_sink_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Longest retry delay in seconds. Default 30.
    #[serde(default = "default_notify_max_backoff_seconds")]
    pub max_backoff_seconds: u64,
    /// `/readyz` reports the notifier degraded (never not ready) once the oldest undelivered
    /// notification, or the current run of failures, is older than this, or the queue is
    /// full. Default 300.
    #[serde(default = "default_sink_max_lag_seconds")]
    pub max_lag_seconds: u64,
    /// How long a notice stays in the outbox table after it was delivered or given up, so
    /// that it is not sent again after a restart. Approvals that expired longer ago than this
    /// get no `approval.expired` notice on start. Default 604800 (7 days).
    #[serde(default = "default_notify_outbox_retention_seconds")]
    pub outbox_retention_seconds: u64,
    /// Which section this is; not a key.
    #[serde(skip)]
    pub target: std::marker::PhantomData<K>,
}

fn default_notify_outbox_retention_seconds() -> u64 {
    7 * 24 * 3600
}
fn default_notify_secret_env<K: NotifyTarget>() -> String {
    K::SECRET_ENV.into()
}
fn default_notify_timeout_seconds() -> u64 {
    5
}
fn default_notify_queue_capacity() -> usize {
    256
}
fn default_notify_max_attempts() -> u32 {
    5
}
fn default_notify_max_backoff_seconds() -> u64 {
    30
}

/// Request headers `[approvals.notify] headers` and `[leases.notify] headers` may not set.
const NOTIFY_RESERVED_HEADERS: [&str; 4] = [
    "content-type",
    "content-length",
    "host",
    "transfer-encoding",
];

impl NotifySection {
    /// An `[approvals.notify]` section for `url` with every other field at its default.
    pub fn new(url: impl Into<String>) -> Self {
        Self::with_url(url)
    }
}

impl<K: NotifyTarget> NotifySection<K> {
    /// A section for `url` with every other field at its default (`secret_env` is the
    /// section's own default).
    pub fn with_url(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: BTreeMap::new(),
            secret_env: default_notify_secret_env::<K>(),
            secret_path: None,
            timeout_seconds: default_notify_timeout_seconds(),
            queue_capacity: default_notify_queue_capacity(),
            max_attempts: default_notify_max_attempts(),
            initial_backoff_ms: default_sink_initial_backoff_ms(),
            max_backoff_seconds: default_notify_max_backoff_seconds(),
            max_lag_seconds: default_sink_max_lag_seconds(),
            outbox_retention_seconds: default_notify_outbox_retention_seconds(),
            target: std::marker::PhantomData,
        }
    }

    /// The section's name, as messages give it (`[approvals.notify]`, `[leases.notify]`).
    pub fn section(&self) -> &'static str {
        K::SECTION
    }

    /// Startup check of the file's values (the environment is read when the notifier
    /// starts). The URL must be `http(s)://` with a host and no user info or fragment, so no
    /// credential sits in a URL that error messages could carry; redirects are never
    /// followed, so the receiver cannot send the request on to another host.
    ///
    /// # Errors
    ///
    /// When `url` is not an `http(s)://` URL with a host, or carries user info or a fragment; when
    /// a header name is invalid, is one the server sets, or names no environment variable; when
    /// `secret_env` is empty; or when `queue_capacity`, `max_attempts`, a timeout, backoff, lag or
    /// retention is 0. The message starts with the section's name.
    pub fn validate(&self) -> anyhow::Result<()> {
        let section = K::SECTION;
        let url = reqwest::Url::parse(&self.url)
            .map_err(|e| anyhow::anyhow!("{section} url is not a URL: {e}"))?;
        if !matches!(url.scheme(), "https" | "http") {
            anyhow::bail!("{section} url must start with https:// or http://");
        }
        if url.host_str().is_none_or(str::is_empty) {
            anyhow::bail!("{section} url needs a host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!(
                "{section} url must not carry user info; send credentials in `headers` \
                 from an environment variable"
            );
        }
        if url.fragment().is_some() {
            anyhow::bail!("{section} url must not have a fragment");
        }
        for (name, env) in &self.headers {
            let lower = name.to_ascii_lowercase();
            if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                anyhow::bail!("{section} headers: {name:?} is not a header name");
            }
            if NOTIFY_RESERVED_HEADERS.contains(&lower.as_str()) || lower.starts_with("x-attenuo-")
            {
                anyhow::bail!("{section} headers: {name:?} is set by the server");
            }
            if env.is_empty() {
                anyhow::bail!(
                    "{section} headers: {name:?} needs the name of an environment variable"
                );
            }
        }
        if self.secret_env.is_empty() {
            anyhow::bail!("{section} secret_env must name an environment variable");
        }
        if self.queue_capacity == 0 || self.max_attempts == 0 {
            anyhow::bail!("{section} queue_capacity and max_attempts must be at least 1");
        }
        if self.timeout_seconds == 0
            || self.initial_backoff_ms == 0
            || self.max_backoff_seconds == 0
            || self.max_lag_seconds == 0
            || self.outbox_retention_seconds == 0
        {
            anyhow::bail!(
                "{section} timeout_seconds, initial_backoff_ms, max_backoff_seconds, \
                 max_lag_seconds and outbox_retention_seconds must be positive"
            );
        }
        Ok(())
    }

    /// [`validate`](Self::validate), and the bounds of a notifier in a `tenant.toml`
    /// ([`TENANT_NOTIFY_BOUNDS`]): a tenant's settings may not hold a delivery thread on one
    /// request, grow its queue or put off its retries past what the platform allows. The
    /// platform's own sections keep their wider range. Its `url` is `https://`, or `http://`
    /// to a literal loopback address, as an export sink's.
    ///
    /// # Errors
    ///
    /// As [`validate`](Self::validate), a `url` that is plain `http://` to another host, or a
    /// key past its bound; the message names the key and the bounds.
    pub fn validate_for_tenant(&self) -> anyhow::Result<()> {
        self.validate()?;
        let section = K::SECTION;
        // A tenant's notices go out under the export rule: https://, or plain http:// to a
        // literal loopback address only, so none crosses the network in cleartext.
        let url = reqwest::Url::parse(&self.url)
            .map_err(|e| anyhow::anyhow!("{section} url is not a URL ({e})"))?;
        let host = url.host_str().unwrap_or_default();
        let plain_ok =
            url.scheme() == "http" && crate::audit_export::config::literal_loopback(host);
        if url.scheme() != "https" && !plain_ok {
            anyhow::bail!(
                "{section} url must be https:// in a tenant's file, or http:// to a literal \
                 loopback address (127.0.0.0/8 or [::1]; localhost is a name and does not \
                 count), so that no notice crosses the network in cleartext"
            );
        }
        let b = TENANT_NOTIFY_BOUNDS;
        let queue = u64::try_from(self.queue_capacity).unwrap_or(u64::MAX);
        for (key, value, (lo, hi)) in [
            ("timeout_seconds", self.timeout_seconds, b.timeout_seconds),
            ("queue_capacity", queue, b.queue_capacity),
            ("max_attempts", u64::from(self.max_attempts), b.max_attempts),
            (
                "initial_backoff_ms",
                self.initial_backoff_ms,
                b.initial_backoff_ms,
            ),
            (
                "max_backoff_seconds",
                self.max_backoff_seconds,
                b.max_backoff_seconds,
            ),
            ("max_lag_seconds", self.max_lag_seconds, b.max_lag_seconds),
            (
                "outbox_retention_seconds",
                self.outbox_retention_seconds,
                b.outbox_retention_seconds,
            ),
        ] {
            if value < lo || value > hi {
                anyhow::bail!("{section} {key} must be between {lo} and {hi} in a tenant's file");
            }
        }
        Ok(())
    }
}

/// The range of each setting of a notifier in a `tenant.toml`, both ends included
/// ([`NotifySection::validate_for_tenant`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantNotifyBounds {
    /// `timeout_seconds`: one request, at most as long as an `[[audit.export]]` request.
    pub timeout_seconds: (u64, u64),
    /// `queue_capacity`.
    pub queue_capacity: (u64, u64),
    /// `max_attempts`.
    pub max_attempts: (u64, u64),
    /// `initial_backoff_ms`.
    pub initial_backoff_ms: (u64, u64),
    /// `max_backoff_seconds`.
    pub max_backoff_seconds: (u64, u64),
    /// `max_lag_seconds`.
    pub max_lag_seconds: (u64, u64),
    /// `outbox_retention_seconds`.
    pub outbox_retention_seconds: (u64, u64),
}

/// The bounds of a tenant's notifier settings.
pub const TENANT_NOTIFY_BOUNDS: TenantNotifyBounds = TenantNotifyBounds {
    timeout_seconds: (1, 300),
    queue_capacity: (1, 4096),
    max_attempts: (1, 100),
    initial_backoff_ms: (1, 600_000),
    max_backoff_seconds: (1, 3600),
    max_lag_seconds: (1, 30 * 86_400),
    outbox_retention_seconds: (1, 90 * 86_400),
};

/// What the server logs when a loaded policy asks for approvals and `[approvals] client_id`
/// is unset (SR-64), at startup, after a policy reload and at a load of a tenant.
pub const UNSET_APPROVAL_CLIENT_ID: &str = "a loaded policy carries @obligation(\"approval\") \
     and [approvals] client_id is unset: POST /approvals/{id} accepts ID tokens whose audience \
     is the root agent's own OAuth client, so an agent that can get ID tokens for its user \
     (silent re-authentication, a refresh token with `openid`) can approve its own gated calls \
     (SR-64). Set [approvals] client_id to a client the agent does not control, such as the \
     approval page's own";

/// Default of `[approvals] ttl_seconds`.
pub const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 120;

/// Most `[approvals] decline_blocks_retry_seconds` may be: one day, the same bound as
/// `ttl_seconds`. A decline is a person's answer to one call at one moment; a block longer
/// than a working day outlives the context the person decided in, and keeping a run from
/// asking for longer is what revoking it is for (ADR-0029).
pub const MAX_DECLINE_BLOCK_SECONDS: u64 = 86_400;

fn default_approval_ttl_seconds() -> u64 {
    DEFAULT_APPROVAL_TTL_SECONDS
}

impl Default for ApprovalsSection {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_APPROVAL_TTL_SECONDS,
            client_id: None,
            allow_unset_client_id: false,
            decline_blocks_retry_seconds: 0,
            notify: None,
        }
    }
}

impl ApprovalsSection {
    /// Startup check: `ttl_seconds` in 1..=86400, `decline_blocks_retry_seconds` in
    /// 0..=[`MAX_DECLINE_BLOCK_SECONDS`], `client_id` not empty when set, and
    /// `[approvals.notify]` when set.
    ///
    /// # Errors
    ///
    /// When `ttl_seconds` is outside 1..=86400, `decline_blocks_retry_seconds` is above
    /// [`MAX_DECLINE_BLOCK_SECONDS`], `client_id` is set but empty, or `[approvals.notify]` is
    /// set and does not validate.
    pub fn check(&self) -> anyhow::Result<()> {
        if !(1..=86_400).contains(&self.ttl_seconds) {
            anyhow::bail!(
                "[approvals] ttl_seconds must be between 1 and 86400, got {}",
                self.ttl_seconds
            );
        }
        if self.decline_blocks_retry_seconds > MAX_DECLINE_BLOCK_SECONDS {
            anyhow::bail!(
                "[approvals] decline_blocks_retry_seconds must be between 0 (off) and \
                 {MAX_DECLINE_BLOCK_SECONDS}, got {}",
                self.decline_blocks_retry_seconds
            );
        }
        if self.client_id.as_deref().is_some_and(str::is_empty) {
            anyhow::bail!("[approvals] client_id must not be empty when set");
        }
        if let Some(n) = &self.notify {
            n.validate()?;
        }
        Ok(())
    }

    /// The approval audience check at startup (SR-64). With a loaded policy that asks for
    /// approvals (`asks`) and `client_id` unset, an ID token for the root agent's own OAuth
    /// client approves its calls. Returns whether to log [`UNSET_APPROVAL_CLIENT_ID`]. A policy
    /// reload only warns.
    ///
    /// # Errors
    ///
    /// When `asks` is true, `client_id` is unset, clients reach the server from another host
    /// (`exposure`, what [`Config::clients_exposed`] finds) and `allow_unset_client_id` is not
    /// set.
    pub(crate) fn audience_check(
        &self,
        asks: bool,
        exposure: Option<&Exposure>,
    ) -> anyhow::Result<bool> {
        if !self.client_id_missing(asks) {
            return Ok(false);
        }
        if let Some(exposure) = exposure.filter(|_| !self.allow_unset_client_id) {
            anyhow::bail!(
                "{UNSET_APPROVAL_CLIENT_ID}. {exposure} is not loopback, so the server refuses \
                 to start: set [approvals] client_id, or [approvals] allow_unset_client_id = \
                 true if the agent cannot obtain ID tokens for the user"
            );
        }
        Ok(true)
    }

    /// [`audience_check`](Self::audience_check) for a tenant's `tenant.toml`, at every load of
    /// it: at start, at a tenants reload and at the tenant's own policy reload. The message says
    /// that clients reach the server from another host (`exposed`) and not at which address:
    /// the tenant's admins read it.
    ///
    /// # Errors
    ///
    /// As [`audience_check`](Self::audience_check).
    pub(crate) fn tenant_audience_check(&self, asks: bool, exposed: bool) -> anyhow::Result<bool> {
        if !self.client_id_missing(asks) {
            return Ok(false);
        }
        if exposed && !self.allow_unset_client_id {
            anyhow::bail!(
                "{UNSET_APPROVAL_CLIENT_ID}. The server is reachable from another host, so the \
                 tenant is refused: set [approvals] client_id in its tenant.toml, or [approvals] \
                 allow_unset_client_id = true there if the agent cannot obtain ID tokens for \
                 the user"
            );
        }
        Ok(true)
    }

    /// Whether loaded policies ask for approvals (`asks`) and no `client_id` says whose ID
    /// tokens decide them.
    pub(crate) fn client_id_missing(&self, asks: bool) -> bool {
        asks && self.client_id.is_none()
    }

    /// `ttl_seconds` as a duration.
    pub fn ttl(&self) -> time::Duration {
        time::Duration::seconds(i64::try_from(self.ttl_seconds).unwrap_or(i64::MAX))
    }

    /// `decline_blocks_retry_seconds` as a duration; zero when off.
    pub fn decline_block(&self) -> time::Duration {
        time::Duration::seconds(
            i64::try_from(
                self.decline_blocks_retry_seconds
                    .min(MAX_DECLINE_BLOCK_SECONDS),
            )
            .unwrap_or(0),
        )
    }
}

/// `[leases]`: retention of the lease registry and its side tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasesSection {
    /// How long a lease tree (a chain's root lease and everything delegated from it, with
    /// their recorded subjects, chain bindings and session bindings) is kept after its last
    /// lease ended, in seconds: after every lease in it is revoked or expired. Default 604800
    /// (a week). An expired lease can still be renewed while its token is valid, so keep this
    /// above the longest token lifetime the server issues; a tree pruned too early only makes
    /// a renewal fail as `lease_unknown`. A pruned chain is no longer found by revoke-by-user
    /// or shown in the console's lease tree; the audit log keeps every decision. 0 keeps every
    /// lease (no pruning).
    #[serde(default = "default_retention_seconds")]
    pub retention_seconds: u64,
    /// How long a session binding (revoke by session) is kept after its chain's root lease
    /// expired, in seconds. Default 86400 (a day). A binding of a revoked chain goes at the
    /// next pruning pass whatever this says. An expired lease can still be renewed while its
    /// token is valid, so keep this above the longest token lifetime the server issues. 0
    /// keeps every binding (no pruning).
    #[serde(default = "default_session_retention_seconds")]
    pub session_retention_seconds: u64,
    /// How long the run-limit counters, the charge log and the approvals of a run are kept
    /// once the run's leases are gone from the registry (pruned by `retention_seconds`, or
    /// unknown), in seconds. Default 2592000 (30 days). Nothing is deleted while any lease it
    /// belongs to is still in the registry, whatever its age. A charge goes once its charge
    /// and any refund are older than this, a counter once no charge under its lease is left,
    /// an approval once its creation, decision and expiry are older than this. After that an
    /// operator refund of the decision answers 410 `charge_pruned`; the audit log keeps every
    /// decision, charge and approval record. 0 keeps everything.
    #[serde(default = "default_run_state_retention_seconds")]
    pub run_state_retention_seconds: u64,
    /// How long a per-user window (run limits phase 3, `context.usage.user_window`) and the
    /// charges logged against it are kept after the window ended, in seconds. Default 3024000
    /// (35 days: a month of refunds after the longest window). Counted from the window's end,
    /// never from the leases, so revoking or pruning a run does not reset a window. Values
    /// from 1 to 86399 are refused at start: a retention below a day, the longest window,
    /// would not reset open windows (they are never pruned) but would drop a day's charges
    /// before they could be refunded. After a window is pruned, an operator refund of its
    /// charge answers 410 `charge_pruned` for that part. 0 keeps every window.
    #[serde(default = "default_user_window_retention_seconds")]
    pub user_window_retention_seconds: u64,
    /// Seconds between runs of the lease maintenance task (the session, lease and run-state
    /// passes above). Default 60, at least 1.
    #[serde(default = "default_maintenance_interval_seconds")]
    pub maintenance_interval_seconds: u64,
    /// Rows one pruning pass looks at, each pass one write transaction. Default 1000, between
    /// 1 and 100000. Smaller passes hold the write lock for less time and take more of them.
    #[serde(default = "default_maintenance_batch_rows")]
    pub maintenance_batch_rows: u64,
    /// Most passes of each kind in one run of the maintenance task; what is left waits for
    /// the next run. Default 100, between 1 and 10000.
    #[serde(default = "default_maintenance_max_passes")]
    pub maintenance_max_passes: u64,
    /// `[leases.notify]`: `POST` a signed `lease.revoked` notice to a webhook after each
    /// revocation request that revoked at least one lease, so that an enforcement point
    /// outside the server learns of it without asking. Unset by default. A hint, not
    /// enforcement ([`crate::notify`]).
    #[serde(default)]
    pub notify: Option<LeaseNotifySection>,
}

/// How the lease maintenance task runs: `[leases] maintenance_interval_seconds`,
/// `maintenance_batch_rows` and `maintenance_max_passes`, checked
/// ([`LeasesSection::maintenance`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseMaintenance {
    /// Time between runs.
    pub interval: std::time::Duration,
    /// Rows one pass looks at.
    pub batch_rows: usize,
    /// Most passes of each kind per run.
    pub max_passes: usize,
}

impl Default for LeaseMaintenance {
    fn default() -> Self {
        Self {
            interval: crate::LEASE_MAINTENANCE_PERIOD,
            batch_rows: crate::LEASE_PRUNE_BATCH,
            max_passes: crate::LEASE_PRUNE_MAX_PASSES,
        }
    }
}

/// Largest `[leases] maintenance_batch_rows`.
pub const MAX_MAINTENANCE_BATCH_ROWS: u64 = 100_000;

/// Largest `[leases] maintenance_max_passes`.
pub const MAX_MAINTENANCE_MAX_PASSES: u64 = 10_000;

fn default_maintenance_interval_seconds() -> u64 {
    crate::LEASE_MAINTENANCE_PERIOD.as_secs()
}

fn default_maintenance_batch_rows() -> u64 {
    crate::LEASE_PRUNE_BATCH as u64
}

fn default_maintenance_max_passes() -> u64 {
    crate::LEASE_PRUNE_MAX_PASSES as u64
}

/// Default of `[leases] run_state_retention_seconds`: 30 days, counted from the newest charge,
/// refund or approval event and only once the run's leases are gone (themselves kept a week
/// after the run ended by default). The charge log is what an operator refund
/// (`POST /admin/budgets/refund`) works from and what an incident review reads next to the
/// audit log, and refunds follow billing or incident processes that take weeks rather than
/// days; a month covers a monthly cycle. The rows are small (a charge row is about 200 bytes),
/// so the cost of keeping them a month is far below the audit log's.
pub const DEFAULT_RUN_STATE_RETENTION_SECONDS: u64 = 2_592_000;

fn default_run_state_retention_seconds() -> u64 {
    DEFAULT_RUN_STATE_RETENTION_SECONDS
}

/// Default of `[leases] user_window_retention_seconds`: 35 days after a window ends, enough
/// for a month of refunds after the longest window (a day). A user active every hour on one
/// tool with both kinds kept writes about 50 small rows a day.
pub const DEFAULT_USER_WINDOW_RETENTION_SECONDS: u64 = 3_024_000;

/// The smallest `[leases] user_window_retention_seconds` other than 0: the longest window.
pub const MIN_USER_WINDOW_RETENTION_SECONDS: u64 = 86_400;

fn default_user_window_retention_seconds() -> u64 {
    DEFAULT_USER_WINDOW_RETENTION_SECONDS
}

/// Default of `[leases] session_retention_seconds`.
pub const DEFAULT_SESSION_RETENTION_SECONDS: u64 = 86_400;

/// Default of `[leases] retention_seconds`: a week. Far above any token lifetime the server
/// grants by default (`[issuer] default_ttl_seconds` is 900, and a root token never outlives
/// its IdP credential, normally an hour or a day), so no renewable lease is pruned, and long
/// enough that an operator looking into an incident the following week still finds the
/// chain in the console and by user. A lease row with its subject and binding is a few
/// hundred bytes, so a week of them is small next to the audit log.
pub const DEFAULT_LEASE_RETENTION_SECONDS: u64 = 604_800;

fn default_retention_seconds() -> u64 {
    DEFAULT_LEASE_RETENTION_SECONDS
}

fn default_session_retention_seconds() -> u64 {
    DEFAULT_SESSION_RETENTION_SECONDS
}

impl Default for LeasesSection {
    fn default() -> Self {
        Self {
            retention_seconds: DEFAULT_LEASE_RETENTION_SECONDS,
            session_retention_seconds: DEFAULT_SESSION_RETENTION_SECONDS,
            run_state_retention_seconds: DEFAULT_RUN_STATE_RETENTION_SECONDS,
            user_window_retention_seconds: DEFAULT_USER_WINDOW_RETENTION_SECONDS,
            maintenance_interval_seconds: default_maintenance_interval_seconds(),
            maintenance_batch_rows: default_maintenance_batch_rows(),
            maintenance_max_passes: default_maintenance_max_passes(),
            notify: None,
        }
    }
}

impl LeasesSection {
    /// `session_retention_seconds` as a duration; `None` when pruning is off (0).
    pub fn session_retention(&self) -> Option<time::Duration> {
        seconds_or_off(self.session_retention_seconds)
    }

    /// `retention_seconds` as a duration; `None` when lease pruning is off (0).
    pub fn retention(&self) -> Option<time::Duration> {
        seconds_or_off(self.retention_seconds)
    }

    /// `run_state_retention_seconds` as a duration; `None` when run-state pruning is off (0).
    pub fn run_state_retention(&self) -> Option<time::Duration> {
        seconds_or_off(self.run_state_retention_seconds)
    }

    /// `user_window_retention_seconds` as a duration; `None` when per-user windows are never
    /// pruned (0).
    ///
    /// # Errors
    ///
    /// When it is below [`MIN_USER_WINDOW_RETENTION_SECONDS`] and not 0. Checked at startup.
    pub fn user_window_retention(&self) -> anyhow::Result<Option<time::Duration>> {
        let s = self.user_window_retention_seconds;
        if s != 0 && s < MIN_USER_WINDOW_RETENTION_SECONDS {
            anyhow::bail!(
                "[leases] user_window_retention_seconds = {s} is below a day \
                 ({MIN_USER_WINDOW_RETENTION_SECONDS}), the longest per-user window: use at \
                 least {MIN_USER_WINDOW_RETENTION_SECONDS}, or 0 to keep every window"
            );
        }
        Ok(seconds_or_off(s))
    }

    /// The maintenance settings. Checked at startup whether or not any retention is on.
    ///
    /// # Errors
    ///
    /// When `maintenance_interval_seconds` is 0, or `maintenance_batch_rows` or
    /// `maintenance_max_passes` is outside 1 to its cap (or does not fit a `usize`); the message
    /// names the setting.
    pub fn maintenance(&self) -> anyhow::Result<LeaseMaintenance> {
        if self.maintenance_interval_seconds == 0 {
            anyhow::bail!("[leases] maintenance_interval_seconds must be at least 1");
        }
        for (name, value, max) in [
            (
                "maintenance_batch_rows",
                self.maintenance_batch_rows,
                MAX_MAINTENANCE_BATCH_ROWS,
            ),
            (
                "maintenance_max_passes",
                self.maintenance_max_passes,
                MAX_MAINTENANCE_MAX_PASSES,
            ),
        ] {
            if !(1..=max).contains(&value) {
                anyhow::bail!("[leases] {name} must be between 1 and {max}, not {value}");
            }
        }
        Ok(LeaseMaintenance {
            interval: std::time::Duration::from_secs(self.maintenance_interval_seconds),
            batch_rows: usize::try_from(self.maintenance_batch_rows)?,
            max_passes: usize::try_from(self.maintenance_max_passes)?,
        })
    }
}

/// A retention in seconds as a duration, `None` for 0 (off).
fn seconds_or_off(seconds: u64) -> Option<time::Duration> {
    (seconds > 0).then(|| time::Duration::seconds(i64::try_from(seconds).unwrap_or(i64::MAX)))
}

/// `[admin]`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSection {
    /// Static bearer token for `/admin/*`: the operator `admin`, role `admin`, recorded as
    /// `urn:attenuo:admin` (ADR-0016). With neither this nor [`operators`](Self::operators),
    /// every admin endpoint answers 403.
    ///
    /// When it is reachable from another host ([`Config::check_admin_token`]), the server
    /// refuses to start with no admin credential, or when this is set and shorter than
    /// [`MIN_ADMIN_TOKEN_LEN`] bytes or a known placeholder; otherwise it only warns. Generate
    /// one with `openssl rand -hex 32`, or set [`ADMIN_TOKEN_ENV`].
    #[serde(default)]
    pub token: Option<String>,
    /// Serve the admin API (`/admin/*`) on a listener of its own at this address, and not on
    /// `[server] listen` (S-1). Unset by default: the admin API is then served on the main
    /// listener, which the server accepts only when `[server] listen` and the host of `[server]
    /// public_url`, when it is set, are loopback, or with
    /// [`serve_on_main_listener`](Self::serve_on_main_listener). With `listen` set, the
    /// main listener answers `/admin/*` as it answers any unknown path. The listener has the
    /// same admin bearer, request logging and shutdown as the main one; `/healthz` and
    /// `/readyz` stay on the main listener. Suggested: `127.0.0.1:9102`.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Serve the admin API on `[server] listen` although that address, or the host of `[server]
    /// public_url`, is not loopback. Default `false`: without `listen` and without this, the
    /// server then refuses to start, so that revoke, reload, approve, export and the dev root
    /// mint are not reachable on the port agents use unless an operator said so. Set it only
    /// when something in front of the server keeps `/admin/*` away from agents and the internet
    /// (a reverse proxy that does not forward `/admin/`, or a demo container that binds
    /// `0.0.0.0` behind a loopback-only published port); a warning is logged at startup. Cannot
    /// be combined with `listen`.
    #[serde(default)]
    pub serve_on_main_listener: bool,
    /// `[[admin.operators]]`: named admin credentials with a role (ADR-0016), next to
    /// [`token`](Self::token), which stays the operator `admin` with role `admin`. Read from
    /// the file only (an array of tables cannot be set by an environment override), at
    /// startup and again by `POST /admin/operators/reload`, which re-reads this array alone
    /// and swaps it in without a restart. Checked by [`Config::check_admin_operators`].
    #[serde(default)]
    pub operators: Vec<AdminOperator>,
}

/// One `[[admin.operators]]` entry: a named admin credential (ADR-0016).
///
/// ```toml
/// [[admin.operators]]
/// name = "alice"
/// token_sha256 = "<64 lowercase hex characters>"
/// role = "operator"
/// expires_at = "2026-12-31T23:59:59Z"   # optional
/// ```
///
/// `attenuo admin operator new --name alice --role operator` generates a token and prints
/// the entry. The file holds only the token's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOperator {
    /// Unique, `[a-z0-9_-]{1,64}`, never `admin` (the name of `[admin] token`). Recorded as
    /// the actor of the operator's admin actions (`urn:attenuo:admin:<name>`).
    pub name: String,
    /// SHA-256 of the operator's bearer token, 64 lowercase hex characters.
    pub token_sha256: String,
    /// `viewer`, `operator` or `admin` ([`crate::operators::AdminRole`]).
    pub role: crate::operators::AdminRole,
    /// When the token stops authenticating: an RFC 3339 time with an offset
    /// (`"2026-12-31T23:59:59Z"`, quoted or as a TOML offset date-time). From then on the
    /// token is answered 401 `admin_credential_expired`. Optional: without it the token is
    /// valid until the entry is removed. A time that does not parse refuses the file; an
    /// entry that has already expired is accepted with a warning naming it.
    #[serde(
        default,
        with = "rfc3339_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<time::OffsetDateTime>,
    /// `"platform"`: the operator acts on the platform's routes (ADR-0039 section 4). Only
    /// that value is accepted. With tenancy on every entry must set this or
    /// [`tenant`](Self::tenant), not both; with tenancy off it changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// `"default"`: the operator acts on the default tenant's routes (ADR-0039 section 4).
    /// Only that value is accepted here: the operators of any other tenant are the
    /// `[[operators]]` of its own `tenant.toml`. With tenancy off it changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// `expires_at` of an `[[admin.operators]]` entry: an RFC 3339 time with an offset, written
/// as a string or as a TOML offset date-time; serialized as an RFC 3339 string.
mod rfc3339_option {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;

    pub(super) fn serialize<S: Serializer>(
        v: &Option<OffsetDateTime>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(t) => s.serialize_str(&t.format(&Rfc3339).map_err(serde::ser::Error::custom)?),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        let text = match toml::Value::deserialize(d)? {
            toml::Value::String(s) => s,
            toml::Value::Datetime(dt) => dt.to_string(),
            other => {
                return Err(D::Error::custom(format!(
                    "expires_at must be an RFC 3339 time with an offset (like \
                     \"2026-12-31T23:59:59Z\"), not a {}",
                    other.type_str()
                )))
            }
        };
        OffsetDateTime::parse(&text, &Rfc3339)
            .map(Some)
            .map_err(|_| {
                D::Error::custom(format!(
                    "expires_at `{text}` is not an RFC 3339 time with an offset (like \
                     2026-12-31T23:59:59Z)"
                ))
            })
    }
}

impl AdminSection {
    /// Whether `/admin/*` is mounted on the main listener (`listen` unset).
    pub fn on_main_listener(&self) -> bool {
        self.listen.is_none()
    }

    /// Startup check (S-1): the admin API is served on a main listener that is reached from
    /// another host (`exposure`, what [`Config::admin_api_exposed`] finds) only with
    /// `serve_on_main_listener = true`; `listen` and `serve_on_main_listener` exclude each
    /// other, and `listen` must differ from `server_listen`. Logs the startup warnings.
    ///
    /// # Errors
    ///
    /// When `listen` is unset, there is an `exposure` and `serve_on_main_listener` is not set;
    /// when both `listen` and `serve_on_main_listener` are set; or when `listen` is
    /// `server_listen` (a fixed port, not 0).
    pub(crate) fn check_listen(
        &self,
        server_listen: SocketAddr,
        exposure: Option<&Exposure>,
    ) -> anyhow::Result<()> {
        let exposure = match self.listen {
            Some(listen) => {
                if self.serve_on_main_listener {
                    anyhow::bail!(
                        "[admin] listen = {listen} and [admin] serve_on_main_listener = true \
                         contradict each other: listen moves the admin API off the main \
                         listener. Keep one of the two."
                    );
                }
                if listen == server_listen && listen.port() != 0 {
                    anyhow::bail!(
                        "[admin] listen = {listen} is [server] listen too: give the admin API \
                         a port of its own (for example 127.0.0.1:9102)"
                    );
                }
                if !listen.ip().is_loopback() {
                    tracing::warn!(
                        %listen,
                        "[admin] listener is not on loopback: restrict it with network policy \
                         to the hosts operators use"
                    );
                }
                return Ok(());
            }
            None => exposure,
        };
        match exposure {
            None => Ok(()),
            Some(exposure) if self.serve_on_main_listener => {
                tracing::warn!(
                    listen = %server_listen,
                    "!!! [admin] serve_on_main_listener = true: /admin/* (revoke, reload, \
                     approve, export) is served on [server] listen, and {exposure} is not \
                     loopback. Keep /admin/ away from agents and the internet in front of the \
                     server, or set [admin] listen. !!!"
                );
                Ok(())
            }
            Some(exposure) => anyhow::bail!(
                "{exposure} is not loopback, and the admin API (/admin/*: revoke, reload, \
                 approve, export) would be served on [server] listen, next to the agent-facing \
                 routes. Set [admin] listen to an address of its own (for example \
                 127.0.0.1:9102) and point the CLI's --server, or the SDKs' AdminClient, at it \
                 for admin commands. To keep the admin API on the main listener (only when \
                 something in front of the server keeps /admin/ away from agents), set [admin] \
                 serve_on_main_listener = true."
            ),
        }
    }
}

/// `[dev]`: development-only switches. Everything here defaults to off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevSection {
    /// Mount `POST /admin/root-token`, which mints hop-0 tokens for a user nobody verified.
    /// Default `false`; when `true` the server logs a warning at startup, and refuses to start
    /// when the admin API's listener (`[admin] listen` when set, else the main one, whose
    /// `[server] public_url` counts as well) is reached from another host (S-3), unless
    /// [`allow_root_mint_off_loopback`](Self::allow_root_mint_off_loopback) is also set.
    #[serde(default)]
    pub allow_root_mint: bool,
    /// Demo containers only: accept `allow_root_mint` although the admin API's listener is
    /// reached from another host. Meant for a container that must bind `0.0.0.0` inside its own
    /// network namespace while the host publishes the port on loopback only (the docker-compose
    /// demo). Never set it in a deployment. Default `false`.
    #[serde(default)]
    pub allow_root_mint_off_loopback: bool,
}

impl DevSection {
    /// Startup check (S-3): the dev root mint is refused when the listener the admin API, and
    /// so the route, is mounted on is reached from another host (`exposure`, what
    /// [`Config::admin_api_exposed`] finds), unless `allow_root_mint_off_loopback` is set. Logs
    /// the startup warnings.
    ///
    /// # Errors
    ///
    /// When `allow_root_mint` is set, there is an `exposure` and `allow_root_mint_off_loopback`
    /// is not set.
    pub(crate) fn check(&self, exposure: Option<&Exposure>) -> anyhow::Result<()> {
        if !self.allow_root_mint {
            if self.allow_root_mint_off_loopback {
                tracing::warn!(
                    "[dev] allow_root_mint_off_loopback = true has no effect without \
                     allow_root_mint = true"
                );
            }
            return Ok(());
        }
        if let Some(exposure) = exposure {
            if !self.allow_root_mint_off_loopback {
                anyhow::bail!(
                    "[dev] allow_root_mint = true and {exposure} is not loopback, which says \
                     that another host reaches the admin API's listener. POST \
                     /admin/root-token mints root tokens for users nobody has verified, so it \
                     is refused there. Mint root tokens from an OIDC ID token or ID-JAG instead \
                     ([[idps]]), or, for local development, keep that setting or an [admin] \
                     listen of its own on loopback. (A demo container that binds 0.0.0.0 \
                     behind a loopback-only published port may set [dev] \
                     allow_root_mint_off_loopback = true; never in a deployment.)"
                );
            }
            tracing::warn!(
                "!!! [dev] allow_root_mint_off_loopback = true: the unverified root mint is \
                 served although {exposure} is not loopback. Demo containers only. !!!"
            );
        }
        tracing::warn!(
            "!!! [dev] allow_root_mint = true: POST /admin/root-token mints root tokens for \
             users nobody has verified. Development only; never enable this in a deployment. !!!"
        );
        Ok(())
    }
}

/// `[metrics]`: the Prometheus endpoint, on its own listener so it is never reachable on the
/// proxy port by accident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// Serve `GET /metrics` on `listen`. Default `false`.
    #[serde(default)]
    pub enabled: bool,
    /// Address of the metrics listener. Default `127.0.0.1:9100`. There is no authentication:
    /// keep it on loopback or a private network.
    #[serde(default = "default_metrics_listen")]
    pub listen: SocketAddr,
    /// Allow `listen` to be a non-loopback address. Default `false`: the server refuses to
    /// start with metrics enabled on a public address, because decision counts by reason are
    /// served without authentication. Set it only when the address is a private interface
    /// that network policy protects. A warning is still logged at startup.
    #[serde(default)]
    pub allow_public: bool,
}

impl MetricsSection {
    /// Startup check (SR-38): a metrics listener off loopback needs `allow_public = true`.
    ///
    /// # Errors
    ///
    /// When the listener is enabled, not on loopback, and `allow_public` is not set.
    pub fn check_listen(&self) -> anyhow::Result<()> {
        if !self.enabled || self.listen.ip().is_loopback() {
            return Ok(());
        }
        if !self.allow_public {
            anyhow::bail!(
                "[metrics] listen = {} is not a loopback address and /metrics has no \
                 authentication; bind 127.0.0.1 or set [metrics] allow_public = true",
                self.listen
            );
        }
        tracing::warn!(
            listen = %self.listen,
            "[metrics] listener is not on loopback: /metrics is unauthenticated, restrict it \
             with network policy"
        );
        Ok(())
    }
}

impl Default for MetricsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_metrics_listen(),
            allow_public: false,
        }
    }
}

fn default_metrics_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9100))
}

/// `[admin_ui]`: the admin console, on its own opt-in listener.
///
/// The console is served on a separate port rather than on the main listener so that it never
/// shares an origin with `/mcp/{server}`, where an upstream chooses the response content type
/// (see `docs/design/admin-console.md`). The listener serves the embedded console assets under
/// `/admin/ui/` and the admin API under `/admin/*` behind the same `[admin] token`; see
/// [`crate::admin_ui`]. An absent section means no console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminUiSection {
    /// Bind the console listener. Default `false`: no console, nothing extra is listening.
    #[serde(default)]
    pub enabled: bool,
    /// Address of the console listener. Default `127.0.0.1:9101`, so the console is reached
    /// from the host itself or through an SSH tunnel.
    #[serde(default = "default_admin_ui_listen")]
    pub listen: SocketAddr,
    /// Allow `listen` to be a non-loopback address. Default `false`: the server refuses to start
    /// with the console enabled on a public address, because the console exposes the admin API
    /// to a browser. When set, a warning is logged at startup and `[admin] token` must pass the
    /// same strength check as for a public `[server] listen`.
    #[serde(default)]
    pub allow_public: bool,
    /// Mount the routes that change state (`POST /admin/leases/{id}/revoke`,
    /// `POST /admin/policies/reload`, `POST /admin/approvals/{id}` and
    /// `POST /admin/budgets/refund`) on the console listener. Default `false`, so read-only is
    /// enforced by the server and not only by the page: those paths answer 404 there. The admin
    /// API's own listener (`[admin] listen`, else the main listener) keeps every admin route
    /// whatever this says.
    #[serde(default)]
    pub allow_write: bool,
    /// `[admin_ui.tls]`: serve the console listener over TLS with this certificate and key.
    /// Unset by default: the console speaks plain HTTP. The keys and their checks are those of
    /// `[server.tls]`, and `POST /admin/tls/reload` reads the files again. The console asks
    /// for no client certificate: `client_certificates = "optional"` is refused at start.
    #[serde(default)]
    pub tls: Option<ServerTlsSection>,
    /// `[admin_ui.oidc]`: console sign-in through an OpenID Connect provider (ADR-0039
    /// section 9), experimental: the server logs a warning at start when it is set.
    /// Never serialized when absent, so the section digests of a config without it are as
    /// before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<ConsoleOidcSection>,
    /// `[admin_ui.scim]`: the identity provider ends console access (ADR-0045), experimental:
    /// the server logs a warning at start when it is set. Never serialized when absent, so the
    /// section digests of a config without it are as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim: Option<ConsoleScimSection>,
}

impl AdminUiSection {
    /// Startup check of `[admin_ui.tls]`: the console asks for no client certificate, so
    /// `client_certificates = "optional"` is refused rather than ignored. A section set while
    /// the console is off gets a warning: its files are not read then.
    ///
    /// # Errors
    ///
    /// When `client_certificates = "optional"`.
    pub fn check_tls(&self) -> anyhow::Result<()> {
        let Some(tls) = &self.tls else {
            return Ok(());
        };
        if tls.client_certificates != ClientCertificates::Off {
            anyhow::bail!(
                "[admin_ui.tls] client_certificates = \"optional\" is not supported: the console \
                 listener asks for no client certificate (operators log in with an admin \
                 bearer). Remove the key"
            );
        }
        if !self.enabled {
            tracing::warn!(
                "[admin_ui.tls] is set but [admin_ui] enabled is false: there is no console \
                 listener, and its files are not read"
            );
        }
        Ok(())
    }

    /// Startup check, as for `[metrics]` (SR-38): a console listener off loopback needs
    /// `allow_public = true`, and gets a warning when it has it.
    ///
    /// # Errors
    ///
    /// When the console is enabled, not on loopback, and `allow_public` is not set.
    pub fn check_listen(&self) -> anyhow::Result<()> {
        if !self.enabled || self.listen.ip().is_loopback() {
            return Ok(());
        }
        if !self.allow_public {
            anyhow::bail!(
                "[admin_ui] listen = {} is not a loopback address and the console exposes the \
                 admin API to browsers; bind 127.0.0.1 (and use an SSH tunnel) or set \
                 [admin_ui] allow_public = true",
                self.listen
            );
        }
        tracing::warn!(
            listen = %self.listen,
            "[admin_ui] console listener is not on loopback: restrict it with network policy"
        );
        Ok(())
    }
}

impl Default for AdminUiSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_admin_ui_listen(),
            allow_public: false,
            allow_write: false,
            tls: None,
            oidc: None,
            scim: None,
        }
    }
}

fn default_admin_ui_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9101))
}

/// `[oauth_discovery]`: OAuth discovery documents for MCP clients
/// ([ADR-0031](../../docs/decisions/0031-mcp-oauth-discovery.md), [`crate::discovery`]).
///
/// When it is on, the server serves the OAuth 2.0 Protected Resource Metadata (RFC 9728) of
/// each `/mcp/{server}` and of the server's own base URL, the Authorization Server Metadata
/// (RFC 8414) of its token endpoint, and names the metadata URL in the `WWW-Authenticate`
/// challenges of the proxy's `401` answers. Every URL comes from `[server] public_url`,
/// never from a request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthDiscoverySection {
    /// `"auto"` (default): on when [`crate::discovery`] can build the documents (`[server]
    /// public_url` set, with no path, and `[issuer] issuer` equal to it), off otherwise, with
    /// a log line at startup that says why. `"on"`: the same, but the server refuses to start
    /// when they cannot be built. `"off"`: nothing is served and no challenge changes.
    #[serde(default)]
    pub mode: OAuthDiscoveryMode,
    /// RFC 9728 `resource_name`: a name for people, the same in every Protected Resource
    /// Metadata document. 1 to 200 characters, no control characters. Unset: left out.
    #[serde(default)]
    pub resource_name: Option<String>,
    /// RFC 9728 `resource_documentation`: an `http://` or `https://` URL of a page for people
    /// who use the MCP servers, the same in every document. Unset: left out.
    #[serde(default)]
    pub resource_documentation: Option<String>,
}

/// `[oauth_discovery] mode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthDiscoveryMode {
    /// On when the documents can be built, off otherwise (logged at startup).
    #[default]
    Auto,
    /// On; the server refuses to start when the documents cannot be built.
    On,
    /// Off.
    Off,
}

/// `[proxy]`: the MCP proxy mounted at `/mcp/{server}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySection {
    /// How often, in seconds, a long-lived response stream (the `GET` listen stream, or a
    /// `POST` answered over SSE) is re-checked against lease state and token expiry; it is
    /// ended at the first failed check (SR-28). Default 2, at least 1.
    #[serde(default = "default_stream_recheck_seconds")]
    pub stream_recheck_seconds: u64,
    /// Deny a `tools/call` (reason `tool_not_listed`, audited) whose exact name is neither in
    /// the upstream's `tools/list` results seen so far nor in `[policy.catalog]`, so an upstream
    /// that resolves names case-insensitively cannot run `delete_repo` for `Delete_Repo`
    /// (SR-25). Default `true`.
    #[serde(default = "default_true")]
    pub require_listed_tools: bool,
    /// Largest upstream body the proxy buffers (a JSON response it filters, one SSE event);
    /// larger gets `502` or ends the stream (SR-36). Default 16 MiB.
    #[serde(default = "default_max_upstream_body_bytes")]
    pub max_upstream_body_bytes: usize,
    /// Largest client request body; larger gets `413` (SR-36). Default 4 MiB.
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    /// Idle lifetime of an `Mcp-Session-Id` binding, in seconds. Default 3600.
    #[serde(default = "default_session_ttl_seconds")]
    pub session_ttl_seconds: u64,
    /// Most live session bindings. When all are live, a new session gets `503`
    /// `session_registry_full`; live bindings are never evicted (SR-36). Default 100000.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// Most live session bindings one principal (root lease) holds at each upstream. One more
    /// there gets `429` `too_many_sessions`, other principals and upstreams are unaffected,
    /// and the upstream session is deleted (SR-49). Default 64.
    #[serde(default = "default_max_sessions_per_principal")]
    pub max_sessions_per_principal: usize,
    /// Most streams open at once (a `GET` listen stream, or a `POST` answered over SSE), the
    /// calls in progress counted too, since the answer of each may be one. One more gets `503`
    /// `overloaded`, before anything is decided or sent. With tenancy on, the whole for every
    /// tenant together. Default 4096. Listen streams get at most three quarters.
    #[serde(default = "default_max_streams")]
    pub max_streams: usize,
    /// Most of them of one principal (root lease). One more gets `429` `too_many_streams`.
    /// Listen streams get at most three quarters. Default 128.
    #[serde(default = "default_max_streams_per_principal")]
    pub max_streams_per_principal: usize,
    /// How long, in seconds, after an audit record of a repeated condition further
    /// occurrences of the same delegation chain, tool name and reason are counted (metric
    /// `audit_records_suppressed_total`, proxy log) instead of recorded. One knob for both
    /// bounded kinds, the `stream.end` records of `GET` listen streams and the lease refusals
    /// of undecided requests (`initialize`, the list methods, notifications, `GET`,
    /// `DELETE`): nobody has asked for them to differ, and two knobs would ask the operator a
    /// question with no good answer. Tool-call decisions are never bounded. Default 60,
    /// between 1 and 3600.
    #[serde(default = "default_record_window_seconds")]
    pub record_window_seconds: u64,
    /// Most (chain, tool, reason) windows each bounded kind keeps open at once. A table full
    /// of open windows records rather than suppresses, so a smaller figure only means more
    /// records under a flood of distinct chains. Default 10000, between 100 and 1000000.
    #[serde(default = "default_record_window_max_keys")]
    pub record_window_max_keys: u64,
    /// How `tools/list` answers are filtered (ADR-0011): `"capabilities"` (the default) keeps
    /// every tool some capability of the chain could permit; `"policy"` also hides a tool when
    /// the Cedar policy (approval obligations lifted) denies every possible call to it for the
    /// chain, or when the catalog lacks it under `unknown_tools = "deny"`. Advisory only: a
    /// hidden tool that is called is decided and audited as usual.
    #[serde(default)]
    pub list_filter: attenuo_proxy::ListFilterMode,
    /// How long, in seconds, the proxy waits for a TCP (and TLS) connection to an upstream.
    /// A connection not made in time answers `502` `upstream_unreachable`: nothing was sent,
    /// so a retry is safe. Default 5, between 1 and 300.
    #[serde(default = "default_upstream_connect_timeout_seconds")]
    pub upstream_connect_timeout_seconds: u64,
    /// How long, in seconds, the proxy waits for an upstream's response headers, and for the
    /// rest of a body it buffers (a JSON answer it filters or labels), counted from sending
    /// the request. Past it the proxy answers `504` `upstream_timeout`: the upstream may have
    /// acted on the request. A streamed body (SSE, the `GET` listen stream, a body relayed as
    /// it arrives) is not cut once its headers are in; `stream_recheck_seconds` governs those.
    /// Default 30, between 1 and 3600. Raise it for tools that answer in JSON after running
    /// for longer.
    #[serde(default = "default_upstream_response_timeout_seconds")]
    pub upstream_response_timeout_seconds: u64,
}

/// Largest `[proxy] upstream_connect_timeout_seconds`.
pub const MAX_UPSTREAM_CONNECT_TIMEOUT_SECONDS: u64 = 300;

/// Largest `[proxy] upstream_response_timeout_seconds`: an hour.
pub const MAX_UPSTREAM_RESPONSE_TIMEOUT_SECONDS: u64 = 3_600;

fn default_upstream_connect_timeout_seconds() -> u64 {
    attenuo_proxy::config::DEFAULT_UPSTREAM_CONNECT_TIMEOUT.as_secs()
}

fn default_upstream_response_timeout_seconds() -> u64 {
    attenuo_proxy::config::DEFAULT_UPSTREAM_RESPONSE_TIMEOUT.as_secs()
}

/// Largest `[proxy] record_window_seconds`: an hour.
pub const MAX_RECORD_WINDOW_SECONDS: u64 = 3_600;

/// Smallest `[proxy] record_window_max_keys`.
pub const MIN_RECORD_WINDOW_MAX_KEYS: u64 = 100;

/// Largest `[proxy] record_window_max_keys`.
pub const MAX_RECORD_WINDOW_MAX_KEYS: u64 = 1_000_000;

fn default_record_window_seconds() -> u64 {
    attenuo_proxy::records::DEFAULT_RECORD_WINDOW.as_secs()
}

fn default_record_window_max_keys() -> u64 {
    attenuo_proxy::records::DEFAULT_RECORD_WINDOW_MAX_KEYS as u64
}

impl Default for ProxySection {
    fn default() -> Self {
        Self {
            stream_recheck_seconds: default_stream_recheck_seconds(),
            require_listed_tools: true,
            max_upstream_body_bytes: default_max_upstream_body_bytes(),
            max_request_body_bytes: default_max_request_body_bytes(),
            session_ttl_seconds: default_session_ttl_seconds(),
            max_sessions: default_max_sessions(),
            max_sessions_per_principal: default_max_sessions_per_principal(),
            max_streams: default_max_streams(),
            max_streams_per_principal: default_max_streams_per_principal(),
            record_window_seconds: default_record_window_seconds(),
            record_window_max_keys: default_record_window_max_keys(),
            list_filter: attenuo_proxy::ListFilterMode::Capabilities,
            upstream_connect_timeout_seconds: default_upstream_connect_timeout_seconds(),
            upstream_response_timeout_seconds: default_upstream_response_timeout_seconds(),
        }
    }
}

fn default_max_upstream_body_bytes() -> usize {
    attenuo_proxy::config::DEFAULT_MAX_UPSTREAM_BODY_BYTES
}

fn default_max_request_body_bytes() -> usize {
    attenuo_proxy::config::DEFAULT_MAX_REQUEST_BODY_BYTES
}

fn default_session_ttl_seconds() -> u64 {
    attenuo_proxy::session::DEFAULT_SESSION_TTL.as_secs()
}

fn default_max_sessions() -> usize {
    attenuo_proxy::session::DEFAULT_MAX_SESSIONS
}

fn default_max_sessions_per_principal() -> usize {
    attenuo_proxy::session::DEFAULT_MAX_SESSIONS_PER_PRINCIPAL
}

fn default_max_streams() -> usize {
    attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS
}

fn default_max_streams_per_principal() -> usize {
    attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL
}

fn default_stream_recheck_seconds() -> u64 {
    attenuo_proxy::config::DEFAULT_STREAM_RECHECK.as_secs()
}

impl ProxySection {
    /// The re-check interval.
    ///
    /// # Errors
    ///
    /// When `stream_recheck_seconds` is 0.
    pub fn stream_recheck(&self) -> anyhow::Result<std::time::Duration> {
        if self.stream_recheck_seconds == 0 {
            anyhow::bail!("[proxy] stream_recheck_seconds must be at least 1");
        }
        Ok(std::time::Duration::from_secs(self.stream_recheck_seconds))
    }

    /// Reject limits of zero, which would refuse every request, body or session.
    ///
    /// # Errors
    ///
    /// When `max_upstream_body_bytes`, `max_request_body_bytes`, `session_ttl_seconds`,
    /// `max_sessions`, `max_sessions_per_principal`, `max_streams` or
    /// `max_streams_per_principal` is 0; the message names the first.
    pub fn check_limits(&self) -> anyhow::Result<()> {
        for (name, value) in [
            (
                "max_upstream_body_bytes",
                self.max_upstream_body_bytes as u64,
            ),
            ("max_request_body_bytes", self.max_request_body_bytes as u64),
            ("session_ttl_seconds", self.session_ttl_seconds),
            ("max_sessions", self.max_sessions as u64),
            (
                "max_sessions_per_principal",
                self.max_sessions_per_principal as u64,
            ),
            ("max_streams", self.max_streams as u64),
            (
                "max_streams_per_principal",
                self.max_streams_per_principal as u64,
            ),
        ] {
            if value == 0 {
                anyhow::bail!("[proxy] {name} must be at least 1");
            }
        }
        Ok(())
    }

    /// The record window and its capacity (`record_window_seconds`, `record_window_max_keys`).
    /// Checked at startup.
    ///
    /// # Errors
    ///
    /// When `record_window_seconds` is outside 1 to `MAX_RECORD_WINDOW_SECONDS` or
    /// `record_window_max_keys` is outside `MIN_RECORD_WINDOW_MAX_KEYS` to
    /// `MAX_RECORD_WINDOW_MAX_KEYS` (or does not fit a `usize`); the message names the first.
    pub fn record_window(&self) -> anyhow::Result<(std::time::Duration, usize)> {
        for (name, value, min, max) in [
            (
                "record_window_seconds",
                self.record_window_seconds,
                1,
                MAX_RECORD_WINDOW_SECONDS,
            ),
            (
                "record_window_max_keys",
                self.record_window_max_keys,
                MIN_RECORD_WINDOW_MAX_KEYS,
                MAX_RECORD_WINDOW_MAX_KEYS,
            ),
        ] {
            if !(min..=max).contains(&value) {
                anyhow::bail!("[proxy] {name} must be between {min} and {max}, not {value}");
            }
        }
        Ok((
            std::time::Duration::from_secs(self.record_window_seconds),
            usize::try_from(self.record_window_max_keys)?,
        ))
    }

    /// The upstream deadlines: (`upstream_connect_timeout_seconds`,
    /// `upstream_response_timeout_seconds`). Checked at startup.
    ///
    /// # Errors
    ///
    /// When `upstream_connect_timeout_seconds` is outside 1 to
    /// `MAX_UPSTREAM_CONNECT_TIMEOUT_SECONDS` or `upstream_response_timeout_seconds` outside 1
    /// to `MAX_UPSTREAM_RESPONSE_TIMEOUT_SECONDS`; the message names the first.
    pub fn upstream_timeouts(&self) -> anyhow::Result<(std::time::Duration, std::time::Duration)> {
        for (name, value, max) in [
            (
                "upstream_connect_timeout_seconds",
                self.upstream_connect_timeout_seconds,
                MAX_UPSTREAM_CONNECT_TIMEOUT_SECONDS,
            ),
            (
                "upstream_response_timeout_seconds",
                self.upstream_response_timeout_seconds,
                MAX_UPSTREAM_RESPONSE_TIMEOUT_SECONDS,
            ),
        ] {
            if !(1..=max).contains(&value) {
                anyhow::bail!("[proxy] {name} must be between 1 and {max}, not {value}");
            }
        }
        Ok((
            std::time::Duration::from_secs(self.upstream_connect_timeout_seconds),
            std::time::Duration::from_secs(self.upstream_response_timeout_seconds),
        ))
    }

    /// Apply this section to a proxy configuration.
    pub fn apply(&self, config: attenuo_proxy::ProxyConfig) -> attenuo_proxy::ProxyConfig {
        let (window, max_keys) = self.record_window().unwrap_or((
            attenuo_proxy::records::DEFAULT_RECORD_WINDOW,
            attenuo_proxy::records::DEFAULT_RECORD_WINDOW_MAX_KEYS,
        ));
        let (connect, response) = self.upstream_timeouts().unwrap_or((
            attenuo_proxy::config::DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
            attenuo_proxy::config::DEFAULT_UPSTREAM_RESPONSE_TIMEOUT,
        ));
        config
            .with_stream_recheck(
                self.stream_recheck()
                    .unwrap_or(attenuo_proxy::config::DEFAULT_STREAM_RECHECK),
            )
            .with_require_listed_tools(self.require_listed_tools)
            .with_max_upstream_body_bytes(self.max_upstream_body_bytes)
            .with_max_request_body_bytes(self.max_request_body_bytes)
            .with_sessions(
                std::time::Duration::from_secs(self.session_ttl_seconds),
                self.max_sessions,
            )
            .with_max_sessions_per_principal(self.max_sessions_per_principal)
            .with_max_streams(self.max_streams, self.max_streams_per_principal)
            .with_record_window(window, max_keys)
            .with_list_filter(self.list_filter)
            .with_upstream_timeouts(connect, response)
    }
}

/// `[limits]`: basic protection of one server process against too much work at once
/// (audit finding S-4). Every figure is per process: with one replica, per server.
///
/// - `max_in_flight` caps the requests of the main listener being handled at once; one more
///   is answered `503` with `Retry-After` at once instead of queueing. `/healthz` and `/readyz`
///   are never refused by it, and the `[metrics]`, `[admin] listen` and `[admin_ui]` listeners
///   are not counted. A request counts until its answer starts and the work it handed to the
///   blocking pool has ended, and a fetch of keys, of a SPIFFE bundle or of a user's token
///   that it started: a streamed MCP answer (SSE, the `GET` listen stream) stops counting
///   once its headers are sent.
/// - `max_body_values` bounds the JSON values of one request body on every listener but the
///   identity provider's, before it is parsed (`413`), and with them what all long bodies hold
///   together (`503`, `crate::body_rooms`), of which there is `long_body_rooms` times as much.
/// - `header_read_timeout_seconds` bounds the wait for a request's headers on every listener,
///   the idle time of a kept-alive connection included; past it the connection is closed.
/// - `request_body_timeout_seconds` bounds the read of a request body, from the moment its
///   headers are in; past it the answer is `408` (`400` with the JSON-RPC shape on `/mcp`). A long
///   body on the identity provider's listener that waits for room has this time from then on.
/// - `request_timeout_seconds` bounds the time to an answer of every route of the main
///   listener except `/mcp/{server}` (bounded by the `[proxy]` upstream deadlines, and whose
///   streams must stay open) and `/admin/*` (an audit verify or export of a large log may take
///   longer); past it the answer is `503` with `Retry-After`.
/// - `token_requests_per_minute`, `token_unauthenticated_requests_per_minute`,
///   `admin_failed_auth_per_minute`, `mcp_requests_per_minute` and
///   `authzen_search_requests_per_minute` are per-caller fixed-window rate limits, and
///   `tenant_reloads_per_minute` one per tenant: `POST
///   /token` per authenticated agent, `POST /token` requests that authenticated no agent per
///   peer address (default 1200), failed admin sign-ins per peer address (default 60),
///   `/mcp/{server}` per run (the chain's root lease), and `POST /access/v1/search/action` per
///   run, in a table of its own; and `POST /t/{tenant}/admin/keys/reload` and `POST
///   /t/{tenant}/admin/policies/reload`, each per tenant (default 10). The others are off (0) by default. Over the limit the answer is `429` with
///   `Retry-After`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Most requests the main listener handles at once; one more gets `503` `overloaded`.
    /// 0 turns the cap off. Default 1024, at most 1000000.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: u64,
    /// Most JSON values, the keys of objects included, in one request body; more gets `413`
    /// `request_too_large` before the body is parsed. The room that all long bodies share, and
    /// with it the memory of the server, is a multiple of it
    /// (`crate::body_rooms`). Default 100000, between 1000 and 1000000.
    #[serde(default = "default_max_body_values")]
    pub max_body_values: u64,
    /// How many times the places of `crate::body_rooms` the long bodies have: in the whole
    /// server, for all tenants together and, those of medium size, for one tenant. The memory
    /// they take together grows with it. Default 1, between 1 and 64.
    #[serde(default = "default_long_body_rooms")]
    pub long_body_rooms: u64,
    /// With `[tenancy]` on: how many pieces of policy work run at once (evaluations of the
    /// policy, and the digests and fingerprints of results), and one more for each tenant that
    /// has none running. When all turns are taken the next one goes round the tenants that
    /// wait, one each. Unset (the default): twice the cores the process may use, at least 4. Between 1 and 4096. Without tenancy
    /// it has no effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decisions_at_once: Option<u64>,
    /// With `[tenancy]` on: how long, in seconds, a call waits for its turn and for the calls of
    /// its run before it, both together. Past it the call is denied with the reason
    /// `decision_wait_exceeded`. Default 10, between 1 and 60.
    #[serde(default = "default_decision_wait_seconds")]
    pub decision_wait_seconds: u64,
    /// How long, in seconds, a connection may take to send a request's headers, or stay idle
    /// between requests. Default 30, between 1 and 300.
    #[serde(default = "default_header_read_timeout_seconds")]
    pub header_read_timeout_seconds: u64,
    /// How long, in seconds, a request body may take to arrive once the headers are in.
    /// Default 30, between 1 and 3600.
    #[serde(default = "default_request_body_timeout_seconds")]
    pub request_body_timeout_seconds: u64,
    /// How long, in seconds, a route other than the proxy (`/mcp/{server}`, a tenant's
    /// `/t/{tenant}/mcp/{server}`) and `/admin/*` may take to
    /// answer. Default 60, between 1 and 3600.
    #[serde(default = "default_request_timeout_seconds")]
    pub request_timeout_seconds: u64,
    /// `POST /token` requests per minute per authenticated agent (client credentials or actor
    /// token). 0 (the default) turns it off; at most 1000000.
    #[serde(default)]
    pub token_requests_per_minute: u64,
    /// `POST /token` requests per minute per peer address (IPv6 by /64) that authenticated no
    /// agent: refused before authentication, failed it, or (with `[token] require_actor_auth =
    /// false`) sent no credentials. Once a peer has used them up, every `POST /token` from it
    /// is refused until the minute ends. 0 turns it off. Default 1200, at most 1000000.
    #[serde(default = "default_token_unauthenticated_requests_per_minute")]
    pub token_unauthenticated_requests_per_minute: u64,
    /// Failed admin sign-ins per minute per peer address (IPv6 by /64): a bearer token on an
    /// admin route (the admin API, `[admin] listen`, the console) that is no admin credential
    /// there, or an expired operator's. A request with no bearer is not counted, and neither is
    /// a request that signs in. Once a peer has used them up, every admin request from it is
    /// refused (`429` `admin_auth_rate_limited`) until the minute ends, a right token
    /// included. 0 turns it off. Default 60, at most 1000000.
    #[serde(default = "default_admin_failed_auth_per_minute")]
    pub admin_failed_auth_per_minute: u64,
    /// Requests per minute to `/mcp/{server}` per run (the delegation chain's root lease),
    /// counted once the token and its DPoP proof have verified. 0 (the default) turns it off;
    /// at most 1000000.
    #[serde(default)]
    pub mcp_requests_per_minute: u64,
    /// AuthZEN action searches (`POST /access/v1/search/action`) per minute per run (the
    /// chain's root lease, from the bearer token or a PEP's issued unsigned chain), counted
    /// once the caller has authenticated and before any candidate is evaluated. Its own table:
    /// searches do not use up `mcp_requests_per_minute`, nor the reverse. Evaluations are not
    /// counted (they are audited). 0 (the default) turns it off; at most 1000000.
    #[serde(default)]
    pub authzen_search_requests_per_minute: u64,
    /// Reloads per minute that the admins of each tenant other than the default may ask for
    /// (`POST /t/{tenant}/admin/keys/reload` and `POST /t/{tenant}/admin/policies/reload`, on
    /// the admin API and on the console): this many of each of the two, counted once the caller
    /// is let in as an admin of the tenant and before the reload waits for a lock or reads a
    /// file. The reloads of the default tenant and of the platform, the tenants reload among
    /// them, are not counted. 0 turns it off. Default 10, at most 1000000.
    #[serde(default = "default_tenant_reloads_per_minute")]
    pub tenant_reloads_per_minute: u64,
    /// Requests and notifications an upstream sends on its own, and errors it sends with a null
    /// or missing id or in answer to a request that got no decision, that the proxy records per
    /// minute, per run (the chain's root lease) and upstream (output labelling). Past it, the
    /// rest of the minute's messages are withheld: not relayed and not recorded, counted in
    /// `proxy_upstream_messages_withheld_total`, with one `deny` record of reason
    /// `upstream_messages_withheld` per run, upstream and minute. A method the catalog trusts
    /// on that upstream is not counted. Each server counts on its own. 0 turns it off. Default
    /// 600, at most 1000000.
    #[serde(default = "default_upstream_messages_per_minute")]
    pub upstream_messages_per_minute: u64,
    /// Most callers each rate limit tracks at once. Callers whose minute has ended are dropped
    /// first; when every tracked caller is inside its minute, a new caller is refused (`429`)
    /// until one ends. Default 10000, between 100 and 1000000.
    #[serde(default = "default_rate_limit_max_keys")]
    pub rate_limit_max_keys: u64,
}

/// Default `[limits] max_in_flight`.
pub const DEFAULT_MAX_IN_FLIGHT: u64 = 1_024;
/// Default `[limits] max_body_values`: a table of 5,000 rows and 9 named columns fits.
pub const DEFAULT_MAX_BODY_VALUES: u64 =
    attenuo_proxy::request_body::DEFAULT_MAX_BODY_VALUES as u64;
/// Smallest `[limits] max_body_values`.
pub const MIN_BODY_VALUES: u64 = 1_000;
/// Default `[limits] long_body_rooms`.
pub const DEFAULT_LONG_BODY_ROOMS: u64 = 1;
/// Largest `[limits] long_body_rooms`.
pub const MAX_LONG_BODY_ROOMS: u64 = 64;
/// Default `[limits] decision_wait_seconds`.
pub const DEFAULT_DECISION_WAIT_SECONDS: u64 = 10;
/// Default `[limits] header_read_timeout_seconds` (hyper's own default).
pub const DEFAULT_HEADER_READ_TIMEOUT_SECONDS: u64 = 30;
/// Default `[limits] request_body_timeout_seconds`.
pub const DEFAULT_REQUEST_BODY_TIMEOUT_SECONDS: u64 = 30;
/// Default `[limits] request_timeout_seconds`.
pub const DEFAULT_REQUEST_TIMEOUT_SECONDS: u64 = 60;
/// Default `[limits] rate_limit_max_keys`.
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: u64 = 10_000;
/// Default `[limits] upstream_messages_per_minute`: ten a second, more than an honest upstream
/// sends to one run (progress and log notifications included), and a bound on what one stream
/// can make the log write.
pub const DEFAULT_UPSTREAM_MESSAGES_PER_MINUTE: u64 = 600;
/// Default `[limits] token_unauthenticated_requests_per_minute`: twenty a second from one
/// address. Only requests that authenticate no agent count, so an honest cluster behind one
/// NAT, load balancer or reverse proxy, where every agent has the same peer address, uses
/// none of it while its agents sign in; a few misconfigured agents retrying, even every
/// second, stay far below it. A flood of wrong credentials from one address is held to it.
pub const DEFAULT_TOKEN_UNAUTHENTICATED_REQUESTS_PER_MINUTE: u64 = 1_200;
/// Default `[limits] admin_failed_auth_per_minute`: one a second from one address, far more
/// than people and scripts with a mistyped or stale token make, and a bound on guessing.
pub const DEFAULT_ADMIN_FAILED_AUTH_PER_MINUTE: u64 = 60;
/// Default `[limits] tenant_reloads_per_minute`: a rotation is two or three keys reloads (add
/// the new key, sign with it, drop the old one), each may first be refused and sent again with
/// a flag, and a minute is the longest a tenant that used them up waits for the next.
pub const DEFAULT_TENANT_RELOADS_PER_MINUTE: u64 = 10;
/// Largest `[limits] max_in_flight` and largest per-minute rate.
pub const MAX_LIMITS_COUNT: u64 = 1_000_000;

fn default_max_in_flight() -> u64 {
    DEFAULT_MAX_IN_FLIGHT
}

fn default_max_body_values() -> u64 {
    DEFAULT_MAX_BODY_VALUES
}

fn default_long_body_rooms() -> u64 {
    DEFAULT_LONG_BODY_ROOMS
}

fn default_decision_wait_seconds() -> u64 {
    DEFAULT_DECISION_WAIT_SECONDS
}

fn default_header_read_timeout_seconds() -> u64 {
    DEFAULT_HEADER_READ_TIMEOUT_SECONDS
}

fn default_request_body_timeout_seconds() -> u64 {
    DEFAULT_REQUEST_BODY_TIMEOUT_SECONDS
}

fn default_request_timeout_seconds() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECONDS
}

fn default_rate_limit_max_keys() -> u64 {
    DEFAULT_RATE_LIMIT_MAX_KEYS
}

fn default_upstream_messages_per_minute() -> u64 {
    DEFAULT_UPSTREAM_MESSAGES_PER_MINUTE
}

fn default_token_unauthenticated_requests_per_minute() -> u64 {
    DEFAULT_TOKEN_UNAUTHENTICATED_REQUESTS_PER_MINUTE
}

fn default_tenant_reloads_per_minute() -> u64 {
    DEFAULT_TENANT_RELOADS_PER_MINUTE
}

fn default_admin_failed_auth_per_minute() -> u64 {
    DEFAULT_ADMIN_FAILED_AUTH_PER_MINUTE
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_body_values: DEFAULT_MAX_BODY_VALUES,
            long_body_rooms: DEFAULT_LONG_BODY_ROOMS,
            max_decisions_at_once: None,
            decision_wait_seconds: DEFAULT_DECISION_WAIT_SECONDS,
            header_read_timeout_seconds: DEFAULT_HEADER_READ_TIMEOUT_SECONDS,
            request_body_timeout_seconds: DEFAULT_REQUEST_BODY_TIMEOUT_SECONDS,
            request_timeout_seconds: DEFAULT_REQUEST_TIMEOUT_SECONDS,
            token_requests_per_minute: 0,
            token_unauthenticated_requests_per_minute:
                DEFAULT_TOKEN_UNAUTHENTICATED_REQUESTS_PER_MINUTE,
            admin_failed_auth_per_minute: DEFAULT_ADMIN_FAILED_AUTH_PER_MINUTE,
            mcp_requests_per_minute: 0,
            authzen_search_requests_per_minute: 0,
            tenant_reloads_per_minute: DEFAULT_TENANT_RELOADS_PER_MINUTE,
            upstream_messages_per_minute: DEFAULT_UPSTREAM_MESSAGES_PER_MINUTE,
            rate_limit_max_keys: DEFAULT_RATE_LIMIT_MAX_KEYS,
        }
    }
}

impl LimitsSection {
    /// The line of turns for policy work with tenancy on (`max_decisions_at_once`).
    pub(crate) fn turns(&self) -> std::sync::Arc<crate::authz::turns::Turns> {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let places = self.max_decisions_at_once.map_or((2 * cores).max(4), |n| {
            usize::try_from(n).unwrap_or(usize::MAX)
        });
        let wait = std::time::Duration::from_secs(self.decision_wait_seconds);
        crate::authz::turns::Turns::new(places, wait)
    }

    /// Check every key's range. Called at startup.
    ///
    /// # Errors
    ///
    /// When a timeout is outside its range (`header_read_timeout_seconds` 1 to 300,
    /// `decision_wait_seconds` 1 to 60, the other two 1 to 3600), `max_decisions_at_once` is
    /// outside 1 to 4096, `max_in_flight` or a rate is over 1000000, `rate_limit_max_keys` is
    /// outside 100 to 1000000, `max_body_values` is outside 1000 to 1000000, or
    /// `long_body_rooms` outside 1 to 64; the message names the first.
    pub fn check(&self) -> anyhow::Result<()> {
        for (name, value, min, max) in [
            ("max_in_flight", self.max_in_flight, 0, MAX_LIMITS_COUNT),
            (
                "max_body_values",
                self.max_body_values,
                MIN_BODY_VALUES,
                MAX_LIMITS_COUNT,
            ),
            (
                "long_body_rooms",
                self.long_body_rooms,
                1,
                MAX_LONG_BODY_ROOMS,
            ),
            (
                "max_decisions_at_once",
                self.max_decisions_at_once.unwrap_or(1),
                1,
                4_096,
            ),
            ("decision_wait_seconds", self.decision_wait_seconds, 1, 60),
            (
                "header_read_timeout_seconds",
                self.header_read_timeout_seconds,
                1,
                300,
            ),
            (
                "request_body_timeout_seconds",
                self.request_body_timeout_seconds,
                1,
                3_600,
            ),
            (
                "request_timeout_seconds",
                self.request_timeout_seconds,
                1,
                3_600,
            ),
            (
                "token_requests_per_minute",
                self.token_requests_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "token_unauthenticated_requests_per_minute",
                self.token_unauthenticated_requests_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "admin_failed_auth_per_minute",
                self.admin_failed_auth_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "mcp_requests_per_minute",
                self.mcp_requests_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "authzen_search_requests_per_minute",
                self.authzen_search_requests_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "tenant_reloads_per_minute",
                self.tenant_reloads_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "upstream_messages_per_minute",
                self.upstream_messages_per_minute,
                0,
                MAX_LIMITS_COUNT,
            ),
            (
                "rate_limit_max_keys",
                self.rate_limit_max_keys,
                100,
                MAX_LIMITS_COUNT,
            ),
        ] {
            if !(min..=max).contains(&value) {
                anyhow::bail!("[limits] {name} must be between {min} and {max}, not {value}");
            }
        }
        Ok(())
    }

    /// `header_read_timeout_seconds` as a duration (clamped into its range, so an unchecked
    /// section still gives a usable value).
    pub fn header_read_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.header_read_timeout_seconds.clamp(1, 300))
    }
}

/// Default `[[idps]] allowed_algs`.
pub const DEFAULT_IDP_ALGS: &[&str] = &["RS256", "ES256", "EdDSA"];
/// Default `[[idps]] attribute_claims`.
pub const DEFAULT_ATTRIBUTE_CLAIMS: &[&str] = &["email", "groups", "amr"];

/// One `[[idps]]` entry: an identity provider whose ID tokens and ID-JAGs are trusted for
/// hop 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdpConfig {
    /// Exact `iss` value of the IdP's tokens (and of its discovery document).
    pub issuer: String,
    /// Deprecated and ignored (SR-37): an ID token's `aud` is checked against the presenting
    /// agent's entry in `client_ids`, not against one IdP-wide value. ID-JAG's `aud` is always
    /// `[issuer] issuer`. Still parsed so existing configs load; a warning is logged when set.
    #[serde(default)]
    pub audience: String,
    /// JWKS location. When absent, `jwks_uri` from `<issuer>/.well-known/openid-configuration`.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// PEM file of CA certificates trusted, for this entry's key fetches only (the discovery
    /// document, the JWKS, and the refetch on an unknown `kid`), in addition to the built-in
    /// web PKI roots: for an IdP whose certificate a private CA issued. Never instead of
    /// them, and never for another entry. Certificate verification and the hostname check are
    /// unchanged, as are the `https://` rule and the refusal of redirects. Read once at start
    /// (no reload re-reads it; a new file needs a restart). A file that is missing,
    /// unreadable, empty or holds no certificate refuses to start. A relative path is resolved
    /// against the working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// JWS algorithms accepted from this IdP. Only asymmetric algorithms are allowed.
    #[serde(default = "default_idp_algs")]
    pub allowed_algs: Vec<String>,
    /// Claims copied verbatim into `originating_user.attributes` when present.
    #[serde(default = "default_attribute_claims")]
    pub attribute_claims: Vec<String>,
    /// How long a fetched JWKS is used before it is fetched again. Default 300.
    #[serde(default = "default_jwks_ttl")]
    pub jwks_ttl_seconds: u64,
    /// Allowed clock skew for `exp`, `iat` and `nbf`. Default 60.
    #[serde(default = "default_clock_skew")]
    pub clock_skew_seconds: u64,
    /// Per-agent client id at this IdP: agent id to the `aud` its ID tokens carry. An ID
    /// token is accepted only from the agent whose entry its `aud` names, and `azp` must name
    /// it too when `aud` lists several values (SR-37). An agent without an entry must have a
    /// client id equal to its agent id; the server warns at startup when there are such agents.
    #[serde(default)]
    pub client_ids: BTreeMap<String, String>,
    /// For a multi-tenant issuer (one `iss` for several tenants): the tenant whose users this
    /// entry trusts. When set, an ID-JAG must carry a `tenant` claim equal to it
    /// (draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.1), else `missing_claim` or
    /// `tenant_mismatch`. ID tokens are not affected. Default: unset, `tenant` is not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Opt-in: narrow the root token minted from this issuer's ID-JAGs to what the ID-JAG's own
    /// `resource`, `scope` and `authorization_details` claims name, under `[[root_grants]]`
    /// (draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.1). See
    /// [`IdJagCeilingConfig`]. Default: unset, those claims are ignored and the root token is
    /// bounded by the root grant and the request only. ID tokens are never affected, so an
    /// agent that can present this issuer's ID tokens (its `client_ids` entry, or its agent
    /// id, is their `aud`) is not bound by the ceiling unless [`credentials`](Self::credentials)
    /// leaves ID tokens out (SR-122); the server warns at start when it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_jag_ceiling: Option<IdJagCeilingConfig>,
    /// The credentials this issuer's users may be brought in with at hop 0: `"id_token"`
    /// (an OIDC ID token), `"id-jag"` (an ID-JAG), or both. A credential of a kind not listed
    /// is refused with `credential_type_not_accepted`, before its signature is checked and
    /// before it is used up. Default: both. An empty list, or a name not in this list, refuses
    /// to start. Approval ID tokens (`[approvals]`) are not affected (SR-122).
    #[serde(default = "default_idp_credentials")]
    pub credentials: Vec<IdpCredential>,
    /// Claims an ID token of this issuer must carry, present and not null, or it is refused with
    /// `missing_claim`: at hop 0 and for an approval. For a provider that signs other tokens
    /// for the same client with the same key: name a claim only its ID tokens have, such as
    /// `nonce`. At most 16 names of 1 to 128 bytes, no duplicates. ID-JAGs are not affected.
    /// Default: empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub id_token_required_claims: Vec<String>,
    /// Which claim tells this provider's users apart at a `[[token_brokers]]` entry
    /// (ADR-0046): `"sub"` (what is used when this is unset) or `"oid"`, which must then be in
    /// [`attribute_claims`](Self::attribute_claims). Refused at start until a later release
    /// accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key_claim: Option<UserKeyClaim>,
}

/// A credential kind an `[[idps]] credentials` list names. The names are the ones the audit
/// record's `credential` member uses, which are also the ends of the RFC 8693 token type URNs
/// (`urn:ietf:params:oauth:token-type:id_token`, `...:id-jag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdpCredential {
    /// An OIDC ID token.
    #[serde(rename = "id_token")]
    IdToken,
    /// An ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant).
    #[serde(rename = "id-jag")]
    IdJag,
}

/// Default `[[idps]] credentials`: both kinds.
pub const DEFAULT_IDP_CREDENTIALS: &[IdpCredential] =
    &[IdpCredential::IdToken, IdpCredential::IdJag];

fn default_idp_credentials() -> Vec<IdpCredential> {
    DEFAULT_IDP_CREDENTIALS.to_vec()
}

/// `[idps.id_jag_ceiling]`: how an ID-JAG's `resource`, `scope` and `authorization_details`
/// claims name attenuo capabilities, so that the root token carries no more than both the
/// `[[root_grants]]` entry and the ID-JAG allow.
///
/// - `authorization_details` entries of attenuo's own type, `attenuo_capabilities`, name
///   capabilities directly (the token's capability objects, read strictly: an unknown member
///   makes that capability name nothing); entries of any other type name nothing.
/// - `resource` values name upstream servers through [`resources`](Self::resources): each
///   mapped server stands for `<server>:*`. An unmapped value names nothing.
/// - `scope` tokens (space-separated) name capabilities through [`scopes`](Self::scopes). An
///   unmapped token names nothing.
///
/// Each claim the ID-JAG carries narrows the ceiling further; a claim it does not carry
/// narrows nothing. When what is left is empty, the request is refused
/// (`id_jag_ceiling_empty`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdJagCeilingConfig {
    /// Resource identifier (an exact `resource` value, RFC 8707) to the `[[upstreams]]` server
    /// names it stands for. Compared as strings, with no URL normalisation.
    #[serde(default)]
    pub resources: BTreeMap<String, Vec<String>>,
    /// Scope token to the capabilities it stands for, written as in `[[root_grants]]
    /// capabilities` (`"server:tool"` with globs, or a full table).
    #[serde(default)]
    pub scopes: BTreeMap<String, Vec<CapSpec>>,
}

/// One `[[wag_issuers]]` entry (experimental, ADR-0042): a Workload Identity Provider whose
/// Workload Authorization Grants (WAGs) are accepted at `POST /token` as an RFC 7523 JWT bearer
/// assertion. The run's principal is the workload: `subject_prefix` followed by the WAG's
/// `sub`. Every check of an entry is made at start (`crate::idp::wag`), which refuses to start
/// on any mistake; the list is read at start only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WagIssuerConfig {
    /// The draft revision this entry follows. Required; only the values the server implements
    /// are accepted.
    pub profile: String,
    /// The exact `iss` of the WIP's WAGs: an `https` URL with no query or fragment (plain
    /// `http` only on a loopback host).
    pub issuer: String,
    /// The WIP's public keys, a JWK Set as JSON text, read with the rules of `[[agents]]
    /// jwks`. Exactly one of this and [`jwks_url`](Self::jwks_url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<String>,
    /// Where the WIP publishes its public keys, fetched with the rules of `[[idps]] jwks_url`.
    /// Exactly one of this and [`jwks`](Self::jwks). No discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// PEM file of CA certificates this entry's key fetches trust in addition to the built-in
    /// roots, as `[[idps]] ca_pem_path`. Only with `jwks_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// JWS algorithms accepted from this WIP. Asymmetric only.
    #[serde(default = "default_wag_algs")]
    pub allowed_algs: Vec<String>,
    /// The agent id and originating subject of a run are this followed by the WAG's `sub`.
    pub subject_prefix: String,
    /// `"none"`: the WAG alone; `"platform"`: the request must also authenticate as
    /// [`platform_client`](Self::platform_client). Required, no default.
    pub client_auth: WagClientAuth,
    /// The `[[agents]]` id that must authenticate with `client_auth = "platform"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_client: Option<String>,
    /// For an issuer shared by several WIPs: the claim that tells them apart. With
    /// [`tenant_value`](Self::tenant_value); both or neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_claim: Option<String>,
    /// The value [`tenant_claim`](Self::tenant_claim) must have for this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_value: Option<String>,
    /// The most a token from this entry may carry, written as `[[root_grants]] capabilities`.
    pub capabilities: Vec<CapSpec>,
    /// Claims copied into `originating_user.attributes` when present.
    #[serde(default)]
    pub attribute_claims: Vec<String>,
    /// `exp - iat` of a WAG may be at most this. 1 to 3600; default 300.
    #[serde(default = "default_wag_seconds")]
    pub max_assertion_lifetime_seconds: u64,
    /// The most an issued token may live. Default 300.
    #[serde(default = "default_wag_seconds")]
    pub max_token_ttl_seconds: u64,
    /// Leeway for `exp`, `iat` and `nbf`. Default 60.
    #[serde(default = "default_clock_skew")]
    pub clock_skew_seconds: u64,
    /// How long fetched keys are used. Default 300.
    #[serde(default = "default_jwks_ttl")]
    pub jwks_ttl_seconds: u64,
    /// `[wag_issuers.scopes]`: each scope a WAG's `scope` claim may carry, mapped to the
    /// capabilities it stands for, written as in `[[root_grants]] capabilities`. Unset: a WAG
    /// with a `scope` claim is refused (`wag_scope_unsupported`). Set: the claim narrows the
    /// ceiling, and a WAG whose claim names a scope that is not mapped is refused
    /// (`wag_scope_unmapped`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<BTreeMap<String, Vec<CapSpec>>>,
    /// `true`: the request must carry a DPoP proof, and the token is bound to its key
    /// (`wag_dpop_required` without one). Default `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_dpop: bool,
    /// Token requests per minute for the whole entry, across all its workloads, counted once
    /// a WAG verifies and before its workload is counted (`wag_rate_limited`). 0 (the default)
    /// turns it off; at most 1000000.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub requests_per_minute: u64,
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// `[[wag_issuers]] client_auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WagClientAuth {
    /// The WAG alone authenticates the request.
    None,
    /// The request must also authenticate as the entry's `platform_client`.
    Platform,
}

/// Default `[[wag_issuers]] allowed_algs`.
pub const DEFAULT_WAG_ALGS: &[&str] = &["ES256", "EdDSA", "RS256"];

fn default_wag_algs() -> Vec<String> {
    DEFAULT_WAG_ALGS.iter().map(|s| s.to_string()).collect()
}
fn default_wag_seconds() -> u64 {
    300
}

fn default_idp_algs() -> Vec<String> {
    DEFAULT_IDP_ALGS.iter().map(|s| s.to_string()).collect()
}
fn default_attribute_claims() -> Vec<String> {
    DEFAULT_ATTRIBUTE_CLAIMS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_jwks_ttl() -> u64 {
    300
}
fn default_clock_skew() -> u64 {
    60
}

/// One `[[agents]]` entry: an OAuth client that may exchange user credentials for root tokens.
///
/// `id` is the `client_id` and becomes the root hop's agent id. The client authenticates with
/// a secret (`secret_sha256`, the lowercase hex SHA-256 of the client secret:
/// `printf %s "$SECRET" | sha256sum`), with a JWT signed by one of its keys (`private_key_jwt`,
/// RFC 7523 §2.2; see `crate::clientauth`), or with either when both are set. The keys are
/// inline (`jwks`) or fetched from a URL the client publishes them at (`jwks_url`), never
/// both. At least one of a secret and keys is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// The OAuth `client_id`; for an agent, also the root hop's agent id.
    pub id: String,
    /// Lowercase hex SHA-256 of the client secret. Unset: the client cannot authenticate
    /// with a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_sha256: Option<String>,
    /// The client's public keys, a JWK Set as JSON text (`{"keys": [...]}`), for
    /// `private_key_jwt` client assertions. Only public, asymmetric signing keys of the
    /// algorithms in [`CLIENT_ASSERTION_ALGS`]. Unset: the client cannot authenticate with an
    /// assertion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<String>,
    /// Where the client publishes its public keys for `private_key_jwt`, instead of `jwks`:
    /// an `https://` URL (plain `http://` only to a loopback host, as for `[[idps]]
    /// jwks_url`) serving a JWK Set that `jwks` would accept. Fetched on first use, cached for
    /// `jwks_ttl_seconds`, and fetched again on an unknown `kid`, so the client can rotate its
    /// keys with no change here. Not with `jwks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// How long keys fetched from `jwks_url` are used before they are fetched again. Default
    /// 300; only with `jwks_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_ttl_seconds: Option<u64>,
    /// PEM file of CA certificates trusted, for this entry's `jwks_url` only, in addition to
    /// the built-in web PKI roots, as [`IdpConfig::ca_pem_path`]. Read at start and by an
    /// agents reload; only with `jwks_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// RFC 8705 `self_signed_tls_client_auth`: the client certificates this entry accepts, as
    /// the lowercase hex SHA-256 of each certificate's DER bytes (1 to 8 values, no
    /// duplicates, none on another entry of the same list). The client presents the
    /// certificate in the TLS handshake of `[server.tls]` with `client_certificates =
    /// "optional"`, and names itself with `client_id` (`pep_id`). Refused without that
    /// setting. Two values let a client rotate its certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_cert_sha256: Option<Vec<String>>,
    /// RFC 8705 `self_signed_tls_client_auth` with the certificates registered in the
    /// client's JWK Set (RFC 8705 §2.2.2): `true` makes the first certificate of the `x5c` of
    /// each key of `jwks`, or of the key set fetched from `jwks_url`, a certificate the client
    /// may present in the TLS handshake (compared byte for byte). Each `x5c` is then read
    /// strictly: standard base64 DER certificates, at most 4, the first one's public key the
    /// JWK's own. Default `false`: an `x5c` is ignored, as before. Needs `jwks` or
    /// `jwks_url`; not with `tls_client_cert_sha256` or `tls_client_ca_pem_path`; refused
    /// without a listener that takes client certificates. With `jwks_url` the client rotates
    /// its certificate by publishing a new key set, with no reload.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_cert_from_jwks: bool,
    /// RFC 8705 `tls_client_auth`: a PEM file of the CA certificates that issue this client's
    /// TLS certificate (at most 16, each with `basicConstraints` `CA:TRUE`, nothing else in
    /// the file). The client presents its certificate, and any intermediates, in the TLS
    /// handshake of `[server.tls]` with `client_certificates = "optional"`, and names itself
    /// with `client_id` (`pep_id`). The certificate must chain to one of these CAs and carry
    /// the name of `tls_client_auth_san_uri` or `tls_client_auth_san_dns` (exactly one of
    /// them). Read at start and by an agents reload. Not with `tls_client_cert_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_ca_pem_path: Option<PathBuf>,
    /// With `tls_client_ca_pem_path`: the URI the certificate must carry as a subject
    /// alternative name, compared exactly (case-sensitive). A `spiffe://` value must be a
    /// valid SPIFFE ID, and the certificate must then carry exactly one URI name (an
    /// X.509-SVID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_uri: Option<String>,
    /// With `tls_client_ca_pem_path`: the DNS name the certificate must carry as a subject
    /// alternative name, compared without regard to ASCII case. No wildcard here, and a
    /// wildcard name in the certificate never matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_dns: Option<String>,
    /// With `tls_client_ca_pem_path`: certificate revocation lists (RFC 5280 §5) for the
    /// client's certificate and the CA certificates in its path. 1 to 16 local files, each
    /// holding one version 2 CRL, PEM (`-----BEGIN X509 CRL-----`) or DER, at most 4 MiB.
    /// Each must be signed by a CA certificate of `tls_client_ca_pem_path` or of
    /// `tls_client_crl_issuer_pem_path`, and at most one CRL per CA. Read at start and by an
    /// agents reload; nothing is fetched. Delta, indirect and partitioned CRLs are refused.
    /// Unset: no revocation check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_crl_paths: Option<Vec<PathBuf>>,
    /// With `tls_client_crl_paths`: a PEM file of intermediate CA certificates (at most 16,
    /// each `CA:TRUE`) whose CRLs are in `tls_client_crl_paths`. Each must be issued by a CA of
    /// `tls_client_ca_pem_path` or by another certificate of this file. They are not trust
    /// anchors: they only give the keys that sign those CRLs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_crl_issuer_pem_path: Option<PathBuf>,
    /// With `tls_client_crl_paths`: what a CRL whose `nextUpdate` has passed does. `"refuse"`
    /// (the default): every certificate whose path goes through that CRL's CA is refused, and
    /// a start or reload with such a CRL is refused. `"allow"`: the CRL is still used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_crl_stale: Option<ClientCrlRule>,
    /// With `tls_client_crl_paths`: what a CA in a certificate's path without a CRL does.
    /// `"refuse"` (the default): the certificate is refused, so every CA that issued a
    /// certificate of the path needs a CRL (an intermediate the client sends needs its CRL
    /// listed and its certificate in `tls_client_crl_issuer_pem_path`). `"allow"`: that CA's
    /// certificates are not checked for revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_crl_missing: Option<ClientCrlRule>,
    /// RFC 8705 `tls_client_auth` with the CAs of a SPIFFE bundle (ADR-0028), instead of
    /// `tls_client_ca_pem_path`: the bundle endpoint of the trust domain of
    /// `tls_client_auth_san_uri`, which must then be a SPIFFE ID. An `https://` URL (plain
    /// `http://` only to a loopback host) serving the SPIFFE bundle, a JWK Set whose
    /// `x509-svid` keys each carry one CA certificate in `x5c`. Those certificates are the
    /// CAs. Fetched on first use, again by the bundle's `spiffe_refresh_hint` (30 to 300
    /// seconds; 300 without one), and used for at most 3600 seconds after a good fetch, so a
    /// rotation needs no reload. Not with `tls_client_ca_pem_path`, `tls_client_auth_san_dns`,
    /// `tls_client_cert_sha256`, `tls_client_cert_from_jwks` or the CRL keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_url: Option<String>,
    /// PEM file of the CA certificates trusted for the TLS certificate of
    /// `tls_client_spiffe_bundle_url`, and the only ones: when it is set, the built-in web PKI
    /// roots are not trusted for that endpoint (unlike [`IdpConfig::ca_pem_path`], which adds
    /// to them), since the bundle it serves is the set of trust roots. Read at start and by an
    /// agents reload; only with `tls_client_spiffe_bundle_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_ca_pem_path: Option<PathBuf>,
    /// How the TLS certificate of `tls_client_spiffe_bundle_url` is checked (ADR-0034), the
    /// SPIFFE Federation endpoint profile: `"https_web"` (the default) or `"https_spiffe"`.
    /// Only with `tls_client_spiffe_bundle_url`. With `"https_spiffe"` the endpoint presents an
    /// X.509-SVID that must carry `tls_client_spiffe_bundle_endpoint_spiffe_id` and chain to
    /// the bundle attenuo already holds for the trust domain: first the bundle of
    /// `tls_client_spiffe_bundle_bootstrap_path`, then the last bundle it fetched (kept in
    /// `tls_client_spiffe_bundle_state_path`). No web PKI root and no host name check then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_profile: Option<SpiffeBundleProfile>,
    /// With `tls_client_spiffe_bundle_profile = "https_spiffe"` (and only then): the SPIFFE ID
    /// the bundle endpoint's X.509-SVID must carry, compared exactly. Its trust domain must be
    /// the trust domain of `tls_client_auth_san_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_endpoint_spiffe_id: Option<String>,
    /// With `tls_client_spiffe_bundle_profile = "https_spiffe"` (and only then): a SPIFFE
    /// bundle file (the JSON document the endpoint serves, as `spire-server bundle show
    /// -format spiffe` prints it) whose `x509-svid` roots check the endpoint until a first
    /// fetch is kept in `tls_client_spiffe_bundle_state_path`. Read at start and by an agents
    /// reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_bootstrap_path: Option<PathBuf>,
    /// With `tls_client_spiffe_bundle_profile = "https_spiffe"` (and only then): the file the
    /// server writes the last bundle it fetched to (atomically, mode 0600), and reads at start
    /// and by an agents reload. When it exists it checks the endpoint instead of the bootstrap
    /// bundle. Its directory must exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_spiffe_bundle_state_path: Option<PathBuf>,
}

/// `[[agents]]` and `[[peps]]` `tls_client_spiffe_bundle_profile`: the SPIFFE Federation
/// profile of the bundle endpoint (ADR-0034).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpiffeBundleProfile {
    /// The endpoint's certificate is a web certificate for its host, checked against the
    /// built-in web PKI roots or `tls_client_spiffe_bundle_ca_pem_path` (ADR-0028).
    #[default]
    HttpsWeb,
    /// The endpoint presents an X.509-SVID, checked against the bundle attenuo holds.
    HttpsSpiffe,
}

/// `[[agents]]` and `[[peps]]` `tls_client_crl_stale` and `tls_client_crl_missing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCrlRule {
    /// Accept the certificate.
    Allow,
    /// Refuse the certificate.
    Refuse,
}

impl AgentConfig {
    /// An entry that authenticates with a client secret, given as its SHA-256 hex digest.
    pub fn with_secret_sha256(id: impl Into<String>, secret_sha256: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            secret_sha256: Some(secret_sha256.into()),
            jwks: None,
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        }
    }

    /// An entry that authenticates with `private_key_jwt` only, with the keys of this JWK Set.
    pub fn with_jwks(id: impl Into<String>, jwks: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            secret_sha256: None,
            jwks: Some(jwks.into()),
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        }
    }

    /// An entry that authenticates with a client certificate issued by a CA only (RFC 8705
    /// `tls_client_auth`): the CA file `ca_pem_path` and the URI the certificate must carry.
    pub fn with_tls_client_auth_san_uri(
        id: impl Into<String>,
        ca_pem_path: impl Into<PathBuf>,
        san_uri: impl Into<String>,
    ) -> Self {
        Self {
            tls_client_ca_pem_path: Some(ca_pem_path.into()),
            tls_client_auth_san_uri: Some(san_uri.into()),
            ..Self::bare(id.into())
        }
    }

    /// An entry that authenticates with a client certificate issued by a CA only (RFC 8705
    /// `tls_client_auth`): the CA file `ca_pem_path` and the DNS name the certificate must
    /// carry.
    pub fn with_tls_client_auth_san_dns(
        id: impl Into<String>,
        ca_pem_path: impl Into<PathBuf>,
        san_dns: impl Into<String>,
    ) -> Self {
        Self {
            tls_client_ca_pem_path: Some(ca_pem_path.into()),
            tls_client_auth_san_dns: Some(san_dns.into()),
            ..Self::bare(id.into())
        }
    }

    /// An entry with an id and no credential, for tests that set the rest.
    #[cfg(test)]
    pub(crate) fn bare_for_tests(id: &str) -> Self {
        Self::bare(id.to_owned())
    }

    /// An entry with an id and no credential.
    fn bare(id: String) -> Self {
        Self {
            id,
            secret_sha256: None,
            jwks: None,
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        }
    }

    /// An entry that authenticates with a client certificate only (RFC 8705
    /// `self_signed_tls_client_auth`), with these SHA-256 thumbprints (lowercase hex).
    pub fn with_tls_client_cert_sha256(
        id: impl Into<String>,
        thumbprints: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            id: id.into(),
            secret_sha256: None,
            jwks: None,
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: Some(thumbprints.into_iter().map(Into::into).collect()),
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        }
    }

    /// An entry that authenticates with `private_key_jwt` only, with the keys published at
    /// `jwks_url`.
    pub fn with_jwks_url(id: impl Into<String>, jwks_url: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            secret_sha256: None,
            jwks: None,
            jwks_url: Some(jwks_url.into()),
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        }
    }
}

/// The JWS algorithms a `private_key_jwt` client assertion may be signed with, and so the
/// algorithms of the keys `[[agents]] jwks` and `[[peps]] jwks` may hold: the asymmetric
/// algorithms the server accepts from identity providers ([`DEFAULT_IDP_ALGS`]).
pub const CLIENT_ASSERTION_ALGS: &[&str] = DEFAULT_IDP_ALGS;

/// One `[[root_grants]]` entry: the ceiling of what a root token for users of `issuer`, held
/// by `agent`, may carry.
///
/// IdP intake picks the entry matching the verified token's `iss`, the authenticated agent and,
/// if the entry names one, the `subject` (an entry with a `subject` wins over one without).
/// No match means no root token. The requested capabilities are attenuated against the entry's.
///
/// The dev root mint (`[dev] allow_root_mint`) uses the same list; there, an empty list lets
/// the admin mint anything, and `attributes` are copied into the user block. IdP intake
/// ignores `attributes`: user attributes come only from the verified token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootGrant {
    /// Pin the grant to one user. When absent, the grant applies to every user of `issuer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The IdP issuer (`iss`) whose users the grant covers.
    pub issuer: String,
    /// The agent the root token is issued to: the authenticated `[[agents]]` id for IdP intake,
    /// the request's `agent` for the dev root mint.
    pub agent: String,
    /// The most a root token under this grant may carry; a request is attenuated against it.
    pub capabilities: Vec<CapSpec>,
    /// User attributes the dev root mint copies into the user block. Ignored by IdP intake.
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
    /// RFC 8693 §4.4 `may_act` of root tokens minted under this grant: the agents allowed to
    /// exchange them. A request may narrow it (its own `may_act` must be a subset), never widen
    /// it. When absent, the request's `may_act` (if any) is used as is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<Vec<String>>,
}

impl RootGrant {
    /// The entry as start-up errors name it: issuer, agent and subject (or "any subject").
    /// With `redact_subjects` (`[logging] redact_subjects`) a subject is not written out: it
    /// names a user, which that setting keeps out of the server's output, and the entry's
    /// index in the message already tells which entry it is (SR-130).
    pub(crate) fn describe(&self, redact_subjects: bool) -> String {
        let subject = match &self.subject {
            Some(_) if redact_subjects => {
                "a subject (not shown: [logging] redact_subjects)".to_string()
            }
            Some(s) => format!("subject {s:?}"),
            None => "any subject".to_string(),
        };
        format!(
            "issuer {:?}, agent {:?}, {subject}",
            crate::idp::jwks::url_for_log(&self.issuer),
            self.agent
        )
    }

    /// Does this grant apply to `subject` of `issuer` acting through `agent`?
    pub fn matches(&self, issuer: &str, agent: &str, subject: &str) -> bool {
        self.issuer == issuer
            && self.agent == agent
            && self.subject.as_deref().is_none_or(|s| s == subject)
    }

    /// The most specific grant for (issuer, agent, subject): a subject-pinned entry first,
    /// then one without a subject, in file order.
    pub fn find<'a>(
        grants: &'a [RootGrant],
        issuer: &str,
        agent: &str,
        subject: &str,
    ) -> Option<&'a RootGrant> {
        let mut matching = grants.iter().filter(|g| g.matches(issuer, agent, subject));
        let first = matching.next()?;
        if first.subject.is_some() {
            return Some(first);
        }
        matching.find(|g| g.subject.is_some()).or(Some(first))
    }

    /// The `may_act` of a root token minted under this grant, given the request's: the
    /// request's when it is within the grant's, the grant's when the request has none.
    ///
    /// # Errors
    ///
    /// As [`resolve_may_act`]: the request's `may_act` names an agent the grant's does not.
    pub fn may_act_for(&self, requested: Option<MayAct>) -> Result<Option<MayAct>, String> {
        resolve_may_act(self.may_act.as_deref(), requested)
    }
}

/// `may_act` for a root token: `requested` must be within `ceiling` when both are set.
///
/// # Errors
///
/// When both are set and `requested` names an agent that `ceiling` does not.
pub fn resolve_may_act(
    ceiling: Option<&[String]>,
    requested: Option<MayAct>,
) -> Result<Option<MayAct>, String> {
    let ceiling = ceiling.map(|c| MayAct::new(c.iter().cloned()));
    match (ceiling, requested) {
        (None, r) => Ok(r),
        (Some(c), None) => Ok(Some(c)),
        (Some(c), Some(r)) if r.is_within(&c) => Ok(Some(r)),
        (Some(c), Some(r)) => Err(format!(
            "may_act {:?} is not within the [[root_grants]] may_act {:?}",
            r.sub, c.sub
        )),
    }
}

/// A capability written either as shorthand `"server:tool"` (globs allowed, e.g. `"github:*"`)
/// or as a full object `{ server, tool, constraints, limits }`.
///
/// The full form is read through [`CapabilityConfig`], which refuses unknown members: a
/// misspelt `constraint = {...}` would otherwise leave the grant unconstrained. The token
/// wire format ([`Capability`]) keeps ignoring unknown members, so that an older server can
/// read a newer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum CapSpec {
    /// Shorthand `"server:tool"`, with no constraints or limits.
    Short(String),
    /// The full table form.
    Full(Capability),
}

/// The full-table form of a capability in configuration: [`Capability`]'s members, with
/// unknown ones refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityConfig {
    /// Server name pattern: exact, `*` or `prefix*`.
    pub server: String,
    /// Tool name pattern: exact, `*` or `prefix*`.
    pub tool: String,
    /// Constraints on named arguments; an argument not listed is unconstrained.
    #[serde(default)]
    pub constraints: BTreeMap<String, attenuo_core::ArgConstraint>,
    /// Run limits on calls the capability matches.
    #[serde(default)]
    pub limits: attenuo_core::Limits,
}

impl From<CapabilityConfig> for Capability {
    fn from(c: CapabilityConfig) -> Self {
        let mut cap = Capability::new(c.server, c.tool).with_limits(c.limits);
        cap.constraints = c.constraints;
        cap
    }
}

impl<'de> Deserialize<'de> for CapSpec {
    // By hand rather than `untagged`, so that an error in the table form (an unknown member)
    // is reported as such instead of as "did not match any variant".
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = CapSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a capability: \"server:tool\" or a table { server, tool, ... }")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<CapSpec, E> {
                Ok(CapSpec::Short(s.to_string()))
            }
            fn visit_string<E: serde::de::Error>(self, s: String) -> Result<CapSpec, E> {
                Ok(CapSpec::Short(s))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<CapSpec, A::Error> {
                let full = CapabilityConfig::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(CapSpec::Full(full.into()))
            }
        }
        d.deserialize_any(V)
    }
}

impl CapSpec {
    /// The capability this entry stands for.
    ///
    /// # Errors
    ///
    /// A shorthand that is not `server:tool` with both parts non-empty.
    pub fn to_capability(&self) -> Result<Capability, String> {
        match self {
            CapSpec::Full(c) => Ok(c.clone()),
            CapSpec::Short(s) => {
                let (server, tool) = s
                    .split_once(':')
                    .ok_or_else(|| format!("capability `{s}` must look like `server:tool`"))?;
                if server.is_empty() || tool.is_empty() {
                    return Err(format!("capability `{s}` must look like `server:tool`"));
                }
                Ok(Capability::new(server, tool))
            }
        }
    }
}

/// Parse a list of [`CapSpec`]s into a set.
///
/// # Errors
///
/// The first entry that [`CapSpec::to_capability`] refuses (a shorthand that is not `server:tool`).
pub fn capability_set(specs: &[CapSpec]) -> Result<CapabilitySet, String> {
    specs.iter().map(CapSpec::to_capability).collect()
}

/// One warning per `prefix` constraint in `grants` that sits on an argument that looks like a
/// file path ([`Capability::path_prefix_warnings`]), each starting with `[[root_grants]]`. A
/// capability that does not parse gives none: [`Config::check_server_names`] refuses it.
pub fn root_grant_warnings(grants: &[RootGrant]) -> Vec<String> {
    grants
        .iter()
        .filter_map(|g| capability_set(&g.capabilities).ok())
        .flat_map(|set| set.path_prefix_warnings())
        .map(|w| format!("[[root_grants]] {w}"))
        .collect()
}

/// A server name used in `[[upstreams]]`, the catalog or capabilities must follow
/// [`attenuo_core::names`] (no `/`: the Cedar resource and action ids are
/// `"<server>/<tool>"`, which would be ambiguous, SR-13). `attenuo` is reserved for the
/// server's own audit records (SR-34).
///
/// # Errors
///
/// When `name` breaks [`attenuo_core::names`] (empty, or with a `/` or another character names may
/// not hold) or is the reserved `attenuo`.
pub fn check_server_name(name: &str) -> Result<(), String> {
    attenuo_core::names::check_server_name(name).map_err(|e| e.to_string())?;
    if name == crate::routes::AUDIT_SERVER {
        // Audit records of the server's own events (issuance, renewal, admin actions) use
        // this server name; a tool call through an upstream of the same name would be
        // indistinguishable from them (SR-34).
        return Err(format!(
            "server name `{name}` is reserved for the server's own audit records"
        ));
    }
    Ok(())
}

/// Refuse the agent id `attenuo` in `section` (SR-34): an agent of that name would put its own
/// name next to the server's in audit records (`agents` beside `server = "attenuo"`).
fn reserved_agent_id(section: &str, id: &str) -> anyhow::Result<()> {
    if id == crate::routes::AUDIT_SERVER {
        anyhow::bail!("{section}: agent id `{id}` is reserved for the server's own records");
    }
    Ok(())
}

/// Refuse the reserved agent id `attenuo` in `[[agents]]` and `[[peps]]`. Part of
/// [`Config::check_server_names`], and of the check startup and `POST /admin/agents/reload`
/// share.
///
/// # Errors
///
/// When an entry's id is `attenuo`; the message names the section.
pub fn check_reserved_client_ids(agents: &[AgentConfig], peps: &[PepConfig]) -> anyhow::Result<()> {
    for a in agents {
        reserved_agent_id("[[agents]]", &a.id)?;
    }
    for p in peps {
        reserved_agent_id("[[peps]]", &p.id)?;
    }
    Ok(())
}

/// The message of a TOML error in `text`, with its line and, when the line names one, its key
/// and table, and without any value of the file. The default rendering quotes the line, and a
/// deserializer's message may repeat the value it refused (`invalid type: string "...",
/// expected u64`, `unknown variant `...``); either can be `[admin] token = "..."` or another
/// secret. So the line is never quoted, every double-quoted string in the message is replaced
/// by `"…"`, and so is every other occurrence of the refused value (the text the error points
/// at). What the reloads answer (`POST /admin/operators/reload`, `POST /admin/agents/reload`).
pub(crate) fn toml_error_text(text: &str, e: &toml::de::Error) -> String {
    let span = e.span();
    let start = span.as_ref().map(|s| s.start).filter(|&s| s <= text.len());
    let line = start
        .and_then(|s| text.get(..s))
        .map_or(0, |before| before.matches('\n').count() + 1);
    let mut message = e.message().to_string();
    // The refused value as written, without its quotes: every backquoted or bare copy of it
    // in the message goes.
    if let Some(value) = span
        .as_ref()
        .and_then(|s| text.get(s.clone()))
        .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\''))
        .filter(|v| !v.is_empty())
    {
        message = message.replace(&format!("`{value}`"), "`…`");
        message = message.replace(&format!("'{value}'"), "'…'");
    }
    let message = redact_quoted(&message);
    // A key that a table does not have: the error points at the header of that table.
    let of_header = span
        .filter(|_| message.starts_with("missing field"))
        .and_then(|s| text.get(s))
        .filter(|h| h.starts_with('['));
    let place = start
        .map(|s| toml_place(text, s, of_header))
        .unwrap_or_default();
    format!("the config file is not valid TOML (line {line}{place}): {message}")
}

/// `message` with the content of each double-quoted string (escapes included) replaced by
/// `…`. A deserializer's message quotes values that way, never a type or a key.
fn redact_quoted(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c != '"' {
            continue;
        }
        out.push('…');
        let mut escaped = false;
        for c in chars.by_ref() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                out.push('"');
                break;
            }
        }
    }
    out
}

/// `, key `k` in [table]` for the error at byte `at` of `text`: the bare key before `=` on its
/// line and the last table header above it, each only when it is made of the characters a bare
/// key or a header holds (nothing that could be a value). `header` is the table instead when the
/// error points at it. Empty when neither is found.
fn toml_place(text: &str, at: usize, header: Option<&str>) -> String {
    let bare = |s: &str, extra: &[char]| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c) || extra.contains(&c))
    };
    let before = text.get(..at).unwrap_or_default();
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let line = text.get(line_start..).unwrap_or_default();
    let line = line.split('\n').next().unwrap_or_default();
    let key = line
        .split_once('=')
        .map(|(k, _)| k.trim())
        .filter(|k| bare(k, &[]));
    let above = before.get(..line_start).unwrap_or_default().lines().rev();
    let table = header
        .or_else(|| above.map(str::trim).find(|l| l.starts_with('[')))
        .filter(|h| bare(h, &['[', ']']));
    match (key, table) {
        (Some(k), Some(t)) => format!(", key `{k}` in {t}"),
        (Some(k), None) => format!(", key `{k}`"),
        (None, Some(t)) => format!(", in {t}"),
        (None, None) => String::new(),
    }
}

/// A digest of each top-level section of a config, but `[[agents]]`, `[[peps]]`,
/// `[[admin.operators]]`, `[[admin_ui.scim.tokens]]` and the keys of `[issuer]`
/// (`private_key_pem_path`, `previous_key_paths`, `previous_audit_key_paths`,
/// `dropped_audit_kids`, `[issuer.vault]`, `[issuer.gcp_kms]`, `[issuer.pkcs11]`), which have reloads of their own: what
/// `POST /admin/agents/reload` and `POST /admin/keys/reload` compare the file with, to say which
/// sections differ from the ones in force and so need a restart. Only digests are kept, no value
/// of the config.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SectionDigests(BTreeMap<String, [u8; 32]>);

impl std::fmt::Debug for SectionDigests {
    /// The section names only: a digest of a section with few possible values (one that holds
    /// a short token, say) could be guessed from it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl SectionDigests {
    /// The sections (`[server]`, `[[upstreams]]`) whose digest differs between `self` and
    /// `other`, or that only one of them has, in name order.
    pub fn differing(&self, other: &Self) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .filter(|(k, v)| other.0.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .chain(other.0.keys().filter(|k| !self.0.contains_key(*k)).cloned())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

impl Config {
    /// The [`SectionDigests`] of this config: each top-level key of its serialization, but
    /// `agents`, `peps`, `admin.operators`, `admin_ui.scim.tokens` and the key files of `issuer`, as `[name]` for a table and `[[name]]` for an
    /// array of tables, with the SHA-256 of its JSON form. Defaults are serialized too, so a
    /// section left out of the file and one written with its default values compare equal.
    ///
    /// # Errors
    ///
    /// When the config cannot be serialized to JSON, which the types do not allow in practice.
    pub fn section_digests(&self) -> anyhow::Result<SectionDigests> {
        use anyhow::Context as _;
        use sha2::Digest as _;
        let value = serde_json::to_value(self).context("serializing the config")?;
        let serde_json::Value::Object(map) = value else {
            anyhow::bail!("the config does not serialize to an object");
        };
        let mut out = BTreeMap::new();
        for (key, mut v) in map {
            if key == "agents" || key == "peps" {
                continue;
            }
            if key == "admin" {
                if let Some(admin) = v.as_object_mut() {
                    admin.remove("operators");
                }
            }
            // The provider's tokens, which `POST /admin/operators/reload` reads.
            if key == "admin_ui" {
                if let Some(scim) = v.get_mut("scim").and_then(serde_json::Value::as_object_mut) {
                    scim.remove("tokens");
                }
            }
            // The key files, which `POST /admin/keys/reload` reads.
            if key == "issuer" {
                if let Some(issuer) = v.as_object_mut() {
                    issuer.remove("private_key_pem_path");
                    issuer.remove("previous_key_paths");
                    issuer.remove("previous_audit_key_paths");
                    issuer.remove("dropped_audit_kids");
                    issuer.remove("vault");
                    issuer.remove("gcp_kms");
                    issuer.remove("pkcs11");
                }
            }
            let name = if v.is_array() {
                format!("[[{key}]]")
            } else {
                format!("[{key}]")
            };
            let bytes = serde_json::to_vec(&v).context("serializing the config")?;
            out.insert(name, sha2::Sha256::digest(&bytes).into());
        }
        Ok(SectionDigests(out))
    }

    /// Parse the text of the config file as the server does at startup (the file, then the
    /// `ATTENUO__<SECTION>__<KEY>` overrides in `env`, then [`apply_env`](Self::apply_env)),
    /// for a reload: a TOML error names its line and never quotes it.
    ///
    /// # Errors
    ///
    /// As [`from_toml_with_env`](Self::from_toml_with_env).
    pub fn reparse<I, K, V>(text: &str, env: I) -> anyhow::Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<std::ffi::OsString>,
        V: Into<std::ffi::OsString>,
    {
        Ok(Self::reparse_with_overrides(text, env)?.0)
    }

    /// As [`reparse`](Self::reparse), and the keys an environment variable set (a value there
    /// wins over the file's, at a reload as at startup).
    ///
    /// # Errors
    ///
    /// As [`reparse`](Self::reparse).
    pub fn reparse_with_overrides<I, K, V>(
        text: &str,
        env: I,
    ) -> anyhow::Result<(Self, Vec<EnvOverride>)>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<std::ffi::OsString>,
        V: Into<std::ffi::OsString>,
    {
        let quiet = |e: toml::de::Error| anyhow::anyhow!(toml_error_text(text, &e));
        let base: Self = toml::from_str(text).map_err(quiet)?;
        let file: toml::Table = text.parse().map_err(quiet)?;
        let (mut config, set) = overrides::apply(file, base, env)?;
        config.apply_env();
        Ok((config, set))
    }

    /// Check `[[ext_authz]]`: each `server` a valid server name ([`check_server_name`]) named
    /// once, each `secret_sha256` 64 hex digits, and each `dpop_url` an absolute `http` or
    /// `https` URL with a host and no query or fragment.
    ///
    /// # Errors
    ///
    /// When an entry breaks one of these rules; the message names the entry's server.
    pub fn check_ext_authz(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.ext_authz {
            check_server_name(&e.server).map_err(|m| anyhow::anyhow!("[[ext_authz]]: {m}"))?;
            if !seen.insert(e.server.as_str()) {
                anyhow::bail!("[[ext_authz]]: server `{}` is listed twice", e.server);
            }
            let hex_ok = e.secret_sha256.len() == 64
                && e.secret_sha256.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex_ok {
                anyhow::bail!(
                    "[[ext_authz]] `{}`: secret_sha256 must be 64 hex characters",
                    e.server
                );
            }
            if let Some(u) = &e.dpop_url {
                let ok = reqwest::Url::parse(u).is_ok_and(|p| {
                    matches!(p.scheme(), "http" | "https")
                        && p.host_str().is_some()
                        && p.query().is_none()
                        && p.fragment().is_none()
                });
                if !ok {
                    anyhow::bail!(
                        "[[ext_authz]] `{}`: dpop_url must be an absolute http or https URL \
                         with no query or fragment",
                        e.server
                    );
                }
            }
        }
        Ok(())
    }

    /// Reject server names that contain `/`, are empty or are the reserved `attenuo` in
    /// `[[upstreams]]`, the tool catalog (inline and `catalog_path`) and `[[root_grants]]`
    /// capabilities, two `[[upstreams]]` of one name, and the agent id `attenuo` in
    /// `[[agents]]`, `[[peps]]` and `[[root_grants]]` (SR-34).
    ///
    /// # Errors
    ///
    /// When a server name in `[[upstreams]]`, the catalog or a `[[root_grants]]` capability is
    /// refused by [`check_server_name`], when two `[[upstreams]]` have one name, when the
    /// catalog cannot be loaded or does not validate, when a `[[root_grants]]` capability does
    /// not parse, is over the size bounds (SR-123) or has limits no token may carry
    /// ([`Capability::validate_limits`]), or when an agent id in `[[agents]]`, `[[peps]]` or
    /// `[[root_grants]]` is `attenuo`. The message names the section; for `[[root_grants]]` it
    /// also names the entry by index (from 0, in file order), issuer, agent and subject.
    pub fn check_server_names(&self) -> anyhow::Result<()> {
        let mut names = std::collections::BTreeSet::new();
        for u in &self.upstreams {
            check_server_name(&u.name).map_err(|e| anyhow::anyhow!("[[upstreams]]: {e}"))?;
            if !names.insert(u.name.as_str()) {
                anyhow::bail!("[[upstreams]]: the name `{}` is listed twice", u.name);
            }
        }
        let catalog = self.policy.load_catalog()?;
        for ((server, _), _) in catalog.iter() {
            check_server_name(server).map_err(|e| anyhow::anyhow!("[policy] catalog: {e}"))?;
        }
        catalog
            .validate()
            .map_err(|e| anyhow::anyhow!("[policy] catalog: {e}"))?;
        check_reserved_client_ids(&self.agents, &self.peps)?;
        for (index, g) in self.root_grants.iter().enumerate() {
            // Every refusal names the entry: its index from 0 in file order, issuer, agent
            // and subject, since several entries may share an agent or an issuer.
            let entry = format!(
                "[[root_grants]] entry {index} ({})",
                g.describe(self.logging.redact_subjects)
            );
            reserved_agent_id(&entry, &g.agent)?;
            let caps =
                capability_set(&g.capabilities).map_err(|e| anyhow::anyhow!("{entry}: {e}"))?;
            // A request is attenuated against the grant at a cost of the product (SR-123).
            caps.validate_size()
                .map_err(|e| anyhow::anyhow!("{entry}: {e}"))?;
            for cap in caps.iter() {
                cap.validate()
                    .map_err(|e| anyhow::anyhow!("{entry}: {e}"))?;
                if cap.server != "*" {
                    check_server_name(&cap.server).map_err(|e| anyhow::anyhow!("{entry}: {e}"))?;
                }
                // The check every hop-0 mint makes (`Chain::root`): limits no token
                // may carry would start and then fail every mint under this grant with
                // `invalid_capability`, as `[idps.id_jag_ceiling] scopes` did (SR-125).
                cap.validate_limits().map_err(|e| {
                    anyhow::anyhow!(
                        "{entry}: {e}; no token may carry it, so every mint under this grant \
                         would fail"
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Warnings about `[[root_grants]]` capabilities ([`root_grant_warnings`]), which the server
    /// logs at startup. `attenuo policy lint --config` prints the same ones.
    pub fn root_grant_warnings(&self) -> Vec<String> {
        root_grant_warnings(&self.root_grants)
    }

    /// Problems with the admin credentials, or `None` when they are acceptable: no
    /// credential at all (no `[admin] token` and no `[[admin.operators]]`), or an `[admin]
    /// token` that is weak. An operator's token is generated by the CLI and only its digest is
    /// configured, so there is nothing to check about its strength here.
    pub fn admin_token_problem(&self) -> Option<String> {
        let token = match self.admin.token.as_deref() {
            None if !self.admin.operators.is_empty() => return None,
            None => {
                return Some("[admin] token is not set and there are no [[admin.operators]]".into())
            }
            Some(t) => t,
        };
        if PLACEHOLDER_ADMIN_TOKENS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(token.trim()))
        {
            return Some("[admin] token is a published placeholder value".into());
        }
        if token.len() < MIN_ADMIN_TOKEN_LEN {
            return Some(format!(
                "[admin] token is shorter than {MIN_ADMIN_TOKEN_LEN} bytes"
            ));
        }
        None
    }

    /// Refuse a weak or missing admin token unless the server is reached on loopback only, where
    /// it is a warning (SR-15).
    ///
    /// # Errors
    ///
    /// When [`admin_token_problem`](Self::admin_token_problem) finds a problem (no admin
    /// credential at all, or an `[admin] token` that is a published placeholder or shorter than
    /// `MIN_ADMIN_TOKEN_LEN` bytes) and `[server] listen`, `[admin] listen`, an enabled
    /// `[admin_ui] listen` or `[server.forwarded_client_cert] listen` is not a loopback address,
    /// or the host of `[server] public_url` or, with the console enabled, of `[admin_ui.oidc]
    /// redirect_uri` is not. On loopback only the problem is a warning.
    pub fn check_admin_token(&self) -> anyhow::Result<()> {
        let Some(problem) = self.admin_token_problem() else {
            return Ok(());
        };
        let Some(exposure) = self.exposed() else {
            tracing::warn!(
                listen = %self.server.listen,
                "{problem}; accepted because the server only listens on loopback. Generate a \
                 real one with `openssl rand -hex 32` before the server is reached from another host."
            );
            return Ok(());
        };
        anyhow::bail!(
            "{problem}, and {exposure} is not loopback. Set a random token of at \
             least {MIN_ADMIN_TOKEN_LEN} bytes (`openssl rand -hex 32`) in [admin] token or \
             {ADMIN_TOKEN_ENV}, or add [[admin.operators]] (`attenuo admin operator new`)."
        )
    }

    /// The first setting that says the server is reached from another host, or `None` when none
    /// does. Every check that is a refusal off loopback and a warning on it asks here.
    pub(crate) fn exposed(&self) -> Option<Exposure> {
        self.exposures().next()
    }

    /// Startup checks of where the admin API is served ([`AdminSection::check_listen`]) and of
    /// the dev root mint, a route of it ([`DevSection::check`]).
    ///
    /// # Errors
    ///
    /// As those two.
    pub(crate) fn check_admin_api(&self) -> anyhow::Result<()> {
        let exposure = self.admin_api_exposed();
        self.admin
            .check_listen(self.server.listen, exposure.as_ref())?;
        self.dev.check(exposure.as_ref())
    }

    /// [`exposed`](Self::exposed) without the admin listeners and the console's address, where
    /// neither `/token` nor the approval route (`POST /approvals/{id}`) is served.
    pub(crate) fn clients_exposed(&self) -> Option<Exposure> {
        self.exposures()
            .find(|e| !matches!(e.key, ADMIN_LISTEN | ADMIN_UI_LISTEN | ADMIN_UI_REDIRECT))
    }

    /// [`exposed`](Self::exposed) for the listener the admin API is served on: its own address
    /// with `[admin] listen`, else that of the main listener or a `public_url`, which names what
    /// is in front of the main listener. The console has checks of its own.
    pub(crate) fn admin_api_exposed(&self) -> Option<Exposure> {
        let on_main = self.admin.on_main_listener();
        self.exposures().find(|e| match e.key {
            SERVER_LISTEN | PUBLIC_URL => on_main,
            key => key == ADMIN_LISTEN,
        })
    }

    /// Every setting that says the server is reached from another host: a listener of the API, of
    /// the admin API or of the console whose address is not loopback, and a `public_url` or a
    /// console `redirect_uri` whose host is not loopback, which names a proxy or a tunnel in
    /// front of a listener that is.
    fn exposures(&self) -> impl Iterator<Item = Exposure> + '_ {
        // The console listener serves the admin API too, so it counts as exposure.
        let console = self
            .admin_ui
            .enabled
            .then_some((ADMIN_UI_LISTEN, self.admin_ui.listen));
        // So does an admin API listener of its own. `[server] listen` keeps counting when the
        // admin API is not on it: a weak token is refused on any server reachable off loopback.
        let admin = self.admin.listen.map(|addr| (ADMIN_LISTEN, addr));
        // It serves what `[server] listen` serves but the admin API, to the callers behind its
        // proxy.
        let forwarded = self
            .server
            .forwarded_client_cert
            .as_ref()
            .map(|f| ("[server.forwarded_client_cert] listen", f.listen));
        let public_url = self.server.public_url.as_deref();
        let sign_in = self
            .admin_ui
            .oidc
            .as_ref()
            .filter(|_| self.admin_ui.enabled);
        let urls = [
            (PUBLIC_URL, public_url),
            (ADMIN_UI_REDIRECT, sign_in.map(|o| o.redirect_uri.as_str())),
        ];
        std::iter::once((SERVER_LISTEN, self.server.listen))
            .chain(admin)
            .chain(console)
            .chain(forwarded)
            .filter(|(_, addr)| !addr.ip().is_loopback())
            .map(|(key, addr)| Exposure {
                key,
                value: addr.to_string(),
            })
            .chain(
                urls.into_iter()
                    .filter_map(|(key, url)| Some((key, url?)))
                    .filter(|(_, url)| !url_host_is_loopback(url))
                    .map(|(key, url)| Exposure {
                        key,
                        value: format!("{url:?}"),
                    }),
            )
    }

    /// Check `[[admin.operators]]` (ADR-0016): every name passes
    /// [`crate::operators::check_operator_name`] and is unique, every `token_sha256` is 64
    /// lowercase hex characters, no two operators share a digest, and no operator's digest is
    /// that of `[admin] token` (call it after [`apply_env`](Self::apply_env), so the token in
    /// force is the one compared).
    ///
    /// # Errors
    ///
    /// On the first entry that breaks one of those rules; the message names the entry, never
    /// a digest or the token.
    pub fn check_admin_operators(&self) -> anyhow::Result<()> {
        crate::operators::check_operators(
            &self.admin.operators,
            self.admin
                .token
                .as_deref()
                .map(crate::operators::token_sha256),
            false,
        )
    }

    /// Startup check of `[audit.retention]`, which needs the other sections: with `prune`
    /// other than `"off"`, refuse `sqlite_path = ":memory:"`, a log without `[audit.sink]`
    /// (the anchor must leave the host, ADR-0015), and a `min_age_seconds` below the run-state
    /// retentions (`[leases] retention_seconds + run_state_retention_seconds`, each term only
    /// when not 0, and `user_window_retention_seconds`), so that a record is never pruned
    /// before the run state that might need it. `batch_rows` is checked whatever `prune` is.
    /// The keys of `"auto"` (`keep_seconds`, `interval_seconds`, `archive_dir`,
    /// `max_entries_per_run`) are refused with another mode. With `"auto"`, `archive_dir` must
    /// be an existing directory a file can be written in (a probe file is created and
    /// removed); without it, a warning says the records are deleted without a copy.
    ///
    /// # Errors
    ///
    /// The message names the setting and the bound.
    pub fn check_retention(&self) -> anyhow::Result<()> {
        let r = &self.audit.retention;
        if !(1..=MAX_PRUNE_BATCH_ROWS).contains(&r.batch_rows) {
            anyhow::bail!(
                "[audit.retention] batch_rows must be between 1 and {MAX_PRUNE_BATCH_ROWS}, not {}",
                r.batch_rows
            );
        }
        if r.min_age_seconds > MAX_PRUNE_MIN_AGE_SECONDS {
            anyhow::bail!(
                "[audit.retention] min_age_seconds must be at most {MAX_PRUNE_MIN_AGE_SECONDS} \
                 (100 years), not {}",
                r.min_age_seconds
            );
        }
        if r.prune != PruneMode::Auto {
            for (key, set) in [
                ("keep_seconds", r.keep_seconds.is_some()),
                ("interval_seconds", r.interval_seconds.is_some()),
                ("archive_dir", r.archive_dir.is_some()),
                ("max_entries_per_run", r.max_entries_per_run.is_some()),
            ] {
                if set {
                    anyhow::bail!(
                        "[audit.retention] {key} is only for prune = \"auto\", and prune is \"{}\": \
                         remove it, or set prune = \"auto\"",
                        r.prune
                    );
                }
            }
        }
        if r.prune == PruneMode::Off {
            return Ok(());
        }
        if self.leases.retention_seconds == 0 {
            tracing::warn!(
                "[audit.retention] prune = \"{}\" with [leases] retention_seconds = 0: every \
                 lease tree stays in the registry, so the prune_live_run guard refuses any \
                 boundary at or above the first record of a chain that was ever issued; set \
                 retention_seconds to let old trees go",
                r.prune
            );
        }
        // On Postgres the log is the database's, whatever `sqlite_path` says.
        if !self.store.is_postgres() && self.audit.sqlite_path == ":memory:" {
            anyhow::bail!(
                "[audit.retention] prune = \"{}\" needs a file: [audit] sqlite_path is \
                 \":memory:\", which keeps nothing to prune",
                r.prune
            );
        }
        if self.audit.sink.is_none() {
            anyhow::bail!(
                "[audit.retention] prune = \"{}\" needs [audit.sink]: the signed anchor of a \
                 prune must be shipped off the host with the checkpoints",
                r.prune
            );
        }
        let runs = self
            .leases
            .retention_seconds
            .saturating_add(self.leases.run_state_retention_seconds);
        let floor = runs.max(self.leases.user_window_retention_seconds);
        if r.min_age_seconds < floor {
            anyhow::bail!(
                "[audit.retention] min_age_seconds = {} is below the run-state retention of \
                 [leases] ({floor}: retention_seconds + run_state_retention_seconds = {runs}, \
                 user_window_retention_seconds = {}): a record could be pruned while run state \
                 still points to it. Use at least {floor}",
                r.min_age_seconds,
                self.leases.user_window_retention_seconds
            );
        }
        if r.prune == PruneMode::Auto {
            let Some(keep) = r.keep_seconds else {
                anyhow::bail!(
                    "[audit.retention] prune = \"auto\" needs keep_seconds: how old, in seconds, \
                     an entry must be before the server prunes it (for example 7776000, 90 days)"
                );
            };
            let least = r.min_age_seconds.max(MIN_AUTO_KEEP_SECONDS);
            if keep < least {
                anyhow::bail!(
                    "[audit.retention] keep_seconds = {keep} is below {least}: it must be at least \
                     min_age_seconds ({}) and at least a day ({MIN_AUTO_KEEP_SECONDS})",
                    r.min_age_seconds
                );
            }
            if keep > MAX_PRUNE_MIN_AGE_SECONDS {
                anyhow::bail!(
                    "[audit.retention] keep_seconds must be at most {MAX_PRUNE_MIN_AGE_SECONDS} \
                     (100 years), not {keep}"
                );
            }
            if let Some(i) = r.interval_seconds {
                if !(1..=MAX_AUTO_INTERVAL_SECONDS).contains(&i) {
                    anyhow::bail!(
                        "[audit.retention] interval_seconds must be between 1 and \
                         {MAX_AUTO_INTERVAL_SECONDS} (a day), not {i}"
                    );
                }
            }
            if r.max_entries_per_run == Some(0) {
                anyhow::bail!("[audit.retention] max_entries_per_run must be at least 1");
            }
            match &r.archive_dir {
                Some(dir) => check_archive_dir(dir)?,
                None => tracing::warn!(
                    "[audit.retention] prune = \"auto\" without archive_dir: automatic pruning \
                     deletes audit records without keeping a copy of them. The shipped anchors \
                     prove what was pruned, not what it said. Set archive_dir to keep each \
                     pruned prefix as an export file"
                ),
            }
        }
        Ok(())
    }

    /// Apply environment overrides: [`ADMIN_TOKEN_ENV`] replaces `[admin] token`.
    pub fn apply_env(&mut self) {
        if let Some(t) = std::env::var(ADMIN_TOKEN_ENV)
            .ok()
            .filter(|t| !t.is_empty())
        {
            self.admin.token = Some(t);
        }
    }

    /// Parse TOML text.
    ///
    /// # Errors
    ///
    /// When `text` is not TOML or does not match the config's shape (an unknown key, a wrong type,
    /// a missing required field).
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// Parse TOML text, then apply the `ATTENUO__<SECTION>__<KEY>` overrides found in `env`
    /// (name and value pairs, normally [`std::env::vars_os`]). Returns the keys that were
    /// overridden, which the server logs by name. Every other variable in `env` is ignored,
    /// including `ATTENUO_ADMIN_TOKEN` and `ATTENUO_LOG_FORMAT`, which keep applying where they
    /// did ([`apply_env`](Self::apply_env), [`crate::logging::LoggingSection::resolve_format`]).
    ///
    /// # Errors
    ///
    /// As [`from_toml`](Self::from_toml) for the text. For the variables: one names no
    /// overridable key (unknown, a list, a table of names, an array of tables, an optional
    /// section the file lacks, or a `[dev]` key), has a value that is empty or does not parse
    /// as the key's type, sets the same key as another variable, or sets `[admin] token` or
    /// `[logging] format` while `ATTENUO_ADMIN_TOKEN` or `ATTENUO_LOG_FORMAT` is set too. The
    /// message names every such variable and none of their values.
    pub fn from_toml_with_env<I, K, V>(
        text: &str,
        env: I,
    ) -> anyhow::Result<(Self, Vec<EnvOverride>)>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<std::ffi::OsString>,
        V: Into<std::ffi::OsString>,
    {
        let base = Self::from_toml(text)?;
        let file: toml::Table = text.parse()?;
        overrides::apply(file, base, env)
    }

    /// Read and parse a file.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, or as [`from_toml`](Self::from_toml); the message names the
    /// path, and the line and key of a TOML error without quoting the file. The path is kept
    /// as [`source_path`](Self::source_path).
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading config {}: {e}", path.display()))?;
        let mut config = Self::from_toml_quiet(&text)
            .map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        config.source_path = Some(path.to_path_buf());
        Ok(config)
    }

    /// [`from_toml`](Self::from_toml) for a file the server starts from: a TOML error names
    /// its line and key and never quotes the file ([`toml_error_text`]), as at a reload, so a
    /// secret written on a line the parser refuses (an inline `secret` under
    /// `[upstreams.credential]`, say) does not end up in the start-up error.
    fn from_toml_quiet(text: &str) -> anyhow::Result<Self> {
        toml::from_str(text).map_err(|e| anyhow::anyhow!(toml_error_text(text, &e)))
    }

    /// Read and parse a file, then apply the environment overrides in `env`, as
    /// [`from_toml_with_env`](Self::from_toml_with_env).
    ///
    /// # Errors
    ///
    /// When the file cannot be read or parsed (the message names the path), or as
    /// [`from_toml_with_env`](Self::from_toml_with_env) for the variables.
    pub fn load_with_env<I, K, V>(path: &Path, env: I) -> anyhow::Result<(Self, Vec<EnvOverride>)>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<std::ffi::OsString>,
        V: Into<std::ffi::OsString>,
    {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading config {}: {e}", path.display()))?;
        let base = Self::from_toml_quiet(&text)
            .map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        let file: toml::Table = text.parse().map_err(|e| {
            anyhow::anyhow!("parsing {}: {}", path.display(), toml_error_text(&text, &e))
        })?;
        let (mut config, applied) = overrides::apply(file, base, env)?;
        config.source_path = Some(path.to_path_buf());
        Ok((config, applied))
    }
}

/// Start-up check of `[audit.retention] archive_dir`: it exists, is a directory, and a file
/// can be created, written, flushed and removed in it.
fn check_archive_dir(dir: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Write;

    let shown = dir.display();
    let meta = std::fs::metadata(dir).map_err(|e| {
        anyhow::anyhow!("[audit.retention] archive_dir {shown} cannot be used: {e}")
    })?;
    if !meta.is_dir() {
        anyhow::bail!("[audit.retention] archive_dir {shown} is not a directory");
    }
    let probe = dir.join(format!(".attenuo-archive-probe-{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut f| {
            f.write_all(b"probe\n")?;
            f.sync_all()
        });
    let _ = std::fs::remove_file(&probe);
    written.map_err(|e| {
        anyhow::anyhow!(
            "[audit.retention] archive_dir {shown} is not writable: {e}; the automatic prune \
             writes each pruned prefix there before it prunes"
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            tracing::warn!(
                "[audit.retention] archive_dir {shown} is writable by its group or by everyone \
                 (mode {:o}): another account could put files there or remove the archives. \
                 Make it writable by the server's account only",
                meta.permissions().mode() & 0o7777
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A tenant's notifier follows the export rule: `https://`, or plain `http://` to a
    /// literal loopback address only (a name, `localhost` included, can resolve anywhere).
    /// The platform's keeps its rule (plain `http://` to another host is a warning).
    #[test]
    fn a_tenants_notifier_url_is_https_or_a_literal_loopback_address() {
        use super::{ForApprovals, NotifySection};
        for ok in [
            "https://hook.example/n",
            "http://127.0.0.1:8080/n",
            "http://127.9.9.9/n",
            "http://[::1]:9/n",
        ] {
            NotifySection::<ForApprovals>::with_url(ok)
                .validate_for_tenant()
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for refused in [
            "http://hook.example/n",
            "HTTP://hook.example/n",
            "http://localhost:8080/n",
            "http://10.0.0.5/n",
        ] {
            let n = NotifySection::<ForApprovals>::with_url(refused);
            let e = n.validate_for_tenant().unwrap_err().to_string();
            assert!(e.contains("must be https://"), "{refused}: {e}");
            n.validate().unwrap();
        }
    }

    #[test]
    fn prefix_on_a_path_argument_in_root_grants_is_a_warning_not_an_error() {
        let text = r#"
            [server]
            listen = "127.0.0.1:0"

            [[root_grants]]
            issuer = "https://idp.example"
            agent = "coder"
            capabilities = [
                "fs:list",
                { server = "fs", tool = "read_file", constraints = { path = { op = "prefix", value = "/workspace/" } } },
                { server = "fs", tool = "write_file", constraints = { path = { op = "path_prefix", value = "/workspace/" } } },
                { server = "web", tool = "fetch", constraints = { url = { op = "prefix", value = "https://a.example/" } } },
            ]
        "#;
        let cfg = Config::from_toml(text).unwrap();
        cfg.check_server_names().unwrap();
        let warnings = cfg.root_grant_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("[[root_grants]] fs:read_file argument \"path\": `prefix`"),
            "{warnings:?}"
        );
        // A malformed `path_prefix` is a config error, like a malformed range.
        let bad = text.replace(
            r#"op = "path_prefix", value = "/workspace/""#,
            r#"op = "path_prefix", value = "/workspace/../etc""#,
        );
        let err = Config::from_toml(&bad).unwrap_err().to_string();
        assert!(
            err.contains("a path_prefix constraint's path holds a `.` or `..` segment"),
            "{err}"
        );
    }

    #[test]
    fn proxy_limits_have_defaults_and_refuse_zero_sr36() {
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.proxy.max_upstream_body_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.proxy.max_request_body_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.proxy.session_ttl_seconds, 3600);
        assert_eq!(cfg.proxy.max_sessions, 100_000);
        assert_eq!(cfg.proxy.max_sessions_per_principal, 64);
        assert_eq!(cfg.proxy.max_streams, 4_096);
        assert_eq!(cfg.proxy.max_streams_per_principal, 128);
        cfg.proxy.check_limits().unwrap();
        let applied = cfg.proxy.apply(attenuo_proxy::ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
        ));
        assert_eq!(applied.max_sessions, 100_000);
        assert_eq!(applied.max_sessions_per_principal, 64);
        let streams = "[proxy]\nmax_streams = 20\nmax_streams_per_principal = 7\n";
        let applied = Config::from_toml(streams).unwrap().proxy.apply(applied);
        assert_eq!(applied.max_streams, 20);
        assert_eq!(applied.max_streams_per_principal, 7);
        for key in [
            "max_upstream_body_bytes",
            "max_request_body_bytes",
            "session_ttl_seconds",
            "max_sessions",
            "max_sessions_per_principal",
            "max_streams",
            "max_streams_per_principal",
        ] {
            let cfg = Config::from_toml(&format!("[proxy]\n{key} = 0\n")).unwrap();
            let err = cfg.proxy.check_limits().unwrap_err().to_string();
            assert!(err.contains(&format!("{key} ")), "{err}");
        }
    }

    #[test]
    fn list_filter_defaults_to_capabilities_and_refuses_unknown_values() {
        use attenuo_proxy::ListFilterMode;
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.proxy.list_filter, ListFilterMode::Capabilities);
        let proxy = cfg.proxy.apply(attenuo_proxy::ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
        ));
        assert_eq!(proxy.list_filter, ListFilterMode::Capabilities);
        for (text, mode) in [
            ("capabilities", ListFilterMode::Capabilities),
            ("policy", ListFilterMode::Policy),
        ] {
            let cfg = Config::from_toml(&format!("[proxy]\nlist_filter = \"{text}\"\n")).unwrap();
            assert_eq!(cfg.proxy.list_filter, mode);
            let proxy = cfg.proxy.apply(attenuo_proxy::ProxyConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
            ));
            assert_eq!(proxy.list_filter, mode);
        }
        for bad in ["\"Policy\"", "\"cedar\"", "\"\"", "true"] {
            let err = Config::from_toml(&format!("[proxy]\nlist_filter = {bad}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("list_filter") || err.contains("variant"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn require_listed_tools_defaults_to_on_sr25() {
        assert!(Config::from_toml("").unwrap().proxy.require_listed_tools);
        assert!(
            !Config::from_toml("[proxy]\nrequire_listed_tools = false\n")
                .unwrap()
                .proxy
                .require_listed_tools
        );
    }

    #[test]
    fn proxy_stream_recheck_defaults_to_two_seconds_and_refuses_zero() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(
            cfg.proxy.stream_recheck().unwrap(),
            std::time::Duration::from_secs(2)
        );
        let cfg = super::Config::from_toml("[proxy]\nstream_recheck_seconds = 5\n").unwrap();
        assert_eq!(
            cfg.proxy.stream_recheck().unwrap(),
            std::time::Duration::from_secs(5)
        );
        let cfg = super::Config::from_toml("[proxy]\nstream_recheck_seconds = 0\n").unwrap();
        assert!(cfg.proxy.stream_recheck().is_err());
    }

    #[test]
    fn proxy_record_window_defaults_and_bounds() {
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.proxy.record_window_seconds, 60);
        assert_eq!(cfg.proxy.record_window_max_keys, 10_000);
        let (window, max_keys) = cfg.proxy.record_window().unwrap();
        assert_eq!(window, attenuo_proxy::records::DEFAULT_RECORD_WINDOW);
        assert_eq!(
            max_keys,
            attenuo_proxy::records::DEFAULT_RECORD_WINDOW_MAX_KEYS
        );
        let applied = cfg.proxy.apply(attenuo_proxy::ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
        ));
        assert_eq!(applied.record_window, std::time::Duration::from_secs(60));
        assert_eq!(applied.record_window_max_keys, 10_000);

        for (toml, secs, keys) in [
            (
                "record_window_seconds = 5\nrecord_window_max_keys = 500\n",
                5,
                500,
            ),
            (
                "record_window_seconds = 1\nrecord_window_max_keys = 100\n",
                1,
                100,
            ),
            (
                "record_window_seconds = 3600\nrecord_window_max_keys = 1000000\n",
                3600,
                1_000_000,
            ),
        ] {
            let cfg = Config::from_toml(&format!("[proxy]\n{toml}")).unwrap();
            assert_eq!(
                cfg.proxy.record_window().unwrap(),
                (std::time::Duration::from_secs(secs), keys)
            );
            let applied = cfg.proxy.apply(attenuo_proxy::ProxyConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
            ));
            assert_eq!(
                (applied.record_window, applied.record_window_max_keys),
                (std::time::Duration::from_secs(secs), keys)
            );
        }

        for (line, expect) in [
            (
                "record_window_seconds = 0",
                "[proxy] record_window_seconds must be between 1 and 3600, not 0",
            ),
            (
                "record_window_seconds = 3601",
                "[proxy] record_window_seconds must be between 1 and 3600, not 3601",
            ),
            (
                "record_window_max_keys = 0",
                "[proxy] record_window_max_keys must be between 100 and 1000000, not 0",
            ),
            (
                "record_window_max_keys = 99",
                "[proxy] record_window_max_keys must be between 100 and 1000000, not 99",
            ),
            (
                "record_window_max_keys = 1000001",
                "[proxy] record_window_max_keys must be between 100 and 1000000, not 1000001",
            ),
        ] {
            let cfg = Config::from_toml(&format!("[proxy]\n{line}\n")).unwrap();
            let err = cfg.proxy.record_window().unwrap_err().to_string();
            assert_eq!(err, expect);
        }
        // Not a whole non-negative number: the parse error names the key.
        for line in [
            "record_window_seconds = \"60\"",
            "record_window_seconds = 1.5",
            "record_window_seconds = -1",
            "record_window_max_keys = \"many\"",
        ] {
            let err = Config::from_toml(&format!("[proxy]\n{line}\n"))
                .unwrap_err()
                .to_string();
            let key = line.split(' ').next().unwrap();
            assert!(err.contains(key), "{line}: {err}");
        }
    }

    #[test]
    fn session_retention_defaults_to_a_day_and_zero_turns_it_off() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(
            cfg.leases.session_retention(),
            Some(time::Duration::hours(24))
        );
        let cfg = super::Config::from_toml("[leases]\nsession_retention_seconds = 7200\n").unwrap();
        assert_eq!(
            cfg.leases.session_retention(),
            Some(time::Duration::hours(2))
        );
        let cfg = super::Config::from_toml("[leases]\nsession_retention_seconds = 0\n").unwrap();
        assert_eq!(cfg.leases.session_retention(), None);
        assert!(super::Config::from_toml("[leases]\nsession_retention = 1\n").is_err());
    }

    #[test]
    fn lease_retention_defaults_to_a_week_and_zero_turns_it_off() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(cfg.leases.retention(), Some(time::Duration::weeks(1)));
        assert_eq!(cfg.leases.retention_seconds, 604_800);
        // Independent of the session retention.
        let cfg = super::Config::from_toml(
            "[leases]\nretention_seconds = 172800\nsession_retention_seconds = 0\n",
        )
        .unwrap();
        assert_eq!(cfg.leases.retention(), Some(time::Duration::days(2)));
        assert_eq!(cfg.leases.session_retention(), None);
        let cfg = super::Config::from_toml("[leases]\nretention_seconds = 0\n").unwrap();
        assert_eq!(cfg.leases.retention(), None);
        assert_eq!(
            cfg.leases.session_retention(),
            Some(time::Duration::hours(24))
        );
        assert!(super::Config::from_toml("[leases]\nretention = 1\n").is_err());
    }

    #[test]
    fn user_window_retention_defaults_to_35_days_and_refuses_less_than_a_day() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(
            cfg.leases.user_window_retention().unwrap(),
            Some(time::Duration::days(35))
        );
        let cfg =
            super::Config::from_toml("[leases]\nuser_window_retention_seconds = 0\n").unwrap();
        assert_eq!(cfg.leases.user_window_retention().unwrap(), None);
        let cfg =
            super::Config::from_toml("[leases]\nuser_window_retention_seconds = 86400\n").unwrap();
        assert_eq!(
            cfg.leases.user_window_retention().unwrap(),
            Some(time::Duration::days(1))
        );
        let cfg =
            super::Config::from_toml("[leases]\nuser_window_retention_seconds = 86399\n").unwrap();
        let err = cfg.leases.user_window_retention().unwrap_err().to_string();
        assert!(err.contains("below a day"), "{err}");
    }

    #[test]
    fn run_state_retention_defaults_to_thirty_days_and_zero_turns_it_off() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(
            cfg.leases.run_state_retention(),
            Some(time::Duration::days(30))
        );
        assert_eq!(cfg.leases.run_state_retention_seconds, 2_592_000);
        // Independent of the lease and session retentions.
        let cfg = super::Config::from_toml(
            "[leases]\nrun_state_retention_seconds = 86400\nretention_seconds = 0\n",
        )
        .unwrap();
        assert_eq!(
            cfg.leases.run_state_retention(),
            Some(time::Duration::days(1))
        );
        assert_eq!(cfg.leases.retention(), None);
        assert_eq!(
            cfg.leases.session_retention(),
            Some(time::Duration::hours(24))
        );
        let cfg = super::Config::from_toml("[leases]\nrun_state_retention_seconds = 0\n").unwrap();
        assert_eq!(cfg.leases.run_state_retention(), None);
        assert_eq!(cfg.leases.retention(), Some(time::Duration::weeks(1)));
        assert!(super::Config::from_toml("[leases]\nrun_state_retention = 1\n").is_err());
    }

    #[test]
    fn lease_maintenance_defaults_and_bounds() {
        let cfg = super::Config::from_toml("").unwrap();
        assert_eq!(cfg.leases.maintenance_interval_seconds, 60);
        assert_eq!(cfg.leases.maintenance_batch_rows, 1_000);
        assert_eq!(cfg.leases.maintenance_max_passes, 100);
        let m = cfg.leases.maintenance().unwrap();
        assert_eq!(m, super::LeaseMaintenance::default());
        assert_eq!(m.interval, std::time::Duration::from_secs(60));
        assert_eq!((m.batch_rows, m.max_passes), (1_000, 100));

        let cfg = super::Config::from_toml(
            "[leases]\nmaintenance_interval_seconds = 1\nmaintenance_batch_rows = 100000\n\
             maintenance_max_passes = 10000\n",
        )
        .unwrap();
        let m = cfg.leases.maintenance().unwrap();
        assert_eq!(m.interval, std::time::Duration::from_secs(1));
        assert_eq!((m.batch_rows, m.max_passes), (100_000, 10_000));
        let cfg = super::Config::from_toml(
            "[leases]\nmaintenance_batch_rows = 1\nmaintenance_max_passes = 1\n",
        )
        .unwrap();
        assert_eq!(
            (
                cfg.leases.maintenance().unwrap().batch_rows,
                cfg.leases.maintenance().unwrap().max_passes
            ),
            (1, 1)
        );

        for (line, expect) in [
            (
                "maintenance_interval_seconds = 0",
                "[leases] maintenance_interval_seconds must be at least 1",
            ),
            (
                "maintenance_batch_rows = 0",
                "[leases] maintenance_batch_rows must be between 1 and 100000, not 0",
            ),
            (
                "maintenance_batch_rows = 100001",
                "[leases] maintenance_batch_rows must be between 1 and 100000, not 100001",
            ),
            (
                "maintenance_max_passes = 0",
                "[leases] maintenance_max_passes must be between 1 and 10000, not 0",
            ),
            (
                "maintenance_max_passes = 10001",
                "[leases] maintenance_max_passes must be between 1 and 10000, not 10001",
            ),
        ] {
            let cfg = super::Config::from_toml(&format!("[leases]\n{line}\n")).unwrap();
            let err = cfg.leases.maintenance().unwrap_err().to_string();
            assert_eq!(err, expect);
        }
        // Negative figures do not parse.
        assert!(super::Config::from_toml("[leases]\nmaintenance_batch_rows = -1\n").is_err());
    }

    use super::*;

    /// The `[limits]` defaults: a cap, the three deadlines, and every rate limit off.
    /// `prune = "auto"`: what it needs (everything `"manual"` needs, and `keep_seconds`), the
    /// bounds of its two keys, and that the two keys refuse to start with another mode.
    #[test]
    fn audit_retention_auto_startup_checks() {
        let auto = |extra: &str| {
            Config::from_toml(&format!(
                "[audit]\nsqlite_path = \"/var/lib/attenuo/a.sqlite\"\n\
                 [audit.sink]\nkind = \"file\"\npath = \"/mnt/s/c.jsonl\"\n\
                 [audit.retention]\nprune = \"auto\"\n{extra}"
            ))
            .unwrap()
        };
        let refused = |c: Config, needle: &str| {
            let e = c.check_retention().unwrap_err().to_string();
            assert!(e.contains(needle), "{needle}: {e}");
        };
        let c = auto("keep_seconds = 7776000\n");
        c.check_retention().unwrap();
        let r = &c.audit.retention;
        assert_eq!(r.prune, PruneMode::Auto);
        assert!(r.allows_prune());
        assert_eq!(r.keep(), Some(time::Duration::days(90)));
        assert_eq!(r.interval(), std::time::Duration::from_secs(3600));
        // keep_seconds is required.
        refused(auto(""), "needs keep_seconds");
        // At least min_age_seconds, and at least a day.
        refused(auto("keep_seconds = 7775999\n"), "at least min_age_seconds");
        let mut c = auto("keep_seconds = 86399\n");
        c.audit.retention.min_age_seconds = 1;
        c.leases.retention_seconds = 1;
        c.leases.run_state_retention_seconds = 0;
        c.leases.user_window_retention_seconds = 0;
        refused(c.clone(), "at least a day");
        c.audit.retention.keep_seconds = Some(86_400);
        c.check_retention().unwrap();
        refused(
            auto("keep_seconds = 3153600001\nmin_age_seconds = 7776000\n"),
            "at most 3153600000",
        );
        // The interval: 1 to a day.
        auto("keep_seconds = 7776000\ninterval_seconds = 1\n")
            .check_retention()
            .unwrap();
        refused(
            auto("keep_seconds = 7776000\ninterval_seconds = 0\n"),
            "interval_seconds must be between 1 and 86400",
        );
        refused(
            auto("keep_seconds = 7776000\ninterval_seconds = 86401\n"),
            "interval_seconds must be between 1 and 86400",
        );
        // Everything "manual" refuses, "auto" refuses too.
        let mut c = auto("keep_seconds = 7776000\n");
        c.audit.sink = None;
        refused(c, "needs [audit.sink]");
        let mut c = auto("keep_seconds = 7776000\n");
        c.audit.sqlite_path = ":memory:".into();
        refused(c, ":memory:");
        // On Postgres the log is the database's: the default `:memory:` is no refusal.
        let mut c = auto("keep_seconds = 7776000\n");
        c.audit.sqlite_path = ":memory:".into();
        c.store.backend = StoreBackend::Postgres;
        c.check_retention().unwrap();
        // The two keys with another mode refuse to start, so a typo in `prune` is not a
        // silent "never pruned".
        for mode in ["off", "manual"] {
            for key in [
                "keep_seconds = 7776000",
                "interval_seconds = 60",
                "archive_dir = \"/tmp\"",
                "max_entries_per_run = 10",
            ] {
                let c = Config::from_toml(&format!(
                    "[audit]\nsqlite_path = \"/var/lib/attenuo/a.sqlite\"\n\
                     [audit.sink]\nkind = \"file\"\npath = \"/mnt/s/c.jsonl\"\n\
                     [audit.retention]\nprune = \"{mode}\"\n{key}\n"
                ))
                .unwrap();
                refused(c, "is only for prune = \"auto\"");
            }
        }
        // Not "auto": no keep window.
        assert_eq!(RetentionSection::default().keep(), None);
        // max_entries_per_run: at least 1, default a million.
        assert_eq!(
            auto("keep_seconds = 7776000\n")
                .audit
                .retention
                .max_entries_per_run(),
            DEFAULT_AUTO_MAX_ENTRIES_PER_RUN
        );
        refused(
            auto("keep_seconds = 7776000\nmax_entries_per_run = 0\n"),
            "max_entries_per_run must be at least 1",
        );
        // archive_dir: an existing, writable directory; the probe file is gone after.
        let dir = tempfile::tempdir().unwrap();
        let with_dir = |p: &std::path::Path| {
            let mut c = auto("keep_seconds = 7776000\n");
            c.audit.retention.archive_dir = Some(p.to_path_buf());
            c
        };
        with_dir(dir.path()).check_retention().unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        refused(with_dir(&dir.path().join("missing")), "cannot be used");
        let file = dir.path().join("a-file");
        std::fs::write(&file, "x").unwrap();
        refused(with_dir(&file), "is not a directory");
    }

    /// `prune = "auto"` without `archive_dir` starts, with a warning that the records are
    /// deleted without a copy; with `archive_dir` it does not warn so.
    #[test]
    fn audit_retention_auto_without_archive_dir_warns() {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logged = |c: &Config| {
            let buf = Buf::default();
            let w = buf.clone();
            let sub = tracing_subscriber::fmt()
                .with_writer(move || w.clone())
                .with_ansi(false)
                .finish();
            // A second dispatcher that lives as long as the process. Without it, a
            // test's dispatcher can be the only one when another test drops its own,
            // and tracing's cached callsite interest and max level, rebuilt from the
            // dispatchers alive at that moment, can then leave this test's events off.
            static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
            KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
            tracing::subscriber::with_default(sub, || c.check_retention().unwrap());
            let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
            text
        };
        let mut c = Config::from_toml(
            "[audit]\nsqlite_path = \"/var/lib/attenuo/a.sqlite\"\n\
             [audit.sink]\nkind = \"file\"\npath = \"/mnt/s/c.jsonl\"\n\
             [audit.retention]\nprune = \"auto\"\nkeep_seconds = 7776000\n",
        )
        .unwrap();
        let text = logged(&c);
        assert!(text.contains("WARN"), "{text}");
        assert!(
            text.contains("deletes audit records without keeping a copy"),
            "{text}"
        );
        let dir = tempfile::tempdir().unwrap();
        c.audit.retention.archive_dir = Some(dir.path().to_path_buf());
        let text = logged(&c);
        assert!(!text.contains("without keeping a copy"), "{text}");
    }

    /// `[audit.retention]`: off by default, an unknown mode refused, and the start-up
    /// refusals of a prune setting that cannot work (ADR-0015).
    #[test]
    fn audit_retention_defaults_and_startup_refusals() {
        let cfg = Config::from_toml("").unwrap();
        let r = &cfg.audit.retention;
        assert_eq!(
            (r.prune, r.min_age_seconds, r.batch_rows),
            (PruneMode::Off, 7_776_000, 10_000)
        );
        cfg.check_retention().unwrap();
        let e = Config::from_toml("[audit.retention]\nprune = \"daily\"\n").unwrap_err();
        assert!(
            e.to_string().contains("\"off\", \"manual\" or \"auto\""),
            "{e}"
        );
        // archive_dir is a key of "auto" only.
        let e = Config::from_toml("[audit.retention]\narchive_dir = \"/a\"\n")
            .unwrap()
            .check_retention()
            .unwrap_err();
        assert!(e.to_string().contains("only for prune = \"auto\""), "{e}");
        assert!(Config::from_toml("[audit.retention]\narchive = \"/a\"\n").is_err());

        let manual = |extra: &str| {
            Config::from_toml(&format!(
                "[audit]\nsqlite_path = \"/var/lib/attenuo/a.sqlite\"\n\
                 [audit.sink]\nkind = \"file\"\npath = \"/mnt/s/c.jsonl\"\n\
                 [audit.retention]\nprune = \"manual\"\n{extra}"
            ))
            .unwrap()
        };
        manual("").check_retention().unwrap();
        // In memory: nothing to prune.
        let mut c = manual("");
        c.audit.sqlite_path = ":memory:".into();
        let e = c.check_retention().unwrap_err().to_string();
        assert!(e.contains(":memory:"), "{e}");
        // No sink: the anchor would never leave the host.
        let mut c = manual("");
        c.audit.sink = None;
        let e = c.check_retention().unwrap_err().to_string();
        assert!(e.contains("[audit.sink]"), "{e}");
        // Below the run-state retention: a week of leases plus 30 days of run state.
        let e = manual("min_age_seconds = 3196799\n")
            .check_retention()
            .unwrap_err()
            .to_string();
        assert!(e.contains("3196800"), "{e}");
        manual("min_age_seconds = 3196800\n")
            .check_retention()
            .unwrap();
        // The per-user window retention counts too, and a retention of 0 drops its term.
        let mut c = manual("min_age_seconds = 3196800\n");
        c.leases.user_window_retention_seconds = 4_000_000;
        assert!(c.check_retention().is_err());
        let mut c = manual("min_age_seconds = 3024000\n");
        c.leases.retention_seconds = 0;
        c.check_retention().unwrap();
        // batch_rows is checked whatever prune is.
        let e = Config::from_toml("[audit.retention]\nbatch_rows = 0\n")
            .unwrap()
            .check_retention()
            .unwrap_err()
            .to_string();
        assert!(e.contains("batch_rows"), "{e}");
        // So is a min_age_seconds that would not fit below the clock.
        let e = Config::from_toml("[audit.retention]\nmin_age_seconds = 9223372036854775807\n")
            .unwrap()
            .check_retention()
            .unwrap_err()
            .to_string();
        assert!(e.contains("at most 3153600000"), "{e}");
        let huge = RetentionSection {
            min_age_seconds: u64::MAX,
            ..RetentionSection::default()
        };
        assert_eq!(
            huge.min_age(),
            time::Duration::seconds(i64::try_from(MAX_PRUNE_MIN_AGE_SECONDS).unwrap())
        );
    }

    #[test]
    fn limits_defaults() {
        let l = Config::from_toml("").unwrap().limits;
        assert_eq!(
            (
                l.max_in_flight,
                l.header_read_timeout_seconds,
                l.request_body_timeout_seconds,
                l.request_timeout_seconds,
            ),
            (1_024, 30, 30, 60)
        );
        assert_eq!(
            (l.max_decisions_at_once, l.decision_wait_seconds),
            (None, 10)
        );
        assert_eq!(
            (
                l.token_requests_per_minute,
                l.token_unauthenticated_requests_per_minute,
                l.admin_failed_auth_per_minute,
                l.mcp_requests_per_minute,
                l.authzen_search_requests_per_minute,
                l.tenant_reloads_per_minute,
                l.rate_limit_max_keys,
            ),
            (0, 1_200, 60, 0, 0, 10, 10_000)
        );
        l.check().unwrap();
        // The edges of each range are accepted.
        let edges = Config::from_toml(
            "[limits]\nmax_in_flight = 0\nheader_read_timeout_seconds = 300\n\
             request_body_timeout_seconds = 1\nrequest_timeout_seconds = 3600\n\
             mcp_requests_per_minute = 1000000\nauthzen_search_requests_per_minute = 1000000\n\
             token_unauthenticated_requests_per_minute = 0\n\
             admin_failed_auth_per_minute = 1000000\n\
             rate_limit_max_keys = 100\n",
        )
        .unwrap();
        edges.limits.check().unwrap();
        let over = Config::from_toml("[limits]\nadmin_failed_auth_per_minute = 1000001\n").unwrap();
        assert!(over
            .limits
            .check()
            .unwrap_err()
            .to_string()
            .contains("admin_failed_auth_per_minute"));
    }

    /// The turns for policy work: both keys have a range, and the turns are those of the key or
    /// else twice the cores, never under four.
    #[test]
    fn the_turns_for_policy_work_follow_their_keys() {
        let limits = |text: &str| Config::from_toml(text).unwrap().limits;
        for (key, good, bad) in [
            ("max_decisions_at_once", [1, 4_096], [0, 4_097]),
            ("decision_wait_seconds", [1, 60], [0, 61]),
        ] {
            for n in good {
                limits(&format!("[limits]\n{key} = {n}\n")).check().unwrap();
            }
            for n in bad {
                let e = limits(&format!("[limits]\n{key} = {n}\n")).check();
                assert!(e.unwrap_err().to_string().contains(key), "{key} = {n}");
            }
        }
        let set = limits("[limits]\nmax_decisions_at_once = 3\ndecision_wait_seconds = 7\n");
        let turns = set.turns();
        assert_eq!((turns.free(), turns.wait().as_secs()), (3, 7));
        let cores = std::thread::available_parallelism().unwrap().get();
        assert_eq!(limits("").turns().free(), (2 * cores).max(4));
    }

    /// A thread for each request that may wait for its turn, with tenancy on alone.
    #[test]
    fn the_threads_for_blocking_work_follow_the_requests_at_once() {
        let threads = |text: &str| crate::blocking_threads(&Config::from_toml(text).unwrap());
        assert_eq!(threads(""), 512);
        assert_eq!(threads("[limits]\nmax_in_flight = 5000\n"), 512);
        let on = "[tenancy]\nenabled = true\ndirectory = \"/t\"\nkeys_directory = \"/k\"\n";
        assert_eq!(threads(on), 1_536);
        for (n, want) in [(1, 513), (9_488, 10_000), (9_489, 10_000), (0, 10_000)] {
            let text = format!("{on}[limits]\nmax_in_flight = {n}\n");
            assert_eq!(threads(&text), want, "{n}");
        }
    }

    /// The section digests an agents reload compares: the example (every section in use)
    /// serializes; a config compares equal to itself; a change in a section names that section
    /// only; the lists that have reloads of their own are left out; a section the file leaves
    /// out compares equal to one written with its defaults.
    #[test]
    fn section_digests_name_the_sections_that_differ() {
        let text = include_str!("../../../config/example.toml");
        let cfg = Config::from_toml(text).unwrap();
        let base = cfg.section_digests().unwrap();
        assert!(base
            .differing(&cfg.clone().section_digests().unwrap())
            .is_empty());
        let mut other = cfg.clone();
        other
            .agents
            .push(AgentConfig::with_secret_sha256("x", "0".repeat(64)));
        other.peps.clear();
        other.admin.operators.clear();
        other.issuer.private_key_pem_path = Some("/elsewhere/issuer.pem".into());
        other.issuer.previous_key_paths = vec!["/elsewhere/old.pem".into()];
        other.issuer.previous_audit_key_paths = vec!["/elsewhere/older.pem".into()];
        other.issuer.dropped_audit_kids = vec!["A".repeat(22)];
        assert!(base.differing(&other.section_digests().unwrap()).is_empty());
        other.server.public_url = Some("https://other.example".into());
        other.root_grants.clear();
        other.admin.token = Some("another".into());
        assert_eq!(
            base.differing(&other.section_digests().unwrap()),
            ["[[root_grants]]", "[admin]", "[server]"]
        );
        let empty = Config::from_toml("").unwrap().section_digests().unwrap();
        let spelled = Config::from_toml("[limits]\n[leases]\n").unwrap();
        assert!(empty
            .differing(&spelled.section_digests().unwrap())
            .is_empty());
        // What a sink sends of a sealed record is part of `[audit]`; written with its default
        // it changes nothing.
        let sink = |content: &str| {
            let text = format!(
                "[[audit.export]]\nname = \"s\"\nformat = \"webhook\"\n\
                 url = \"https://siem.example/\"\n{content}"
            );
            let cfg = Config::from_toml(&text).unwrap();
            cfg.section_digests().unwrap()
        };
        let without = sink("");
        let differs = |content| without.differing(&sink(content));
        assert!(differs("content = \"opened\"").is_empty());
        assert_eq!(differs("content = \"sealed\""), ["[audit]"]);
        assert_eq!(differs("content = \"both\""), ["[audit]"]);
    }

    /// A reload's parse names the line of a TOML error and never quotes it.
    #[test]
    fn reparse_does_not_quote_the_file() {
        let text = "[admin]\ntoken = \"a-secret-token-0123456789abcdef\"\n[[agents]\n";
        let err = format!(
            "{:#}",
            Config::reparse(text, std::iter::empty::<(String, String)>()).unwrap_err()
        );
        assert!(err.contains("line 3"), "{err}");
        assert!(!err.contains("a-secret-token"), "{err}");
        let shape = "[admin]\ntoken = \"a-secret-token-0123456789abcdef\"\n[[agents]]\nid = 1\n";
        let err = format!(
            "{:#}",
            Config::reparse(shape, std::iter::empty::<(String, String)>()).unwrap_err()
        );
        assert!(err.contains("line 4"), "{err}");
        assert!(!err.contains("a-secret-token"), "{err}");
    }

    /// A value the deserializer refused is never repeated: not a string of the wrong type, not
    /// an unknown variant, not a string inside a list. The key, the table and the expected type
    /// stay.
    #[test]
    fn toml_error_text_never_repeats_a_value() {
        let parse = |text: &str| {
            format!(
                "{:#}",
                Config::reparse(text, std::iter::empty::<(String, String)>()).unwrap_err()
            )
        };
        for (text, want) in [
            (
                "[limits]\nmax_in_flight = \"s3cret-hunter2-wrong-type\"\n",
                "(line 2, key `max_in_flight` in [limits]): invalid type: string \"…\", expected",
            ),
            (
                "[token]\nactor_auth = \"s3cret-hunter2-variant\"\n",
                "(line 2, key `actor_auth` in [token]): unknown variant `…`, expected one of",
            ),
            (
                "[server]\nlisten = [\"s3cret-hunter2-in-a-list\"]\n",
                "(line 2, key `listen` in [server]): invalid type: sequence",
            ),
            (
                "[server]\nlisten = 's3cret-hunter2-literal'\n",
                "(line 2, key `listen` in [server]):",
            ),
        ] {
            let err = parse(text);
            assert!(err.contains(want), "{want}: {err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    /// The table that misses a key is the one that the message names, not the one above it.
    #[test]
    fn a_missing_key_is_named_with_its_table() {
        let roles = "[admin_ui.oidc]\nissuer = \"https://idp.example.com\"\nclient_id = \"c\"\n\
             client_secret_file = \"f\"\nredirect_uri = \"http://localhost:9101/admin/ui/callback\"\n\
             [[admin_ui.oidc.roles]]\nclaim = \"groups\"\nvalue = \"a\"\nrole = \"admin\"\n";
        let scim = "[admin_ui.scim] # the provider\nlisten = \"127.0.0.1:9104\"\nname = \"idp\"\n\
             join_claim = \"oid\"\n";
        let tokens = "[[admin_ui.scim.tokens]]\nexpires_at = \"2027-01-31T00:00:00Z\"\n";
        for (text, want) in [
            (
                format!("{roles}{scim}"),
                "(line 10, in [admin_ui.scim]): missing field `unknown_accounts`",
            ),
            (
                format!("{roles}{scim}unknown_accounts = \"refuse\"\n{tokens}"),
                "(line 15, in [[admin_ui.scim.tokens]]): missing field `token_sha256`",
            ),
            // In one line, the key and the table above it say where.
            (
                "[audit]\n[admin_ui]\nscim = { name = \"s3cret-hunter2\" }\n".into(),
                "(line 3, key `scim` in [admin_ui]): missing field",
            ),
        ] {
            let err = Config::reparse(&text, std::iter::empty::<(String, String)>()).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(want), "{want}: {err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn redact_quoted_blanks_each_string() {
        assert_eq!(
            redact_quoted(r#"invalid type: string "a\"b", expected "c" or `d`"#),
            r#"invalid type: string "…", expected "…" or `d`"#
        );
        assert_eq!(redact_quoted("no quotes"), "no quotes");
        assert_eq!(redact_quoted("open \"never closed"), "open \"…");
    }

    /// `SectionDigests` prints its section names, never a digest.
    #[test]
    fn section_digests_debug_names_only() {
        let cfg = Config::from_toml("[admin]\ntoken = \"t-0123456789abcdef0123456789\"\n").unwrap();
        let shown = format!("{:?}", cfg.section_digests().unwrap());
        assert!(shown.contains("admin"), "{shown}");
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "{shown}");
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config/example.toml");
        let cfg = Config::from_toml(text).unwrap();
        assert_eq!(cfg.server.listen, "127.0.0.1:8080".parse().unwrap());
        // The example spells out the `[limits]` defaults.
        assert_eq!(cfg.limits, LimitsSection::default());
        cfg.limits.check().unwrap();
        assert_eq!(cfg.upstreams.len(), 1);
        assert!(
            cfg.admin.token.is_none(),
            "the example ships no admin token (SR-15)"
        );
        let catalog = cfg.policy.load_catalog().unwrap();
        assert!(catalog.get("github", "read_file").readonly);
        let fetch = catalog.get("web", "fetch");
        assert!(fetch.readonly && fetch.has_outbound());
        assert_eq!(fetch.outbound, vec!["url#host".to_string()]);
        assert!(!cfg.root_grants.is_empty());
        capability_set(&cfg.root_grants[0].capabilities).unwrap();
        assert_eq!(cfg.idps.len(), 1);
        assert_eq!(cfg.idps[0].allowed_algs, DEFAULT_IDP_ALGS);
        assert_eq!(cfg.agents.len(), 2);
        assert!(cfg.token.require_actor_auth);
        assert_eq!(cfg.token.actor_auth, ActorAuth::Either);
        assert!(
            cfg.actor_trust.is_empty(),
            "the [[actor_trust]] examples are commented out"
        );
        assert!(!cfg.dev.allow_root_mint);
    }

    #[test]
    fn demo_configs_parse() {
        for text in [
            include_str!("../../../examples/github-leak-demo/config.toml"),
            include_str!("../../../examples/github-leak-demo/config.docker.toml"),
        ] {
            let cfg = Config::from_toml(text).unwrap();
            assert_eq!(cfg.upstreams[0].name, "github");
            assert!(
                cfg.policy
                    .load_catalog()
                    .unwrap()
                    .get("github", "read_file")
                    .readonly
            );
            capability_set(&cfg.root_grants[0].capabilities).unwrap();
        }
    }

    #[test]
    fn empty_config_takes_defaults() {
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.audit.sqlite_path, ":memory:");
        assert_eq!(cfg.audit.checkpoint_every, 1000);
        assert_eq!(cfg.audit.checkpoint_interval_seconds, 300);
        assert_eq!(cfg.audit.durability, attenuo_audit::Durability::Normal);
        assert_eq!(cfg.audit.wal_checkpoint_seconds, 5);
        assert_eq!(
            Config::from_toml("[audit]\nwal_checkpoint_seconds = 0\n")
                .unwrap()
                .audit
                .wal_checkpoint_seconds,
            0
        );
        assert_eq!(
            Config::from_toml("[audit]\ndurability = \"full\"\n")
                .unwrap()
                .audit
                .durability,
            attenuo_audit::Durability::Full
        );
        assert!(Config::from_toml("[audit]\ndurability = \"off\"\n").is_err());
        assert!(!cfg.audit.allow_network_filesystem);
        assert!(
            Config::from_toml("[audit]\nallow_network_filesystem = true\n")
                .unwrap()
                .audit
                .allow_network_filesystem
        );
        assert!(Config::from_toml("[audit]\nallow_network_filesystem = \"yes\"\n").is_err());
        assert_eq!(cfg.issuer.default_ttl_seconds, 900);
        assert!(cfg.admin.token.is_none());
        assert!(
            !cfg.dev.allow_root_mint,
            "the dev root mint is off by default"
        );
        assert!(cfg.idps.is_empty() && cfg.agents.is_empty());
        assert!(
            !cfg.authzen.allow_unsigned_chain && cfg.peps.is_empty(),
            "unsigned AuthZEN chains are off by default"
        );
        assert!(cfg.token.require_actor_auth, "actor auth is on by default");
        assert_eq!(cfg.token.actor_auth, ActorAuth::Either);
        assert!(cfg.actor_trust.is_empty());
    }

    /// `[[agents]]` and `[[peps]]` take `jwks` (an inline JWK Set) next to or instead of
    /// `secret_sha256`; `[token]` has the client assertion bounds.
    #[test]
    fn client_keys_and_assertion_settings_parse() {
        let cfg = Config::from_toml(
            r#"
            [token]
            client_assertion_max_lifetime_seconds = 120

            [[agents]]
            id = "coder"
            jwks = '''{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                       "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}'''

            [[agents]]
            id = "planner"
            secret_sha256 = "00"

            [[peps]]
            id = "gw"
            secret_sha256 = "00"
            jwks = '{"keys": []}'
            "#,
        )
        .unwrap();
        assert!(cfg.agents[0].secret_sha256.is_none());
        assert!(cfg.agents[0].jwks.as_deref().unwrap().contains("Ed25519"));
        assert!(cfg.agents[1].jwks.is_none());
        assert!(cfg.peps[0].secret_sha256.is_some() && cfg.peps[0].jwks.is_some());
        assert_eq!(cfg.token.client_assertion_max_lifetime_seconds, 120);
        assert_eq!(cfg.token.client_assertion_clock_skew_seconds, 60);
        cfg.token.check_client_assertion().unwrap();
        let d = TokenSection::default();
        assert_eq!(
            d.client_assertion_max_lifetime_seconds,
            DEFAULT_CLIENT_ASSERTION_MAX_LIFETIME_SECONDS
        );
        d.check_client_assertion().unwrap();
        for bad in [
            "[token]\nclient_assertion_max_lifetime_seconds = 0\n",
            "[token]\nclient_assertion_max_lifetime_seconds = 3601\n",
            "[token]\nclient_assertion_clock_skew_seconds = 601\n",
        ] {
            let cfg = Config::from_toml(bad).unwrap();
            assert!(cfg.token.check_client_assertion().is_err(), "{bad}");
        }
        // A jwks given as a table instead of JSON text is refused when parsing.
        assert!(Config::from_toml("[[agents]]\nid = \"a\"\njwks = { keys = [] }\n").is_err());
    }

    /// `tls_client_certificate_bound_access_tokens`: off by default; on, it needs a listener
    /// that takes client certificates and does not go with `dpop = "required"`.
    #[test]
    fn certificate_binding_is_off_by_default_and_checked_at_start() {
        let d = TokenSection::default();
        assert!(!d.tls_client_certificate_bound_access_tokens);
        d.check_certificate_binding(false).unwrap();
        let cfg = Config::from_toml("[token]\n").unwrap();
        assert!(!cfg.token.tls_client_certificate_bound_access_tokens);

        let on = Config::from_toml("[token]\ntls_client_certificate_bound_access_tokens = true\n")
            .unwrap();
        assert!(on.token.tls_client_certificate_bound_access_tokens);
        on.token.check_certificate_binding(true).unwrap();
        let e = on.token.check_certificate_binding(false).unwrap_err();
        assert!(e.to_string().contains("client certificates"), "{e}");

        for dpop in ["off", "optional"] {
            let cfg = Config::from_toml(&format!(
                "[token]\ntls_client_certificate_bound_access_tokens = true\ndpop = \"{dpop}\"\n"
            ))
            .unwrap();
            cfg.token.check_certificate_binding(true).unwrap();
        }
        let cfg = Config::from_toml(
            "[token]\ntls_client_certificate_bound_access_tokens = true\ndpop = \"required\"\n",
        )
        .unwrap();
        let e = cfg.token.check_certificate_binding(true).unwrap_err();
        assert!(e.to_string().contains("dpop = \"required\""), "{e}");
        // Off, nothing is checked.
        let cfg = Config::from_toml("[token]\ndpop = \"required\"\n").unwrap();
        cfg.token.check_certificate_binding(false).unwrap();
        // Not a boolean: refused when parsing.
        assert!(Config::from_toml(
            "[token]\ntls_client_certificate_bound_access_tokens = \"yes\"\n"
        )
        .is_err());
    }

    /// `dpop_future_skew_seconds`: default 10, or the max age when that is smaller; set, from
    /// 0 up to `dpop_max_age_seconds`.
    #[test]
    fn dpop_future_skew_is_bounded_by_the_max_age() {
        let d = TokenSection::default();
        assert_eq!(d.dpop_future_skew(), DEFAULT_DPOP_FUTURE_SKEW_SECONDS);
        d.check_dpop().unwrap();
        // A short max age with no skew set starts, with the skew at the max age.
        let short = Config::from_toml("[token]\ndpop_max_age_seconds = 5\n")
            .unwrap()
            .token;
        short.check_dpop().unwrap();
        assert_eq!(short.dpop_future_skew(), 5);
        let set = Config::from_toml("[token]\ndpop_future_skew_seconds = 0\n")
            .unwrap()
            .token;
        assert_eq!(set.dpop_future_skew(), 0);
        for good in [
            "[token]\ndpop_future_skew_seconds = 0\n",
            "[token]\ndpop_max_age_seconds = 60\ndpop_future_skew_seconds = 60\n",
        ] {
            Config::from_toml(good).unwrap().token.check_dpop().unwrap();
        }
        let bad = "[token]\ndpop_max_age_seconds = 60\ndpop_future_skew_seconds = 61\n";
        let err = Config::from_toml(bad)
            .unwrap()
            .token
            .check_dpop()
            .unwrap_err();
        assert!(
            err.to_string().contains("dpop_future_skew_seconds"),
            "{err}"
        );
    }

    #[test]
    fn actor_trust_and_actor_auth_parse() {
        let cfg = Config::from_toml(
            r#"
            [token]
            actor_auth = "actor_token"

            [[actor_trust]]
            spiffe_trust_domain = "example.org"
            spiffe_bundle_url = "https://spire.example.org:8443"
            audience = "https://attenuo.example.com"
            subject_to_agent = "spiffe_path"

            [[actor_trust]]
            issuer = "https://wl.example.com"
            jwks_url = "https://wl.example.com/jwks"
            audience = "attenuo"
            subject_to_agent = { "wl:coder" = "coder" }
            "#,
        )
        .unwrap();
        assert_eq!(cfg.token.actor_auth, ActorAuth::ActorToken);
        assert_eq!(cfg.actor_trust.len(), 2);
        assert_eq!(
            cfg.actor_trust[0].subject_to_agent,
            SubjectToAgent::SpiffePath
        );
        assert_eq!(cfg.actor_trust[0].allowed_algs, DEFAULT_IDP_ALGS);
        assert_eq!(
            cfg.actor_trust[1].subject_to_agent,
            SubjectToAgent::Map(BTreeMap::from([("wl:coder".into(), "coder".into())]))
        );
        assert!(Config::from_toml(
            "[[actor_trust]]\naudience = \"a\"\nsubject_to_agent = \"path\"\n"
        )
        .is_err());
        assert!(Config::from_toml("[token]\nactor_auth = \"mtls\"\n").is_err());
    }

    #[test]
    fn root_grant_matching_prefers_a_pinned_subject() {
        let grant = |subject: Option<&str>, cap: &str| RootGrant {
            subject: subject.map(Into::into),
            issuer: "idp".into(),
            agent: "planner".into(),
            capabilities: vec![CapSpec::Short(cap.into())],
            attributes: BTreeMap::new(),
            may_act: None,
        };
        let grants = vec![
            grant(None, "github:read_*"),
            grant(Some("alice"), "github:*"),
        ];
        let pick = |sub: &str| RootGrant::find(&grants, "idp", "planner", sub);
        assert_eq!(pick("alice").unwrap().subject.as_deref(), Some("alice"));
        assert_eq!(pick("bob").unwrap().subject, None);
        assert!(RootGrant::find(&grants, "other", "planner", "alice").is_none());
        assert!(RootGrant::find(&grants, "idp", "coder", "alice").is_none());
    }

    #[test]
    fn root_grant_may_act_is_a_ceiling() {
        let m = |v: &[&str]| MayAct::new(v.iter().copied());
        let ceiling = vec!["coder".to_string(), "reviewer".to_string()];
        assert_eq!(resolve_may_act(None, None).unwrap(), None);
        assert_eq!(
            resolve_may_act(None, Some(m(&["x"]))).unwrap(),
            Some(m(&["x"]))
        );
        assert_eq!(
            resolve_may_act(Some(&ceiling), None).unwrap(),
            Some(m(&["coder", "reviewer"]))
        );
        assert_eq!(
            resolve_may_act(Some(&ceiling), Some(m(&["coder"]))).unwrap(),
            Some(m(&["coder"]))
        );
        assert!(resolve_may_act(Some(&ceiling), Some(m(&["coder", "sneaky"]))).is_err());
        let g: RootGrant = toml::from_str(
            "issuer = \"i\"\nagent = \"a\"\ncapabilities = [\"*:*\"]\nmay_act = [\"coder\"]\n",
        )
        .unwrap();
        assert_eq!(g.may_act_for(None).unwrap(), Some(m(&["coder"])));
    }

    #[test]
    fn unknown_tools_defaults_to_deny_and_parses() {
        assert_eq!(
            Config::from_toml("").unwrap().policy.unknown_tools,
            UnknownTools::Deny
        );
        for (text, want) in [
            ("deny", UnknownTools::Deny),
            ("sensitive", UnknownTools::Sensitive),
            ("allow", UnknownTools::Allow),
        ] {
            let cfg =
                Config::from_toml(&format!("[policy]\nunknown_tools = \"{text}\"\n")).unwrap();
            assert_eq!(cfg.policy.unknown_tools, want);
        }
        assert!(Config::from_toml("[policy]\nunknown_tools = \"maybe\"\n").is_err());
    }

    /// `.` and `..` are path dot segments: `/mcp/..` is `/` to a client that normalizes paths.
    #[test]
    fn dot_segment_upstream_names_are_rejected() {
        for name in [".", ".."] {
            let upstream =
                format!("[[upstreams]]\nname = \"{name}\"\nurl = \"http://127.0.0.1:1/mcp\"\n");
            let err = Config::from_toml(&upstream)
                .unwrap()
                .check_server_names()
                .unwrap_err()
                .to_string();
            assert!(err.contains("dot segment"), "{name}: {err}");
        }
        let upstream = "[[upstreams]]\nname = \"v1.2\"\nurl = \"http://127.0.0.1:1/mcp\"\n";
        Config::from_toml(upstream)
            .unwrap()
            .check_server_names()
            .unwrap();
    }

    /// `/mcp/<name>` leads to one upstream, so a name may stand for one only. Names are
    /// compared as they are written.
    #[test]
    fn two_upstreams_of_one_name_are_rejected() {
        let check = |names: [&str; 3]| {
            let entry =
                |n| format!("[[upstreams]]\nname = \"{n}\"\nurl = \"http://127.0.0.1:1/\"\n");
            let config = Config::from_toml(&names.map(entry).concat()).unwrap();
            config.check_server_names().map_err(|e| e.to_string())
        };
        let err = check(["github", "jira", "github"]).unwrap_err();
        assert_eq!(err, "[[upstreams]]: the name `github` is listed twice");
        check(["github", "jira", "GitHub"]).unwrap();
    }

    /// SR-13: `/` in a server name makes `Tool::"<server>/<tool>"` ambiguous.
    #[test]
    fn slash_in_server_names_is_rejected() {
        let upstream = "[[upstreams]]\nname = \"evil/x\"\nurl = \"http://127.0.0.1:1/mcp\"\n";
        assert!(Config::from_toml(upstream)
            .unwrap()
            .check_server_names()
            .is_err());
        let catalog = "[policy.catalog.\"a/b\".read_file]\nreadonly = true\n";
        assert!(Config::from_toml(catalog)
            .unwrap()
            .check_server_names()
            .is_err());
        let grant =
            "[[root_grants]]\nissuer = \"i\"\nagent = \"a\"\ncapabilities = [\"a/b:read\"]\n";
        assert!(Config::from_toml(grant)
            .unwrap()
            .check_server_names()
            .is_err());
        let ok = "[[upstreams]]\nname = \"github\"\nurl = \"http://127.0.0.1:1/mcp\"\n\
                  [[root_grants]]\nissuer = \"i\"\nagent = \"a\"\ncapabilities = [\"*:*\"]\n";
        Config::from_toml(ok).unwrap().check_server_names().unwrap();
        assert!(check_server_name("").is_err());
        // Tool names in the catalog and grants follow the same rules: `/` only between
        // segments of an MCP method name.
        let catalog = "[policy.catalog.github.\"/x\"]\nreadonly = true\n";
        assert!(Config::from_toml(catalog)
            .unwrap()
            .check_server_names()
            .is_err());
        let catalog = "[policy.catalog.github.\"resources/read\"]\nreadonly = true\n";
        Config::from_toml(catalog)
            .unwrap()
            .check_server_names()
            .unwrap();
        let grant =
            "[[root_grants]]\nissuer = \"i\"\nagent = \"a\"\ncapabilities = [\"github:a//b\"]\n";
        assert!(Config::from_toml(grant)
            .unwrap()
            .check_server_names()
            .is_err());
    }

    /// SR-13: actions are server-scoped unless the deprecated switch is on.
    #[test]
    fn track_usage_defaults_to_auto_and_takes_true_only() {
        use attenuo_policy::TrackUsage;
        assert_eq!(
            Config::from_toml("").unwrap().policy.track_usage,
            TrackUsage::Auto
        );
        let cfg = Config::from_toml("[policy]\ntrack_usage = true\n").unwrap();
        assert_eq!(cfg.policy.track_usage, TrackUsage::Always);
        let cfg = Config::from_toml("[policy]\ntrack_usage = \"auto\"\n").unwrap();
        assert_eq!(cfg.policy.track_usage, TrackUsage::Auto);
        assert!(Config::from_toml("[policy]\ntrack_usage = false\n").is_err());
    }

    #[test]
    fn import_annotations_defaults_to_never_and_parses() {
        assert_eq!(
            Config::from_toml("").unwrap().policy.import_annotations,
            AnnotationImport::Never
        );
        let cfg = Config::from_toml("[policy]\nimport_annotations = \"narrowing\"\n").unwrap();
        assert_eq!(cfg.policy.import_annotations, AnnotationImport::Narrowing);
        assert!(Config::from_toml("[policy]\nimport_annotations = \"always\"\n").is_err());
        // Catalog entries take `destructive` and `output` next to `readonly` and `sensitive`.
        let cfg = Config::from_toml(
            "[policy.catalog.bank.get_balance]\nreadonly = true\noutput = \"trusted\"\n\
             [policy.catalog.cal.create_event]\ndestructive = false\n",
        )
        .unwrap();
        let catalog = cfg.policy.load_catalog().unwrap();
        assert_eq!(
            catalog.get("bank", "get_balance").output,
            attenuo_policy::OutputLabel::Trusted
        );
        assert!(!catalog.get("cal", "create_event").is_destructive());
        assert!(Config::from_toml("[policy.catalog.a.b]\noutput = \"maybe\"\n").is_err());
    }

    #[test]
    fn legacy_bare_actions_defaults_to_off() {
        assert!(!Config::from_toml("").unwrap().policy.legacy_bare_actions);
        assert!(
            Config::from_toml("[policy]\nlegacy_bare_actions = true\n")
                .unwrap()
                .policy
                .legacy_bare_actions
        );
    }

    /// SR-15: weak, placeholder or missing admin tokens are refused off loopback.
    #[test]
    fn admin_token_is_checked_outside_loopback() {
        let strong = "0123456789abcdef0123456789abcdef";
        let with = |listen: &str, token: Option<&str>| {
            let mut cfg = Config::default();
            cfg.server.listen = listen.parse().unwrap();
            cfg.admin.token = token.map(Into::into);
            cfg.check_admin_token()
        };
        for token in [
            None,
            Some("short"),
            Some("dev-admin-token-change-me"),
            Some("demo-admin-token"),
        ] {
            assert!(with("0.0.0.0:8080", token).is_err(), "{token:?}");
            assert!(with("10.1.2.3:8080", token).is_err(), "{token:?}");
            // Loopback only warns.
            assert!(with("127.0.0.1:8080", token).is_ok(), "{token:?}");
            assert!(with("[::1]:8080", token).is_ok(), "{token:?}");
        }
        assert!(with("0.0.0.0:8080", Some(strong)).is_ok());
        let err = with("0.0.0.0:8080", Some("x")).unwrap_err().to_string();
        assert!(err.contains("openssl rand -hex 32"), "{err}");
        // The demo configs: loopback with a placeholder is fine, the docker variant (all
        // interfaces) has no token in the file and needs ATTENUO_ADMIN_TOKEN.
        let demo = Config::from_toml(include_str!(
            "../../../examples/github-leak-demo/config.toml"
        ))
        .unwrap();
        demo.check_admin_token().unwrap();
        let docker = Config::from_toml(include_str!(
            "../../../examples/github-leak-demo/config.docker.toml"
        ))
        .unwrap();
        assert!(docker.check_admin_token().is_err());
    }

    /// The SHA-256 of `s` in lowercase hex, as `secret_sha256` is written.
    fn client_digest(s: &str) -> String {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(s.as_bytes()))
    }

    /// A config listening on `listen` with one `[[agents]]` entry `a` and one `[[peps]]`
    /// entry `p`, holding `agent` and `pep` as `secret_sha256`.
    fn with_client_secrets(listen: &str, agent: &str, pep: &str) -> Config {
        let mut cfg = Config::from_toml(&format!(
            "[[agents]]\nid = \"a\"\nsecret_sha256 = \"{agent}\"\n\n\
             [[peps]]\nid = \"p\"\nsecret_sha256 = \"{pep}\"\n"
        ))
        .unwrap();
        cfg.server.listen = listen.parse().unwrap();
        cfg
    }

    /// The published-secret rule as start and an agents reload run it: through
    /// `ClientRules::check`, with the rules taken from `cfg`. `Ok` holds the warnings.
    fn secrets_check(cfg: &Config) -> anyhow::Result<Vec<String>> {
        crate::clientauth::ClientRules::from_config(cfg)
            .check(&cfg.agents, &cfg.peps, time::OffsetDateTime::now_utc())
            .map(|(_, warnings)| warnings)
    }

    /// Whether `warnings` hold the loopback warning about a published example secret.
    fn warns_published(warnings: &[String]) -> bool {
        warnings.iter().any(|w| {
            w.contains("published example secret") && w.contains("only listens on loopback")
        })
    }

    /// An `[[agents]]` or `[[peps]]` secret that a shipped config, example or doc publishes
    /// is refused off loopback, in any case, and only warns on loopback; another secret is
    /// accepted anywhere. The refusal names the entry and leaves out the digest.
    #[test]
    fn published_client_secrets_are_refused_off_loopback() {
        let other = client_digest(&format!("not-{}", PLACEHOLDER_CLIENT_SECRETS[0]));
        assert!(!is_placeholder_client_secret(&other));
        for secret in PLACEHOLDER_CLIENT_SECRETS {
            let digest = client_digest(secret);
            let upper = digest.to_ascii_uppercase();
            let mixed: String = digest
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            for written in [&digest, &upper, &mixed] {
                assert!(is_placeholder_client_secret(written), "{secret}");
                for listen in ["0.0.0.0:8080", "10.1.2.3:8080", "[::]:8080"] {
                    // As an agent's secret, then as a PEP's.
                    for (cfg, entry) in [
                        (
                            with_client_secrets(listen, written, &other),
                            "[[agents]] `a`",
                        ),
                        (with_client_secrets(listen, &other, written), "[[peps]] `p`"),
                    ] {
                        let err = secrets_check(&cfg).unwrap_err().to_string();
                        assert!(err.contains(entry), "{secret} {listen}: {err}");
                        assert!(err.contains("published example secret"), "{err}");
                        assert!(err.contains("is not loopback"), "{err}");
                        assert!(!err.to_ascii_lowercase().contains(&digest), "{err}");
                    }
                }
                for listen in ["127.0.0.1:8080", "[::1]:8080"] {
                    let warnings =
                        secrets_check(&with_client_secrets(listen, written, written)).unwrap();
                    assert!(
                        warns_published(&warnings),
                        "{secret} {listen}: {warnings:?}"
                    );
                }
            }
        }
        for listen in ["0.0.0.0:8080", "127.0.0.1:8080"] {
            let warnings = secrets_check(&with_client_secrets(listen, &other, &other)).unwrap();
            assert!(!warns_published(&warnings), "{listen}: {warnings:?}");
        }
    }

    /// The listeners that count are the ones the admin token check looks at: an `[admin]
    /// listen` or an enabled `[admin_ui] listen` off loopback refuses a published client
    /// secret even when `[server] listen` is loopback.
    #[test]
    fn published_client_secrets_follow_the_admin_token_listeners() {
        let digest = client_digest(PLACEHOLDER_CLIENT_SECRETS[0]);
        let other = client_digest(&format!("not-{}", PLACEHOLDER_CLIENT_SECRETS[0]));
        let mut cfg = with_client_secrets("127.0.0.1:8080", &digest, &other);
        assert!(warns_published(&secrets_check(&cfg).unwrap()));
        cfg.admin.listen = Some("0.0.0.0:9102".parse().unwrap());
        let err = secrets_check(&cfg).unwrap_err().to_string();
        assert!(err.contains("[admin] listen = 0.0.0.0:9102"), "{err}");
        cfg.admin.listen = Some("127.0.0.1:9102".parse().unwrap());
        secrets_check(&cfg).unwrap();
        cfg.admin_ui.listen = "0.0.0.0:9103".parse().unwrap();
        secrets_check(&cfg).unwrap();
        cfg.admin_ui.enabled = true;
        let err = secrets_check(&cfg).unwrap_err().to_string();
        assert!(err.contains("[admin_ui] listen = 0.0.0.0:9103"), "{err}");
    }

    /// The forwarding listener serves clients too: off loopback it refuses a published client
    /// secret, and a weak admin token, even when every other listener is loopback.
    #[test]
    fn published_client_secrets_are_refused_with_a_forwarding_listener_off_loopback() {
        let digest = client_digest(PLACEHOLDER_CLIENT_SECRETS[0]);
        let other = client_digest(&format!("not-{}", PLACEHOLDER_CLIENT_SECRETS[0]));
        for (agent, pep, entry) in [
            (&digest, &other, "[[agents]] `a`"),
            (&other, &digest, "[[peps]] `p`"),
        ] {
            let mut cfg = with_client_secrets("127.0.0.1:8080", agent, pep);
            let forward = |cfg: &mut Config, listen: &str| {
                cfg.server.forwarded_client_cert = Some(ForwardedClientCertSection {
                    listen: listen.parse().unwrap(),
                    trusted_peers: vec!["10.0.3.0/24".into()],
                });
            };
            forward(&mut cfg, "10.0.0.5:8444");
            let err = secrets_check(&cfg).unwrap_err().to_string();
            assert!(err.contains(entry), "{err}");
            assert!(
                err.contains("[server.forwarded_client_cert] listen = 10.0.0.5:8444"),
                "{err}"
            );
            cfg.admin.token = Some("short".into());
            let err = cfg.check_admin_token().unwrap_err().to_string();
            assert!(
                err.contains("[server.forwarded_client_cert] listen = 10.0.0.5:8444"),
                "{err}"
            );
            forward(&mut cfg, "127.0.0.1:8444");
            assert!(warns_published(&secrets_check(&cfg).unwrap()));
            cfg.check_admin_token().unwrap();
        }
        let mut cfg = with_client_secrets("127.0.0.1:8080", &other, &other);
        cfg.server.forwarded_client_cert = Some(ForwardedClientCertSection {
            listen: "10.0.0.5:8444".parse().unwrap(),
            trusted_peers: vec!["10.0.3.0/24".into()],
        });
        secrets_check(&cfg).unwrap();
    }

    /// A `public_url` whose host is not loopback says that the server is reached from outside
    /// through a proxy or a tunnel: with every listener on loopback it refuses a published
    /// client secret and a weak or missing admin token, and names the key.
    #[test]
    fn a_public_url_off_loopback_counts_as_a_listener_there() {
        let digest = client_digest(PLACEHOLDER_CLIENT_SECRETS[0]);
        let other = client_digest(&format!("not-{}", PLACEHOLDER_CLIENT_SECRETS[0]));
        for (agent, pep, entry) in [
            (&digest, &other, "[[agents]] `a`"),
            (&other, &digest, "[[peps]] `p`"),
        ] {
            let mut cfg = with_client_secrets("127.0.0.1:8080", agent, pep);
            for url in [
                "https://attenuo.example.com",
                "https://10.0.0.5:8443/base",
                "https://localhost.example.com",
            ] {
                cfg.server.public_url = Some(url.into());
                let named = format!("[server] public_url = \"{url}\" is not loopback");
                let err = secrets_check(&cfg).unwrap_err().to_string();
                assert!(err.contains(entry) && err.contains(&named), "{err}");
                for token in [None, Some("short"), Some("change-me")] {
                    cfg.admin.token = token.map(Into::into);
                    let err = cfg.check_admin_token().unwrap_err().to_string();
                    assert!(err.contains(&named), "{token:?}: {err}");
                }
            }
            for url in [
                None,
                Some("http://127.0.0.1:8080"),
                Some("https://localhost:8443"),
                Some("https://[::1]"),
            ] {
                cfg.server.public_url = url.map(Into::into);
                assert!(warns_published(&secrets_check(&cfg).unwrap()), "{url:?}");
                cfg.check_admin_token().unwrap();
            }
        }
        // With secrets of its own a server behind a proxy starts.
        let mut cfg = with_client_secrets("127.0.0.1:8080", &other, &other);
        cfg.server.public_url = Some("https://attenuo.example.com".into());
        cfg.admin.token = Some("k".repeat(MIN_ADMIN_TOKEN_LEN));
        secrets_check(&cfg).unwrap();
        cfg.check_admin_token().unwrap();
        // A listener is named before the URL.
        cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
        assert_eq!(
            cfg.exposed().unwrap().to_string(),
            "[server] listen = 0.0.0.0:8080"
        );
    }

    /// What counts as reachable from another host, key by key, and what of it counts for the
    /// approvals check: not the admin and the console listener, which do not serve the approval
    /// route.
    #[test]
    fn each_exposure_counts_and_the_admin_listeners_not_for_clients() {
        let far: SocketAddr = "10.0.0.5:9".parse().unwrap();
        type Set = fn(&mut Config, SocketAddr);
        let cases: [(&str, bool, Set); 6] = [
            ("[server] listen = 10.0.0.5:9", true, |c, a| {
                c.server.listen = a;
            }),
            ("[admin] listen = 10.0.0.5:9", false, |c, a| {
                c.admin.listen = Some(a);
            }),
            ("[admin_ui] listen = 10.0.0.5:9", false, |c, a| {
                c.admin_ui.enabled = true;
                c.admin_ui.listen = a;
            }),
            (
                "[server.forwarded_client_cert] listen = 10.0.0.5:9",
                true,
                |c, a| {
                    c.server.forwarded_client_cert = Some(ForwardedClientCertSection {
                        listen: a,
                        trusted_peers: vec!["10.0.3.0/24".into()],
                    });
                },
            ),
            (
                "[server] public_url = \"https://10.0.0.5:9\"",
                true,
                |c, a| {
                    c.server.public_url = Some(format!("https://{a}"));
                },
            ),
            (
                "[admin_ui.oidc] redirect_uri = \"https://10.0.0.5:9/admin/ui/callback\"",
                false,
                |c, a| {
                    let ui = Config::from_toml(&format!(
                        "[admin_ui]\nenabled = true\n[admin_ui.oidc]\n\
                         issuer = \"https://idp.example\"\nclient_id = \"console\"\n\
                         redirect_uri = \"https://{a}/admin/ui/callback\"\n"
                    ));
                    c.admin_ui = ui.unwrap().admin_ui;
                    let mut off = c.clone();
                    off.admin_ui.enabled = false;
                    assert_eq!(off.exposed(), None);
                },
            ),
        ];
        let shown = |e: Option<Exposure>| e.map(|e| e.to_string());
        let published = client_digest(PLACEHOLDER_CLIENT_SECRETS[0]);
        let audience = |c: &Config| {
            let exposure = c.clients_exposed();
            c.approvals.audience_check(true, exposure.as_ref())
        };
        for (named, clients, set) in cases {
            let mut cfg = Config::default();
            assert_eq!(cfg.exposed(), None);
            set(&mut cfg, far);
            assert_eq!(shown(cfg.exposed()).as_deref(), Some(named));
            let for_clients = shown(cfg.clients_exposed());
            assert_eq!(for_clients.as_deref(), clients.then_some(named), "{named}");
            // The checks refuse with it, and name it.
            cfg.agents = with_client_secrets("127.0.0.1:8080", &published, &published).agents;
            for refused in [cfg.check_admin_token().err(), secrets_check(&cfg).err()] {
                let refused = refused.expect(named).to_string();
                assert!(refused.contains(named), "{refused}");
            }
            assert_eq!(audience(&cfg).is_err(), clients, "{named}");
            set(&mut cfg, "127.0.0.1:9".parse().unwrap());
            assert_eq!(cfg.exposed(), None, "{named}");
            // An admin listener off loopback does not hide a later one that clients reach.
            cfg.admin.listen = Some(far);
            cfg.server.public_url = Some("https://a.example".into());
            assert_eq!(
                shown(cfg.clients_exposed()).as_deref(),
                Some("[server] public_url = \"https://a.example\"")
            );
        }
    }

    /// The shipped configs: the example config and the loopback demos start as they are (the
    /// published secrets only warn there) and would be refused off loopback.
    #[test]
    fn shipped_configs_and_published_client_secrets() {
        for (text, ids) in [
            (
                include_str!("../../../config/example.toml"),
                &["[[agents]] `planner`", "[[agents]] `coder`"][..],
            ),
            (
                include_str!("../../../examples/github-leak-demo/config.toml"),
                &["[[agents]] `coder`", "[[agents]] `tester`"][..],
            ),
            (
                include_str!("../../../examples/multi-hop-demo/config.toml"),
                &["[[agents]] `coder`", "[[agents]] `reviewer`"][..],
            ),
            (
                include_str!("../../../examples/idp-exchange-demo/config.toml"),
                &["[[agents]] `planner`", "[[agents]] `coder`"][..],
            ),
        ] {
            let mut cfg = Config::from_toml(text).unwrap();
            assert!(cfg.server.listen.ip().is_loopback());
            assert_eq!(placeholder_client_secrets(&cfg.agents, &cfg.peps), ids);
            assert!(warns_published(&secrets_check(&cfg).unwrap()));
            cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
            let err = secrets_check(&cfg).unwrap_err().to_string();
            for id in ids {
                assert!(err.contains(id), "{err}");
            }
        }
    }

    /// However many entries hold a published secret, and however long their ids are, the
    /// warning and the refusal name 16 of them, each by 200 characters, and count the others.
    #[test]
    fn a_warning_about_published_client_secrets_is_short() {
        let text = include_str!("../../../config/example.toml");
        let mut cfg = Config::from_toml(text).unwrap();
        let coder = cfg.agents[0].clone();
        cfg.agents = (0..20)
            .map(|i| AgentConfig {
                id: format!("{i}-{}", "x".repeat(100_000)),
                ..coder.clone()
            })
            .collect();
        let warnings = [
            check_client_secrets(&cfg.agents, &[], None)
                .unwrap()
                .unwrap(),
            {
                cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
                secrets_check(&cfg).unwrap_err().to_string()
            },
        ];
        for why in warnings {
            assert!(why.len() < 5_000, "{}", why.len());
            assert!(why.contains("[[agents]] `15-xxx"), "{why}");
            assert!(!why.contains("[[agents]] `16-xxx"), "{why}");
            assert!(
                why.contains("xx\u{2026}`, 4 more: secret_sha256 is"),
                "{why}"
            );
        }
        let few = check_client_secrets(&cfg.agents[..16], &[], None);
        assert!(!few.unwrap().unwrap().contains(" more"));
    }

    /// The placeholder the off-loopback demo configs hold where the coder's digest goes.
    const CODER_DIGEST_PLACEHOLDER: &str = "@CODER_SECRET_SHA256@";

    /// The configs that listen off loopback inside a container (the docker-compose demo, the
    /// compose high-availability demo, the Helm chart's CI config) hold a placeholder, not a
    /// digest. Unrendered, the server refuses them wherever it listens; rendered as their
    /// scripts do, with the digest of a secret made at run time, they pass off loopback; and
    /// rendered with a published secret they are refused there.
    #[test]
    fn off_loopback_demo_configs_take_their_secret_at_run_time() {
        for (name, text) in [
            (
                "config.docker.toml",
                include_str!("../../../examples/github-leak-demo/config.docker.toml"),
            ),
            (
                "compose-ha attenuo.toml",
                include_str!("../../../deploy/compose-ha/attenuo.toml"),
            ),
            (
                "kind-config.toml",
                include_str!("../../../deploy/helm/attenuo/ci/kind-config.toml"),
            ),
        ] {
            let line = format!("secret_sha256 = \"{CODER_DIGEST_PLACEHOLDER}\"");
            assert_eq!(text.matches(line.as_str()).count(), 1, "{name}");
            for listen in ["127.0.0.1:8080", "0.0.0.0:8080"] {
                let mut cfg = Config::from_toml(text).unwrap();
                cfg.server.listen = listen.parse().unwrap();
                let err = secrets_check(&cfg).unwrap_err().to_string();
                assert!(
                    err.contains("[[agents]] `coder`: secret_sha256 must be 64 hex characters"),
                    "{name} {listen}: {err}"
                );
            }
            // As the chart runs it: [server] listen off loopback (set through the environment).
            let render = |secret: &str| {
                let mut cfg = Config::from_toml(
                    &text.replace(CODER_DIGEST_PLACEHOLDER, &client_digest(secret)),
                )
                .unwrap();
                cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
                cfg
            };
            let warnings = secrets_check(&render("a secret made at run time")).unwrap();
            assert!(!warns_published(&warnings), "{name}: {warnings:?}");
            for published in ["demo-coder-secret", "demo-tester-secret"] {
                let err = secrets_check(&render(published)).unwrap_err().to_string();
                assert!(
                    err.contains("[[agents]] `coder`: secret_sha256 is the digest of a published"),
                    "{name} {published}: {err}"
                );
            }
        }
    }

    /// Whether a config file's text holds the digest of a listed secret
    /// ([`PLACEHOLDER_CLIENT_SECRETS`], in either case) while it does not set a loopback
    /// `[server] listen` or would listen off loopback anywhere else. A file that leaves `[server] listen` out counts as off loopback:
    /// the Helm chart sets it through the environment.
    fn listed_digest_off_loopback(text: &str) -> bool {
        use sha2::Digest as _;
        let lower = text.to_ascii_lowercase();
        let carries = PLACEHOLDER_CLIENT_SECRETS
            .iter()
            .any(|s| lower.contains(&hex::encode(sha2::Sha256::digest(s.as_bytes()))));
        if !carries {
            return false;
        }
        let Ok(cfg) = Config::from_toml(text) else {
            return true;
        };
        let sets_listen = text
            .parse::<toml::Table>()
            .ok()
            .and_then(|t| t.get("server")?.get("listen").cloned())
            .is_some();
        !sets_listen || cfg.exposed().is_some()
    }

    /// No TOML file under deploy/ or examples/ that listens off loopback (or leaves `[server]
    /// listen` to the environment) carries the digest of a listed secret, so the next demo
    /// that runs in a container cannot bring a published secret back.
    #[test]
    fn no_shipped_off_loopback_toml_carries_a_listed_digest() {
        fn tomls(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if path.is_dir() {
                    if !matches!(name, "target" | "node_modules" | ".venv") {
                        tomls(&path, out);
                    }
                } else if name.ends_with(".toml") {
                    out.push(path);
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        tomls(&root.join("deploy"), &mut files);
        tomls(&root.join("examples"), &mut files);
        let names: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
        // The walk sees the files that matter.
        for want in [
            "config.docker.toml",
            "compose-ha/attenuo.toml",
            "ci/kind-config.toml",
            "github-leak-demo/config.toml",
        ] {
            assert!(names.iter().any(|n| n.ends_with(want)), "{want}: {names:?}");
        }
        let bad: Vec<&String> = files
            .iter()
            .zip(&names)
            .filter(|(p, _)| listed_digest_off_loopback(&std::fs::read_to_string(p).unwrap()))
            .map(|(_, n)| n)
            .collect();
        assert!(
            bad.is_empty(),
            "off loopback with a published secret: {bad:?}"
        );
        // The guard itself: a rendered container config with a listed digest is caught, in
        // either case, also with no [server] listen (the chart's file); the loopback demo
        // with its published secrets is not.
        let docker = include_str!("../../../examples/github-leak-demo/config.docker.toml");
        let kind = include_str!("../../../deploy/helm/attenuo/ci/kind-config.toml");
        for secret in ["demo-coder-secret", "demo-tester-secret"] {
            let digest = client_digest(secret);
            for text in [docker, kind] {
                let rendered = text.replace(CODER_DIGEST_PLACEHOLDER, &digest);
                assert!(listed_digest_off_loopback(&rendered), "{secret}");
                let upper = text.replace(CODER_DIGEST_PLACEHOLDER, &digest.to_ascii_uppercase());
                assert!(listed_digest_off_loopback(&upper), "{secret}");
                let random = text.replace(
                    CODER_DIGEST_PLACEHOLDER,
                    &client_digest("a secret made at run time"),
                );
                assert!(!listed_digest_off_loopback(&random), "{secret}");
            }
        }
        assert!(!listed_digest_off_loopback(include_str!(
            "../../../examples/github-leak-demo/config.toml"
        )));
    }

    /// ADR-0016: `[[admin.operators]]` parse, and startup refuses bad names, duplicate names,
    /// malformed digests, two operators with one digest and an operator with the digest of
    /// `[admin] token`.
    #[test]
    fn admin_operators_are_checked() {
        use crate::operators::{token_sha256_hex, AdminRole};
        let a = token_sha256_hex("alice-token");
        let b = token_sha256_hex("bob-token");
        let cfg = Config::from_toml(&format!(
            "[admin]\ntoken = \"legacy-token-0123456789abcdef01234\"\n\
             [[admin.operators]]\nname = \"alice\"\ntoken_sha256 = \"{a}\"\nrole = \"viewer\"\n\
             [[admin.operators]]\nname = \"bob\"\ntoken_sha256 = \"{b}\"\nrole = \"operator\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.admin.operators.len(), 2);
        assert_eq!(cfg.admin.operators[1].role, AdminRole::Operator);
        cfg.check_admin_operators().unwrap();
        // An unknown role or key does not parse.
        for bad in [
            format!("[[admin.operators]]\nname = \"x\"\ntoken_sha256 = \"{a}\"\nrole = \"root\"\n"),
            format!("[[admin.operators]]\nname = \"x\"\ntoken_sha256 = \"{a}\"\nrole = \"admin\"\ntoken = \"t\"\n"),
            "[[admin.operators]]\nname = \"x\"\nrole = \"admin\"\n".to_string(),
        ] {
            assert!(Config::from_toml(&bad).is_err(), "{bad}");
        }
        let with = |ops: Vec<(&str, String)>, token: Option<&str>| {
            let mut cfg = Config::default();
            cfg.admin.token = token.map(Into::into);
            cfg.admin.operators = ops
                .into_iter()
                .map(|(name, token_sha256)| AdminOperator {
                    name: name.into(),
                    token_sha256,
                    role: AdminRole::Viewer,
                    expires_at: None,
                    scope: None,
                    tenant: None,
                })
                .collect();
            cfg.check_admin_operators().map_err(|e| e.to_string())
        };
        with(
            vec![("alice", a.clone()), ("bob", b.clone())],
            Some("legacy"),
        )
        .unwrap();
        for (ops, token, want) in [
            (vec![("admin", a.clone())], None, "reserved"),
            (vec![("Alice", a.clone())], None, "a-z"),
            (vec![("", a.clone())], None, "1 to 64"),
            (
                vec![("alice", a.clone()), ("alice", b.clone())],
                None,
                "used twice",
            ),
            (vec![("alice", a.to_uppercase())], None, "lowercase hex"),
            (vec![("alice", a[..10].to_string())], None, "lowercase hex"),
            (
                vec![("alice", a.clone()), ("bob", a.clone())],
                None,
                "same token_sha256",
            ),
            (
                vec![("alice", a.clone())],
                Some("alice-token"),
                "[admin] token",
            ),
        ] {
            let err = with(ops, token).unwrap_err();
            assert!(err.contains(want), "{err}");
            // Neither a digest nor the token is repeated.
            assert!(!err.contains(&a) && !err.contains("alice-token"), "{err}");
        }
    }

    /// ADR-0016: off loopback, operators alone are enough, but a legacy token that is set must
    /// still be strong.
    #[test]
    fn operators_count_as_an_admin_credential_off_loopback() {
        let mut cfg = Config::default();
        cfg.server.listen = "0.0.0.0:8080".parse().unwrap();
        let err = cfg.check_admin_token().unwrap_err().to_string();
        assert!(err.contains("[[admin.operators]]"), "{err}");
        cfg.admin.operators.push(AdminOperator {
            name: "alice".into(),
            token_sha256: crate::operators::token_sha256_hex("t"),
            role: crate::operators::AdminRole::Admin,
            expires_at: None,
            scope: None,
            tenant: None,
        });
        cfg.check_admin_token().unwrap();
        cfg.admin.token = Some("change-me".into());
        assert!(cfg.check_admin_token().is_err());
        cfg.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        cfg.check_admin_token().unwrap();
    }

    #[test]
    fn admin_ui_is_disabled_by_default() {
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.admin_ui, AdminUiSection::default());
        assert!(!cfg.admin_ui.enabled);
        assert!(!cfg.admin_ui.allow_public);
        assert!(!cfg.admin_ui.allow_write);
        assert_eq!(cfg.admin_ui.listen, "127.0.0.1:9101".parse().unwrap());
        cfg.admin_ui.check_listen().unwrap();
        // An empty section is the same as no section.
        assert_eq!(
            Config::from_toml("[admin_ui]\n").unwrap().admin_ui,
            AdminUiSection::default()
        );
        let cfg = Config::from_toml(
            "[admin_ui]\nenabled = true\nlisten = \"127.0.0.1:9200\"\nallow_write = true\n",
        )
        .unwrap();
        assert!(cfg.admin_ui.enabled && cfg.admin_ui.allow_write);
        assert_eq!(cfg.admin_ui.listen.port(), 9200);
        assert!(Config::from_toml("[admin_ui]\ncors = true\n").is_err());
    }

    /// `[admin_ui.tls]` has the keys of `[server.tls]`, is unset by default, and refuses a
    /// client certificate setting other than `"off"` at start with a message that says so.
    #[test]
    fn admin_ui_tls_parses_and_refuses_client_certificates() {
        assert_eq!(Config::default().admin_ui.tls, None);
        Config::default().admin_ui.check_tls().unwrap();
        let with = |extra: &str| {
            Config::from_toml(&format!(
                "[admin_ui]\nenabled = true\n[admin_ui.tls]\ncert_pem_path = \"c.pem\"\n\
                 key_pem_path = \"k.pem\"\n{extra}"
            ))
        };
        let cfg = with("").unwrap();
        assert_eq!(
            cfg.admin_ui.tls,
            Some(ServerTlsSection {
                cert_pem_path: "c.pem".into(),
                key_pem_path: "k.pem".into(),
                client_certificates: ClientCertificates::Off,
                key_exchange: KeyExchange::PreferPostQuantum,
            })
        );
        cfg.admin_ui.check_tls().unwrap();
        with("client_certificates = \"off\"\n")
            .unwrap()
            .admin_ui
            .check_tls()
            .unwrap();
        let err = with("client_certificates = \"optional\"\n")
            .unwrap()
            .admin_ui
            .check_tls()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("[admin_ui.tls] client_certificates = \"optional\" is not supported"),
            "{err}"
        );
        // Unknown keys (no client CA for the console) and missing keys are refused.
        let unknown = format!(
            "{:#}",
            with("client_ca_pem_path = \"ca.pem\"\n").unwrap_err()
        );
        assert!(unknown.contains("client_ca_pem_path"), "{unknown}");
        assert!(Config::from_toml("[admin_ui.tls]\ncert_pem_path = \"c\"\n").is_err());
        // Set while the console is off: only a warning, the files are not read.
        let mut off = cfg.admin_ui.clone();
        off.enabled = false;
        off.check_tls().unwrap();
    }

    #[test]
    fn admin_ui_listener_off_loopback_needs_allow_public() {
        let at = |addr: &str, enabled: bool, allow_public: bool| AdminUiSection {
            enabled,
            listen: addr.parse().unwrap(),
            allow_public,
            allow_write: false,
            tls: None,
            oidc: None,
            scim: None,
        };
        for ok in [
            at("127.0.0.1:9101", true, false),
            at("[::1]:9101", true, false),
            at("0.0.0.0:9101", false, false),
            at("0.0.0.0:9101", true, true),
            at("10.0.0.5:9101", true, true),
        ] {
            ok.check_listen().unwrap();
        }
        for bad in ["0.0.0.0:9101", "10.0.0.5:9101", "[::]:9101"] {
            let err = at(bad, true, false).check_listen().unwrap_err().to_string();
            assert!(err.contains("[admin_ui] listen"), "{err}");
            assert!(err.contains("allow_public"), "{err}");
        }
    }

    #[test]
    fn public_admin_ui_needs_a_strong_admin_token() {
        let mut cfg = Config::default();
        cfg.admin.token = Some("short".into());
        cfg.admin_ui.listen = "0.0.0.0:9101".parse().unwrap();
        cfg.admin_ui.allow_public = true;
        // Disabled: the console address does not matter.
        cfg.check_admin_token().unwrap();
        cfg.admin_ui.enabled = true;
        let err = cfg.check_admin_token().unwrap_err().to_string();
        assert!(err.contains("[admin_ui] listen"), "{err}");
        cfg.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        cfg.check_admin_token().unwrap();
    }

    /// SR-19: the loopback `Host` names discovery accepts without `public_url`.
    #[test]
    fn loopback_hosts_sr19() {
        for ok in [
            "localhost",
            "LOCALHOST:8080",
            "127.0.0.1",
            "127.0.0.1:65535",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "localhost.evil.example",
            "127.0.0.1.evil",
            "127.0.0.2",
            "localhost:",
            "localhost:123456",
            "localhost:8080:1",
            "[::1]:",
            "[::1]x",
            "::1",
            "user@localhost",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
        // The docker demo listens on all interfaces, so it names its public URL.
        let docker = Config::from_toml(include_str!(
            "../../../examples/github-leak-demo/config.docker.toml"
        ))
        .unwrap();
        docker.server.check_public_url().unwrap();
        assert!(Config::default().server.check_public_url().is_ok());
    }

    /// S-9: an `http://` `public_url` off loopback is refused unless `allow_insecure_http`;
    /// https (TLS at a reverse proxy) and loopback http need no new key.
    #[test]
    fn plain_http_public_url_off_loopback_needs_allow_insecure_http_s9() {
        let at = |url: &str, insecure: bool| ServerSection {
            listen: "0.0.0.0:8080".parse().unwrap(),
            public_url: Some(url.into()),
            allow_insecure_http: insecure,
            tls: None,
            forwarded_client_cert: None,
        };
        for ok in [
            "https://attenuo.example.com",
            "https://10.0.0.5:8443/attenuo",
            "http://127.0.0.1:8080",
            "http://127.1.2.3",
            "http://localhost:8080",
            "http://LOCALHOST",
            "http://[::1]:8080/base",
        ] {
            at(ok, false).check_public_url().unwrap();
        }
        for bad in [
            "http://attenuo.example.com",
            "http://10.0.0.5:8080",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
            "http://localhost.example.com",
            "http://127.0.0.1.nip.io",
        ] {
            let err = at(bad, false).check_public_url().unwrap_err().to_string();
            assert!(err.contains("allow_insecure_http"), "{bad}: {err}");
            assert!(err.contains("https://"), "{bad}: {err}");
            at(bad, true).check_public_url().unwrap();
        }
        // The flag does not loosen anything else.
        assert!(at("ftp://a.example", true).check_public_url().is_err());
        let toml = Config::from_toml(
            "[server]\nlisten = \"0.0.0.0:8080\"\npublic_url = \"http://a.example\"\n\
             allow_insecure_http = true\n",
        )
        .unwrap();
        assert!(toml.server.allow_insecure_http);
        toml.server.check_public_url().unwrap();
        assert!(!Config::default().server.allow_insecure_http);
    }

    /// `[outgoing_tls]`: two values, nothing else, and nothing in the text of a config that
    /// does not change it.
    #[test]
    fn outgoing_tls_section_parses_strictly() {
        let parse = |v: &str| Config::from_toml(&format!("[outgoing_tls]\n{v}\n"));
        for default in ["", "key_exchange = \"prefer_post_quantum\""] {
            let cfg = parse(default).unwrap();
            assert_eq!(cfg, Config::default());
            let text = toml::to_string(&cfg).unwrap();
            assert!(!text.contains("outgoing_tls"), "{text}");
        }
        let cfg = parse("key_exchange = \"require_post_quantum\"").unwrap();
        assert_eq!(
            cfg.outgoing_tls.key_exchange,
            KeyExchange::RequirePostQuantum
        );
        assert_eq!(
            Config::from_toml(&toml::to_string(&cfg).unwrap()).unwrap(),
            cfg
        );
        for bad in ["key_exchange = \"off\"", "key_exchanges = \"x\""] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// `[server.tls]` parses with its two keys, refuses unknown and missing keys, and is unset
    /// by default.
    #[test]
    fn server_tls_section_parses_strictly() {
        assert_eq!(Config::default().server.tls, None);
        assert_eq!(Config::from_toml("[server]\n").unwrap().server.tls, None);
        let cfg = Config::from_toml(
            "[server]\npublic_url = \"https://localhost:8443\"\n[server.tls]\n\
             cert_pem_path = \"tls/server.crt\"\nkey_pem_path = \"tls/server.key\"\n",
        )
        .unwrap();
        assert_eq!(
            cfg.server.tls,
            Some(ServerTlsSection {
                cert_pem_path: "tls/server.crt".into(),
                key_pem_path: "tls/server.key".into(),
                client_certificates: ClientCertificates::Off,
                key_exchange: KeyExchange::PreferPostQuantum,
            })
        );
        cfg.server.check_public_url().unwrap();
        assert!(!cfg.server.asks_for_client_certificates());
        // `key_exchange`: "prefer_post_quantum" (the default) or "require_post_quantum",
        // nothing else. Written at its default it changes no section digest.
        let section = "[server]\npublic_url = \"https://localhost:8443\"\n[server.tls]\n\
                       cert_pem_path = \"tls/server.crt\"\nkey_pem_path = \"tls/server.key\"\n";
        let with_kx = |v: &str| Config::from_toml(&format!("{section}key_exchange = \"{v}\"\n"));
        let prefer = with_kx("prefer_post_quantum").unwrap();
        assert_eq!(prefer.server.tls, cfg.server.tls);
        let text = toml::to_string(&prefer.server.tls).unwrap();
        assert!(!text.contains("key_exchange"), "{text}");
        let require = with_kx("require_post_quantum").unwrap();
        assert_eq!(
            require.server.tls.as_ref().unwrap().key_exchange,
            KeyExchange::RequirePostQuantum
        );
        assert_eq!(
            cfg.section_digests()
                .unwrap()
                .differing(&require.section_digests().unwrap()),
            vec!["[server]"]
        );
        for bad in ["", "x25519", "off", "PREFER_POST_QUANTUM"] {
            assert!(with_kx(bad).is_err(), "{bad}");
        }
        let unknown = Config::from_toml(
            "[server.tls]\ncert_pem_path = \"a\"\nkey_pem_path = \"b\"\n\
             client_ca_pem_path = \"ca.pem\"\n",
        )
        .unwrap_err();
        assert!(
            format!("{unknown:#}").contains("client_ca_pem_path"),
            "{unknown:#}"
        );
        // `client_certificates`: "off" (the default) or "optional", nothing else.
        let with = |v: &str| {
            Config::from_toml(&format!(
                "[server.tls]\ncert_pem_path = \"a\"\nkey_pem_path = \"b\"\n\
                 client_certificates = {v}\n"
            ))
        };
        let optional = with("\"optional\"").unwrap();
        assert_eq!(
            optional.server.tls.as_ref().unwrap().client_certificates,
            ClientCertificates::Optional
        );
        assert!(optional.server.asks_for_client_certificates());
        assert_eq!(
            with("\"off\"")
                .unwrap()
                .server
                .tls
                .unwrap()
                .client_certificates,
            ClientCertificates::Off
        );
        for bad in ["\"required\"", "\"on\"", "true", "\"Optional\""] {
            assert!(with(bad).is_err(), "{bad}");
        }
        for missing in ["cert_pem_path = \"a\"\n", "key_pem_path = \"b\"\n", ""] {
            let toml = format!("[server.tls]\n{missing}");
            assert!(Config::from_toml(&toml).is_err(), "{toml}");
        }
    }

    /// With `[server.tls]` the public URL must be set and `https://`, and
    /// `allow_insecure_http` is refused; without it nothing changes.
    #[test]
    fn server_tls_needs_an_https_public_url() {
        let tls = Some(ServerTlsSection {
            cert_pem_path: "c".into(),
            key_pem_path: "k".into(),
            client_certificates: ClientCertificates::default(),
            key_exchange: KeyExchange::PreferPostQuantum,
        });
        let at = |listen: &str, url: Option<&str>, insecure: bool| ServerSection {
            listen: listen.parse().unwrap(),
            public_url: url.map(Into::into),
            allow_insecure_http: insecure,
            tls: tls.clone(),
            forwarded_client_cert: None,
        };
        at("0.0.0.0:8443", Some("https://attenuo.example.com"), false)
            .check_public_url()
            .unwrap();
        at("127.0.0.1:8443", Some("https://localhost:8443"), false)
            .check_public_url()
            .unwrap();
        for url in [
            "http://attenuo.example.com",
            "http://127.0.0.1:8443",
            "http://localhost",
        ] {
            for listen in ["0.0.0.0:8443", "127.0.0.1:8443"] {
                let err = at(listen, Some(url), false)
                    .check_public_url()
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("[server.tls]"), "{url}: {err}");
                assert!(err.contains("https://"), "{url}: {err}");
            }
        }
        let err = at("127.0.0.1:8443", None, false)
            .check_public_url()
            .unwrap_err()
            .to_string();
        assert!(err.contains("public_url is not"), "{err}");
        let err = at("0.0.0.0:8443", Some("https://attenuo.example.com"), true)
            .check_public_url()
            .unwrap_err()
            .to_string();
        assert!(err.contains("allow_insecure_http"), "{err}");
        // The https check does not replace the others.
        assert!(at("0.0.0.0:8443", Some("https://"), false)
            .check_public_url()
            .is_err());
    }

    #[test]
    fn url_host_is_loopback_parses_the_host() {
        for yes in [
            "http://localhost",
            "http://127.0.0.1:1/x",
            "http://127.255.0.1",
            "http://[::1]",
            "https://localhost:8443",
        ] {
            assert!(url_host_is_loopback(yes), "{yes}");
        }
        for no in [
            "http://user@example.com",
            "http://localhost@example.com",
            "http://example.com/127.0.0.1",
            "http://[::2]",
            "http://10.0.0.1",
            "not a url",
            "http://",
        ] {
            assert!(!url_host_is_loopback(no), "{no}");
        }
    }

    /// A config with these listeners and, when given, this `public_url`.
    fn served(main: &str, own: Option<&str>, public_url: Option<&str>) -> Config {
        let mut cfg = Config::default();
        cfg.server.listen = main.parse().unwrap();
        cfg.server.public_url = public_url.map(Into::into);
        cfg.admin.listen = own.map(|a| a.parse().unwrap());
        cfg
    }

    /// A server off loopback, and one on loopback with a `public_url` in front of it: what each
    /// refusal names.
    const REACHED: [(&str, Option<&str>, &str); 5] = [
        ("0.0.0.0:8080", None, "[server] listen = 0.0.0.0:8080"),
        ("10.1.2.3:8080", None, "[server] listen = 10.1.2.3:8080"),
        ("[::]:8080", None, "[server] listen = [::]:8080"),
        (
            "127.0.0.1:8080",
            Some("https://attenuo.example.com"),
            "[server] public_url = \"https://attenuo.example.com\"",
        ),
        (
            "[::1]:8080",
            Some("https://10.0.0.5:8443/a"),
            "[server] public_url = \"https://10.0.0.5:8443/a\"",
        ),
    ];

    /// A server that only its own host reaches.
    const LOCAL: [(&str, Option<&str>); 4] = [
        ("127.0.0.1:8080", None),
        ("[::1]:8080", None),
        ("127.0.0.1:8080", Some("http://localhost:8080")),
        ("127.0.0.1:8080", Some("https://127.0.0.1:8443")),
    ];

    /// Every shipped config: the loopback ones start as they are, the container ones through
    /// the keys they set (the chart sets those of `kind-config.toml` in the environment).
    const SHIPPED: [&str; 9] = [
        include_str!("../../../examples/github-leak-demo/config.toml"),
        include_str!("../../../examples/multi-hop-demo/config.toml"),
        include_str!("../../../examples/idp-exchange-demo/config.toml"),
        include_str!("../../../examples/spend-limit-demo/config.toml"),
        include_str!("../../../examples/wag-demo/config.toml"),
        include_str!("../../../examples/github-leak-demo/config.docker.toml"),
        include_str!("../../../config/example.toml"),
        include_str!("../../../deploy/compose-ha/attenuo.toml"),
        include_str!("../../../deploy/helm/attenuo/ci/kind-config.toml"),
    ];

    /// S-1: on a main listener that another host reaches, by its own address or through what
    /// `public_url` names, the admin API needs a listener of its own or the explicit
    /// `serve_on_main_listener`; on loopback nothing changes. The two keys exclude each other,
    /// and the admin listener cannot be the main one.
    #[test]
    fn admin_api_off_loopback_needs_its_own_listener_or_the_opt_in_s1() {
        // Loopback, nothing configured: on the main listener.
        for (main, url) in LOCAL {
            let mut cfg = served(main, None, url);
            cfg.check_admin_api().unwrap();
            assert!(cfg.admin.on_main_listener());
            cfg.admin.serve_on_main_listener = true;
            cfg.check_admin_api().unwrap();
        }
        for (main, url, named) in REACHED {
            let mut cfg = served(main, None, url);
            let err = cfg.check_admin_api().unwrap_err().to_string();
            assert!(err.contains(&format!("{named} is not loopback")), "{err}");
            assert!(err.contains("Set [admin] listen"), "{err}");
            assert!(err.contains("serve_on_main_listener = true"), "{err}");
            cfg.admin.serve_on_main_listener = true;
            cfg.check_admin_api().unwrap();
            for own in ["127.0.0.1:9102", "10.0.0.7:9102", "0.0.0.0:9102"] {
                let mut cfg = served(main, Some(own), url);
                cfg.check_admin_api().unwrap();
                assert!(!cfg.admin.on_main_listener());
                cfg.admin.serve_on_main_listener = true;
                let err = cfg.check_admin_api().unwrap_err().to_string();
                assert!(err.contains("contradict"), "{err}");
            }
        }
        let err = served("127.0.0.1:8080", Some("127.0.0.1:8080"), None)
            .check_admin_api()
            .unwrap_err()
            .to_string();
        assert!(err.contains("port of its own"), "{err}");
        // Port 0 (tests): two different ports once bound.
        served("127.0.0.1:0", Some("127.0.0.1:0"), None)
            .check_admin_api()
            .unwrap();
        // From TOML: absent by default, both keys read.
        let cfg = Config::from_toml("").unwrap();
        assert_eq!(cfg.admin.listen, None);
        assert!(!cfg.admin.serve_on_main_listener);
        for key in [
            "listen = \"127.0.0.1:9102\"",
            "serve_on_main_listener = true",
        ] {
            let toml = format!("[server]\nlisten = \"0.0.0.0:8080\"\n\n[admin]\n{key}\n");
            Config::from_toml(&toml).unwrap().check_admin_api().unwrap();
        }
        for text in SHIPPED {
            Config::from_toml(text).unwrap().check_admin_api().unwrap();
        }
    }

    /// The listener with the forwarded certificates and the console's addresses do not serve
    /// the admin API of the main listener, so they ask for neither of its keys.
    #[test]
    fn listeners_without_the_admin_api_do_not_count_for_it() {
        let far: SocketAddr = "10.0.0.5:9103".parse().unwrap();
        let mut cfg = served("127.0.0.1:8080", None, Some("https://localhost:8443"));
        cfg.dev.allow_root_mint = true;
        cfg.server.forwarded_client_cert = Some(ForwardedClientCertSection {
            listen: far,
            trusted_peers: vec!["10.0.3.0/24".into()],
        });
        cfg.check_admin_api().unwrap();
        cfg.server.forwarded_client_cert = None;
        cfg.admin_ui = Config::from_toml(
            "[admin_ui]\nenabled = true\n[admin_ui.oidc]\nissuer = \"https://idp.example\"\n\
             client_id = \"console\"\nredirect_uri = \"https://a.example/admin/ui/callback\"\n",
        )
        .unwrap()
        .admin_ui;
        cfg.admin_ui.listen = far;
        assert!(cfg.exposed().is_some());
        cfg.check_admin_api().unwrap();
    }

    /// SR-15 with S-1: an `[admin] listen` off loopback is exposure, as `[server] listen` is.
    #[test]
    fn an_admin_listener_off_loopback_needs_a_strong_admin_token() {
        let mut cfg = Config::default();
        cfg.admin.token = Some("short".into());
        cfg.admin.listen = Some("127.0.0.1:9102".parse().unwrap());
        cfg.check_admin_token().unwrap();
        cfg.admin.listen = Some("0.0.0.0:9102".parse().unwrap());
        let err = cfg.check_admin_token().unwrap_err().to_string();
        assert!(err.contains("[admin] listen = 0.0.0.0:9102"), "{err}");
        cfg.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        cfg.check_admin_token().unwrap();
    }

    /// S-3: the dev root mint is refused when another host reaches the listener that has it, by
    /// that listener's address or through what `public_url` names, unless the demo-only
    /// `allow_root_mint_off_loopback` is set.
    #[test]
    fn dev_root_mint_is_refused_off_loopback_s3() {
        let check = |cfg: &Config, mint: bool, off: bool| {
            let mut cfg = cfg.clone();
            // What the check of the admin API itself asks for is not what is tested here.
            cfg.admin.serve_on_main_listener = cfg.admin.on_main_listener();
            cfg.dev.allow_root_mint = mint;
            cfg.dev.allow_root_mint_off_loopback = off;
            cfg.check_admin_api().map_err(|e| e.to_string())
        };
        let refused = |cfg: &Config, named: &str| {
            let err = check(cfg, true, false).unwrap_err();
            assert!(err.contains("[dev] allow_root_mint = true"), "{err}");
            assert!(err.contains(&format!("{named} is not loopback")), "{err}");
            assert!(err.contains("allow_root_mint_off_loopback"), "{err}");
            for (mint, off) in [(true, true), (false, false), (false, true)] {
                check(cfg, mint, off).unwrap();
            }
        };
        for (main, url, named) in REACHED {
            refused(&served(main, None, url), named);
            // With a listener of its own only that address counts.
            check(&served(main, Some("127.0.0.1:9102"), url), true, false).unwrap();
            let own = served(main, Some("10.0.0.7:9102"), url);
            refused(&own, "[admin] listen = 10.0.0.7:9102");
        }
        for (main, url) in LOCAL {
            check(&served(main, None, url), true, false).unwrap();
            let own = served(main, Some("0.0.0.0:9102"), url);
            refused(&own, "[admin] listen = 0.0.0.0:9102");
        }
        // Every shipped config that turns the mint on still loads: the loopback demos as they
        // are, the docker variant through the demo-only opt-in.
        for text in SHIPPED {
            let cfg = Config::from_toml(text).unwrap();
            cfg.check_admin_api().unwrap();
            cfg.server.check_public_url().unwrap();
        }
        let docker = Config::from_toml(include_str!(
            "../../../examples/github-leak-demo/config.docker.toml"
        ))
        .unwrap();
        assert!(docker.dev.allow_root_mint && docker.dev.allow_root_mint_off_loopback);
        assert!(!docker.server.listen.ip().is_loopback());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::from_toml("[server]\nlisten = \"127.0.0.1:1\"\nlsten = 1\n").is_err());
    }

    /// Nested tables refuse unknown keys too, and the error names the key. Each of these
    /// would otherwise fail open: the tool would not be sensitive, the grant unconstrained.
    #[test]
    fn unknown_keys_in_nested_tables_are_rejected() {
        let refused = |text: &str, key: &str| {
            let err = Config::from_toml(text).unwrap_err().to_string();
            assert!(err.contains(&format!("unknown field `{key}`")), "{err}");
        };
        refused(
            "[policy.catalog.github.delete_repo]\nsensitve = true\n",
            "sensitve",
        );
        refused(
            "[[upstreams]]\nname = \"github\"\nurl = \"http://127.0.0.1:1/mcp\"\ntimeout = 5\n",
            "timeout",
        );
        refused(
            "[[root_grants]]\nissuer = \"i\"\nagent = \"a\"\n\
             capabilities = [{ server = \"github\", tool = \"create_issue\", \
             constraint = { repo = { op = \"prefix\", value = \"acme/\" } } }]\n",
            "constraint",
        );
        // The correctly spelt forms still load, string and table alike.
        let cfg = Config::from_toml(
            "[policy.catalog.github.delete_repo]\nsensitive = true\n\
             [[upstreams]]\nname = \"github\"\nurl = \"http://127.0.0.1:1/mcp\"\n\
             [[root_grants]]\nissuer = \"i\"\nagent = \"a\"\n\
             capabilities = [\"github:*\", { server = \"github\", tool = \"create_issue\", \
             constraints = { repo = { op = \"prefix\", value = \"acme/\" } }, \
             limits = { calls = 3 } }]\n",
        )
        .unwrap();
        let caps = capability_set(&cfg.root_grants[0].capabilities).unwrap();
        assert_eq!(caps.len(), 2);
        let full = cfg.root_grants[0].capabilities[1].to_capability().unwrap();
        assert_eq!(full.constraints.len(), 1);
        assert_eq!(full.limits.calls, Some(3));
        assert!(
            cfg.policy
                .load_catalog()
                .unwrap()
                .get("github", "delete_repo")
                .sensitive
        );
    }

    /// The JSON catalog at `catalog_path` is read through the same strict `ToolAttrs`.
    #[test]
    fn unknown_keys_in_catalog_path_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.json");
        std::fs::write(&path, r#"{"github": {"delete_repo": {"sensitve": true}}}"#).unwrap();
        let mut policy = Config::default().policy;
        policy.catalog_path = Some(path.clone());
        let err = policy.load_catalog().unwrap_err().to_string();
        assert!(err.contains("unknown field `sensitve`"), "{err}");
        std::fs::write(&path, r#"{"github": {"delete_repo": {"sensitive": true}}}"#).unwrap();
        assert!(
            policy
                .load_catalog()
                .unwrap()
                .get("github", "delete_repo")
                .sensitive
        );
    }

    #[test]
    fn cap_spec_forms() {
        let short: CapSpec = serde_json::from_value(serde_json::json!("github:read_*")).unwrap();
        assert_eq!(
            short.to_capability().unwrap(),
            Capability::new("github", "read_*")
        );
        let full: CapSpec = serde_json::from_value(serde_json::json!({
            "server": "github", "tool": "create_issue",
            "constraints": {"repo": {"op": "prefix", "value": "acme/"}}
        }))
        .unwrap();
        assert_eq!(full.to_capability().unwrap().constraints.len(), 1);
        // The table form is strict in JSON as in TOML.
        let err = serde_json::from_value::<CapSpec>(serde_json::json!({
            "server": "github", "tool": "create_issue",
            "constraint": {"repo": {"op": "prefix", "value": "acme/"}}
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown field `constraint`"), "{err}");
        assert!(CapSpec::Short("nocolon".into()).to_capability().is_err());
        assert!(CapSpec::Short(":x".into()).to_capability().is_err());
    }
}
