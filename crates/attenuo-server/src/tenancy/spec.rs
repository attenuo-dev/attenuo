//! `tenant.toml`: what one tenant's file may hold, and how it is loaded into a
//! [`TenantSpec`] (ADR-0039 section 2, "What a `tenant.toml` may hold").
//!
//! The file may hold these top-level keys and nothing else:
//!
//! - `enabled` (default `true`) and `display_name`;
//! - `[issuer]` with lifetimes only (`default_ttl_seconds`, `max_ttl_seconds`,
//!   `lease_interval_seconds`): the issuer URL and audience are derived from the tenant's
//!   name, and the key location is set by the platform (`[tenancy] keys_directory` or
//!   `[tenancy.vault]`), so `issuer`, `audience`, `private_key_pem_path`,
//!   `previous_key_paths`, `previous_audit_key_paths` and `[issuer.vault]` are refused;
//! - `[policy]`, `[[idps]]`, `[[agents]]`, `[[peps]]`, `[[actor_trust]]`, `[[root_grants]]`,
//!   `[[upstreams]]`, `[[ext_authz]]`, `[approvals]` with `[approvals.notify]`,
//!   `[leases.notify]` and `[[audit.export]]`, each with the platform's own keys and checks;
//! - `[[token_brokers]]` (ADR-0046, experimental), with the platform's own keys and checks: the
//!   token endpoints that give its users' own tokens for its upstreams with `kind =
//!   "user_exchange"`;
//! - `[connect]` and `[[upstream_providers]]` (ADR-0046 section 8), with the platform's own keys
//!   and checks: a tenant that has one of them, or an upstream with `kind = "user_connection"`,
//!   is refused until a later release turns them on;
//! - `[limits]` with the caps of ADR-0039 section 8, each at most the platform's;
//! - `[[operators]]`, the tenant's own admin operators (ADR-0039 section 4): `name`,
//!   `token_sha256`, `role` and `expires_at`, as `[[admin.operators]]`, each in the scope of
//!   this tenant only. `scope` and `tenant` are refused: a tenant file cannot define a
//!   platform operator, an operator of another tenant, or widen its own scope.
//! - `[[console_roles]]`, which console sign-ins get a role in this tenant (ADR-0039 section
//!   9): `claim`, `value` and `role`, as `[[admin_ui.oidc.roles]]`, at most
//!   [`MAX_CONSOLE_ROLES`] entries. `scope` and `tenant` are refused: a tenant's mappings
//!   give roles in that tenant only, never on the platform or in another tenant.
//!
//! Every platform-only section (`[server]`, `[outgoing_tls]`, `[store]`, `[admin]`,
//! `[admin_ui]`, `[dev]`, `[metrics]`, `[telemetry]`, `[logging]`, `[proxy]`, `[token]`,
//! `[authzen]`, `[oauth_discovery]`, `[tenancy]`, the other keys of `[audit]` and `[leases]`) is
//! refused, and so is any unknown key. `[audit.retention]` is in the ADR's list but is refused
//! until the PR that defines it.
//!
//! **Bounded lists.** Each list of the file has a most number of entries
//! (`crate::tenancy::bounds`), checked before a path it names is opened.
//!
//! **No secret from the platform's environment.** A key that names an environment variable
//! (`[upstreams.credential] secret_env`, `[[audit.export]] token_env` and `hmac_secret_env`,
//! `[approvals.notify]` and `[leases.notify]` `secret_env` and `headers`) is refused: the
//! variables are the platform's, and a tenant naming `ATTENUO_ADMIN_TOKEN` as its upstream's
//! credential would send it to a host of its choice. The `*_path` keys, inside the tenant's
//! directory, are the way: a tenant's notifier signs with the secret in its `secret_path`
//! file, which it must set (`crate::tenancy::workers`).
//!
//! **Loading.** The file is read through its checked path; every path it names passes the
//! path rule ([`crate::tenancy::paths`]) and is replaced by its canonical path; every URL
//! passes the load-time egress check ([`crate::tenancy::egress`]); then the sections are
//! checked by the same code that checks the platform's own (`Config::check_server_names`, the
//! policy engine build, `ClientRules::check`, the IdP and actor-trust registries, the
//! upstream-credential and export checks), on a copy of the platform config with the tenant's
//! sections in place. Nothing is started: no client, notifier or sink.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use attenuo_core::TenantId;
use serde::{Deserialize, Serialize};

use crate::config::{
    ActorTrustConfig, AgentConfig, ApprovalsSection, ClientCrlRule, Config, IdpConfig,
    LeaseNotifySection, PepConfig, PolicySection, RootGrant, TenantCaps,
};
use crate::tenancy::beneath::FileId;
use crate::tenancy::bounds::{self, short};
use crate::tenancy::digests::{ContentSha256, FileDigest, FileDigests, Shown};
use crate::tenancy::egress::EgressAllow;
use crate::tenancy::paths::{
    larger_than, name_of, FileNames, TenantDir, MAX_FILE_BYTES, MAX_TENANT_BYTES,
    MAX_TENANT_FILE_BYTES,
};

/// The file of a tenant, in its directory.
pub const TENANT_FILE: &str = "tenant.toml";

/// The top-level keys a `tenant.toml` may hold.
pub const ALLOWED: &[&str] = &[
    "enabled",
    "display_name",
    "issuer",
    "policy",
    "idps",
    "token_brokers",
    "connect",
    "upstream_providers",
    "agents",
    "peps",
    "actor_trust",
    "root_grants",
    "upstreams",
    "ext_authz",
    "approvals",
    "leases",
    "audit",
    "limits",
    "operators",
    "console_roles",
];

/// Sections of the platform config a `tenant.toml` may not set.
pub const PLATFORM_ONLY: &[&str] = &[
    "server",
    "outgoing_tls",
    "store",
    "admin",
    "admin_ui",
    "dev",
    "metrics",
    "telemetry",
    "logging",
    "proxy",
    "token",
    "authzen",
    "oauth_discovery",
    "tenancy",
];

/// Sections ADR-0039 lists for a `tenant.toml` that no PR has defined yet, with the PR.
const LATER: &[(&str, &str)] = &[(
    "wag_issuers",
    "[[wag_issuers]] (Workload Authorization Grant intake, experimental)",
)];

/// The most `[[console_roles]]` entries one `tenant.toml` may hold: every console request
/// reads every tenant's mappings, so each tenant's share of that work is bounded.
pub const MAX_CONSOLE_ROLES: usize = 32;

/// One `[[console_roles]]` entry of a `tenant.toml` (ADR-0039 section 9): a console sign-in
/// whose ID token claim `claim` is `value` (or a list holding it) gets `role` in this tenant
/// only. No `scope` or `tenant` key: the file cannot give a role anywhere else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantConsoleRole {
    /// The claim read from the ID token.
    pub claim: String,
    /// The value it must have, compared exactly.
    pub value: String,
    /// The role given in this tenant.
    pub role: crate::operators::AdminRole,
}

/// `[issuer]` of a tenant: lifetimes only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantIssuer {
    /// As the platform's `[issuer] default_ttl_seconds`; the platform's when unset.
    #[serde(default)]
    pub default_ttl_seconds: Option<u64>,
    /// As the platform's `[issuer] max_ttl_seconds`; the platform's when unset, else this
    /// tenant's `default_ttl_seconds`.
    #[serde(default)]
    pub max_ttl_seconds: Option<u64>,
    /// As the platform's `[issuer] lease_interval_seconds`; the platform's when unset.
    #[serde(default)]
    pub lease_interval_seconds: Option<u64>,
}

/// `[leases]` of a tenant: its notifier only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantLeases {
    /// `[leases.notify]`.
    #[serde(default)]
    pub notify: Option<LeaseNotifySection>,
}

/// `[audit]` of a tenant: its export sinks only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantAudit {
    /// `[[audit.export]]`.
    #[serde(default)]
    pub export: Vec<crate::audit_export::config::ExportSinkConfig>,
}

/// `[limits]` of a tenant: caps that may only lower the platform's (ADR-0039 section 8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantLimits {
    /// Requests in flight.
    #[serde(default)]
    pub max_in_flight: Option<u64>,
    /// Callers per rate-limit table.
    #[serde(default)]
    pub rate_limit_max_keys: Option<u64>,
    /// Replay markers.
    #[serde(default)]
    pub replay_capacity: Option<u64>,
    /// Audit records waiting for the writer.
    #[serde(default)]
    pub audit_queue_max: Option<u64>,
    /// Live leases.
    #[serde(default)]
    pub max_live_leases: Option<u64>,
    /// Pending approvals.
    #[serde(default)]
    pub max_pending_approvals: Option<u64>,
    /// Bytes of the policy file.
    #[serde(default)]
    pub max_policy_bytes: Option<u64>,
    /// Checks the policies may take against the tenant's schema.
    #[serde(default)]
    pub max_policy_checks: Option<u64>,
    /// MCP session bindings of the tenant's proxy.
    #[serde(default)]
    pub max_sessions: Option<u64>,
    /// Streams of the tenant's proxy open at once.
    #[serde(default)]
    pub max_streams: Option<u64>,
}

fn yes() -> bool {
    true
}

/// A parsed `tenant.toml`. After [`load`], every path in it is the canonical path inside the
/// tenant's directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantFile {
    /// `false`: the tenant is recorded and reported, and serves nothing (ADR-0039 section 2,
    /// "Disabling"). Default `true`.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// A name to show; may change.
    #[serde(default)]
    pub display_name: Option<String>,
    /// `[issuer]`: lifetimes only.
    #[serde(default)]
    pub issuer: TenantIssuer,
    /// `[policy]`.
    #[serde(default)]
    pub policy: PolicySection,
    /// `[[idps]]`.
    #[serde(default)]
    pub idps: Vec<IdpConfig>,
    /// `[[token_brokers]]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_brokers: Vec<crate::config::TokenBroker>,
    /// `[connect]` and `[[connect.sign_in]]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<crate::config::ConnectSection>,
    /// `[[upstream_providers]]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_providers: Vec<crate::config::UpstreamProvider>,
    /// `[[agents]]`.
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    /// `[[peps]]`.
    #[serde(default)]
    pub peps: Vec<PepConfig>,
    /// `[[actor_trust]]`.
    #[serde(default)]
    pub actor_trust: Vec<ActorTrustConfig>,
    /// `[[root_grants]]`.
    #[serde(default)]
    pub root_grants: Vec<RootGrant>,
    /// `[[upstreams]]`.
    #[serde(default)]
    pub upstreams: Vec<attenuo_proxy::UpstreamConfig>,
    /// `[[ext_authz]]`.
    #[serde(default)]
    pub ext_authz: Vec<attenuo_proxy::ExtAuthzRoute>,
    /// `[approvals]` and `[approvals.notify]`.
    #[serde(default)]
    pub approvals: ApprovalsSection,
    /// `[leases.notify]`.
    #[serde(default)]
    pub leases: TenantLeases,
    /// `[[audit.export]]`.
    #[serde(default)]
    pub audit: TenantAudit,
    /// `[limits]`.
    #[serde(default)]
    pub limits: TenantLimits,
    /// `[[operators]]`: the tenant's own admin operators, in its scope only (ADR-0039
    /// section 4). Checked by [`crate::operators::AdminCredentials::of_tenant`]; `scope` and
    /// `tenant` are refused before that, when the file is read.
    #[serde(default)]
    pub operators: Vec<crate::config::AdminOperator>,
    /// `[[console_roles]]`: the console sign-ins that get a role in this tenant only.
    #[serde(default)]
    pub console_roles: Vec<TenantConsoleRole>,
}

/// A loaded, validated tenant: what the registry holds for a tenant other than the default
/// until PR 7 and PR 8 of the plan build its keys, pipeline and routes from it.
#[derive(Debug, Clone)]
pub struct TenantSpec {
    /// The tenant.
    pub id: TenantId,
    /// `enabled` of its file.
    pub enabled: bool,
    /// The file, with canonical paths.
    pub file: TenantFile,
    /// The caps in force: the platform's, lowered by the file's `[limits]`.
    pub caps: TenantCaps,
    /// Each file the server reads for it, by the name `tenant.toml` writes, `tenant.toml`
    /// first, with the SHA-256 of its content: for the compares of this process. What is shown
    /// of them is `shown`.
    pub files: FileDigests,
    /// The names in `files` of the paths in `file`.
    names: FileNames,
    /// The credentials of its `[[operators]]`, each in this tenant's scope
    /// ([`crate::operators::AdminCredentials::of_tenant`]). The admin routes authenticate them
    /// while the tenant is enabled.
    pub operators: std::sync::Arc<crate::operators::AdminCredentials>,
    /// Why the file's `[[console_roles]]` give no role, when they map a claim the platform's
    /// `[admin_ui.oidc] tenant_claims` does not list ([`console_roles_refusal`]): the tenant is
    /// served all the same, with no console role, and `GET /admin/tenants` shows the reason.
    pub console_roles_refused: Option<String>,
    /// What decides the token of a user at each upstream with `kind = "user_exchange"`
    /// (ADR-0046), with the digests in `files` of the files it names: which of the tenant's
    /// tokens outlive a tenants reload ([`crate::user_exchange::Tokens::put_in_force`]).
    pub(crate) user_exchange: std::sync::Arc<crate::user_exchange::Settings>,
    /// What decides where a user's login at each tool may go, as `user_exchange`
    /// ([`crate::user_connection::Settings`], ADR-0046 section 8).
    pub(crate) user_connection: std::sync::Arc<crate::user_connection::Settings>,
}

impl TenantSpec {
    /// What may be shown of its files, on the store whose key is `key`.
    pub(crate) fn shown(&self, key: &attenuo_audit::TenantFileKey) -> Shown {
        self.files.shown(key, &self.id)
    }

    /// The name of the file at `canonical`, a path of [`file`](Self::file) that the server reads,
    /// as `tenant.toml` writes it ([`FileNames::of`]).
    pub(crate) fn name_of(&self, canonical: &Path) -> Option<&str> {
        self.names.of(canonical)
    }

    /// The digest of the file at `canonical`, as [`name_of`](Self::name_of) takes it.
    pub(crate) fn digest_of(&self, canonical: &Path) -> Option<&FileDigest> {
        self.files.get(self.name_of(canonical)?)
    }

    /// Whether every path of its file is the same place as in `other`. The same names can lead
    /// elsewhere with the same content, as when a mounted volume is written again. Until a load
    /// puts the new places in force, each build finds the files anew ([`read_checked`]).
    pub(crate) fn same_places(&self, other: &Self) -> bool {
        places(&self.file) == places(&other.file)
    }

    /// Whether a path of its file leads to another place in `now` than when the tenant was
    /// loaded. `None` when `now` is of another `tenant.toml`, whose paths are other ones: the
    /// tenant's digest shows that change.
    pub(crate) fn moved(&self, now: &Places) -> Option<bool> {
        let loaded = &self.files.get(TENANT_FILE)?.sha256;
        (*loaded == now.tenant_toml).then(|| places(&self.file) != now.at)
    }
}

/// Every path of `file`, in the order of [`path_fields`], with what it names.
fn places(file: &TenantFile) -> Vec<(PathBuf, Use)> {
    let mut file = file.clone();
    let fields = path_fields(&mut file).into_iter();
    fields.map(|(_, path, of)| (path.clone(), of)).collect()
}

/// What [`load`] needs from the platform.
pub struct LoadContext<'a> {
    /// The platform config: the sections a tenant cannot set, and the base of the checks.
    pub platform: &'a Config,
    /// The tenants directory (canonical).
    pub directory: &'a Path,
    /// `[tenancy] egress_allow`.
    pub egress: &'a EgressAllow,
    /// The caps of `[tenancy]`.
    pub caps: TenantCaps,
    /// The caps of the tenants `[tenancy.overrides]` names, by name, each in place of
    /// [`caps`](Self::caps) for its tenant ([`crate::config::TenancySection::caps_of`]).
    pub overrides: &'a std::collections::BTreeMap<String, TenantCaps>,
    /// The time the checks of time-bound files (CRLs) use.
    pub now: time::OffsetDateTime,
    /// The platform guard in force (plan PR 9): the tenant's policies are checked with it, so
    /// a tenant whose schema the guard does not validate against is refused and keeps what it
    /// had.
    pub guard: Option<std::sync::Arc<attenuo_policy::Guard>>,
    /// Which tenants' policies are known to build, so that unchanged ones are not built again.
    pub(crate) policies: crate::tenancy::policy_checks::PolicyPass<'a>,
}

/// Load the tenant `id` from its directory under `parent` (canonical).
///
/// # Errors
///
/// Why the tenant is refused, as text that starts with ``tenant `<name>`:`` and names the
/// section and the rule; never a file's contents.
pub fn load(parent: &Path, id: &TenantId, cx: &LoadContext<'_>) -> Result<TenantSpec, String> {
    read(parent, id, cx)?.check(cx).map(|loaded| loaded.spec)
}

/// The part of [`load`] that reads the disk, so that a caller can give it a time limit
/// ([`crate::tenancy::reads`]): every file of the tenant `id`, each once. All it judges is what
/// it needs to find them: `tenant.toml` names the others, so it is parsed here, and its keys,
/// paths and URLs are checked before another file is opened. [`ReadTenant::check`] does the
/// rest from the bytes and reads no file.
///
/// A refusal forgets what is known of the tenant's policies, here where it is decided: a read
/// goes on when nobody waits for it any more.
///
/// # Errors
///
/// As [`load`].
pub(crate) fn read(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
) -> Result<ReadTenant, String> {
    read_inner(parent, id, cx, &LoadMode::default()).map_err(|e| {
        cx.policies.forget(id.as_str());
        format!("tenant `{id}`: {e}")
    })
}

/// [`read`], and nothing is logged, neither here nor by [`ReadTenant::check`]: for the cluster
/// report ([`crate::tenancy::report_checks`]), which runs every few seconds. A refusal leaves
/// what is known of the tenant's policies: it is no load's.
///
/// # Errors
///
/// As [`load`], without the tenant's name.
pub(crate) fn read_quietly(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
) -> Result<ReadTenant, String> {
    let mode = LoadMode {
        quiet_warnings: true,
        ..LoadMode::default()
    };
    read_inner(parent, id, cx, &mode)
}

/// The files of a tenant as [`read`] read them, not checked yet.
pub(crate) struct ReadTenant {
    id: TenantId,
    /// `tenant.toml`, with canonical paths.
    file: TenantFile,
    caps: TenantCaps,
    /// As [`TenantSpec::files`].
    files: FileDigests,
    console_roles_refused: Option<String>,
    bytes: std::sync::Arc<crate::tenancy::files::CheckedFiles>,
    /// As [`TenantSpec::names`].
    names: FileNames,
    /// Whether the read was a quiet one (for one of the tenant's own routes, or the cluster
    /// report): then [`check`](Self::check) logs nothing of what it builds either.
    quiet_warnings: bool,
}

/// A tenant that loaded, with the bytes it was checked from: what is built from them needs no
/// further read.
pub(crate) struct LoadedTenant {
    /// The tenant.
    pub(crate) spec: TenantSpec,
    /// Its files.
    pub(crate) files: std::sync::Arc<crate::tenancy::files::CheckedFiles>,
}

impl ReadTenant {
    /// The digests of the files read.
    pub(crate) fn files(&self) -> &FileDigests {
        &self.files
    }

    /// Check the sections of the tenant from the bytes [`read`] read, and nothing else: its
    /// policies are parsed and validated here, which takes the processor's time and none of a
    /// disk's, unless [`LoadContext::policies`] knows that they build. A refusal forgets what
    /// is known of them, as one of [`read`].
    ///
    /// # Errors
    ///
    /// As [`load`].
    pub(crate) fn check(self, cx: &LoadContext<'_>) -> Result<LoadedTenant, String> {
        let Self {
            id,
            file,
            caps,
            files,
            console_roles_refused,
            bytes,
            names,
            quiet_warnings,
        } = self;
        let check = || -> Result<_, String> {
            crate::tenancy::files::with_checked(std::sync::Arc::clone(&bytes), || {
                check_sections(cx, &id, &caps, &file, quiet_warnings)
            })?;
            let operators = crate::operators::AdminCredentials::of_tenant(&id, &file.operators)
                .map_err(|e| format!("{e:#}"))?;
            let user_exchange = crate::user_exchange::Settings::of(
                &file.upstreams,
                &file.token_brokers,
                &file.idps,
                |path| Some(files.get(names.of(path)?)?.sha256.clone()),
            )
            .map_err(|e| format!("{e:#}"))?;
            let user_connection = crate::user_connection::Settings::of_sections(
                file.connect.as_ref(),
                &file.idps,
                &file.upstreams,
                &file.upstream_providers,
                |path| Some(files.get(names.of(path)?)?.sha256.clone()),
            )
            .map_err(|e| format!("{e:#}"))?;
            Ok((operators, user_exchange, user_connection))
        };
        let (operators, user_exchange, user_connection) = check().map_err(|e| {
            cx.policies.forget(id.as_str());
            format!("tenant `{id}`: {}", short(e, cx.directory))
        })?;
        Ok(LoadedTenant {
            spec: TenantSpec {
                enabled: file.enabled,
                id,
                files,
                names,
                file,
                caps,
                operators: std::sync::Arc::new(operators),
                console_roles_refused,
                user_exchange: std::sync::Arc::new(user_exchange),
                user_connection: std::sync::Arc::new(user_connection),
            },
            files: bytes,
        })
    }
}

/// Why a load for a tenant's own route ([`read_for_tenant_route`]) refused the tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteLoadError {
    /// `tenant.toml` is not the one whose digest the route checked, or a file changed while it
    /// was read: the files changed while the route ran. Nothing else is said.
    FilesChanged,
    /// The tenant does not load. The text names no reason of the egress rule: a URL the rule
    /// refuses reads as [`crate::tenancy::egress::REFUSED`], and the reason is in the
    /// platform's log.
    Refused(String),
}

/// How [`read_inner`] reads: the defaults are a tenants reload's.
#[derive(Debug, Default)]
struct LoadMode {
    /// The SHA-256 `tenant.toml` must have: the bytes read are checked against it
    /// before anything in them is used, so the load works from the one read the caller
    /// checked.
    tenant_file_sha256: Option<ContentSha256>,
    /// Set when `tenant.toml` did not have [`tenant_file_sha256`](Self::tenant_file_sha256), or
    /// a file changed while it was read ([`TenantDir::changed`]).
    files_changed: std::cell::Cell<bool>,
    /// A URL the egress rule refuses reads as the fixed text, its reason logged.
    redact_egress: bool,
    /// The warnings of the console roles, and all that the checks of the sections log of what
    /// they build, are not logged. The tenant's own admin can ask for such a load at any time,
    /// so its route would write them to the platform's log again and again. So would the
    /// cluster report.
    quiet_warnings: bool,
}

/// Read the tenant `id` for one of its own routes (a policy reload): as [`read`], from the
/// `tenant.toml` whose SHA-256 is `tenant_file_sha256` (the one the route compared with the
/// files in force), and with no reason of the egress rule in the answer. Nothing is
/// logged of what the load builds, and no warning of the console roles: a start and a tenants
/// reload log them, `GET /admin/tenants` shows `console_roles_refused`, and a policy reload
/// logs what it puts in force ([`crate::tenancy::policy_reload`]). The tenant writes
/// its files and may change them at any time; this way what it reads back cannot tell it
/// which of its URLs reach the server's own addresses or the list's ranges.
///
/// # Errors
///
/// [`RouteLoadError::FilesChanged`] when `tenant.toml` is not that one or a file changed while
/// it was read, else
/// [`RouteLoadError::Refused`] with why it does not load.
pub(crate) fn read_for_tenant_route(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
    tenant_file_sha256: &ContentSha256,
) -> Result<ReadTenant, RouteLoadError> {
    let mode = LoadMode {
        tenant_file_sha256: Some(tenant_file_sha256.clone()),
        redact_egress: true,
        quiet_warnings: true,
        ..LoadMode::default()
    };
    read_inner(parent, id, cx, &mode).map_err(|e| {
        cx.policies.forget(id.as_str());
        if mode.files_changed.get() {
            RouteLoadError::FilesChanged
        } else {
            RouteLoadError::Refused(format!("tenant `{id}`: {e}"))
        }
    })
}

/// The platform's log of the reasons a tenant's own route was not told (an egress refusal):
/// one line per tenant a minute.
static ROUTE_REFUSAL_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// The digests of the tenant `id`'s files as they are on disk now: `tenant.toml` and every file
/// it names, read through the path rule, as [`load`] digests them. Nothing else is checked and
/// nothing is built (no policy engine, registry or client list), so it is cheap enough for the
/// periodic cluster report. A file that a load would refuse for its content gives a digest all
/// the same: the report compares bytes.
///
/// # Errors
///
/// When `tenant.toml` or a file it names cannot be found or read through the path rule, or
/// `tenant.toml` does not parse; the text starts with ``tenant `<name>`:``.
pub fn file_digests(parent: &Path, id: &TenantId) -> Result<FileDigests, String> {
    files_state(parent, id).map(|state| state.files)
}

/// Where the paths of a `tenant.toml` lead, found through the path rule.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    /// The SHA-256 of the `tenant.toml`.
    tenant_toml: ContentSha256,
    /// As [`places`] gives them.
    at: Vec<(PathBuf, Use)>,
}

/// A tenant's files as they are on disk ([`files_state`]).
#[derive(Debug, Clone)]
pub struct FilesState {
    /// As [`file_digests`] gives them.
    pub files: FileDigests,
    /// Whether `tenant.toml` enables the tenant: what the cluster report needs to tell a tenant
    /// that would have keys from one that would not.
    pub enabled: bool,
    /// Where they are.
    pub(crate) places: Places,
}

/// The [`FilesState`] of the tenant `id` as it is on disk now.
///
/// # Errors
///
/// As [`file_digests`].
pub fn files_state(parent: &Path, id: &TenantId) -> Result<FilesState, String> {
    let state = || {
        let mut dir = TenantDir::open(parent, id.clone())?;
        let (file_path, bytes, text) = read_tenant_file(&dir, MAX_TENANT_FILE_BYTES)?;
        let refused = |e: toml::de::Error| {
            format!(
                "{TENANT_FILE}: {}",
                crate::config::toml_error_text(&text, &e)
            )
        };
        bounds::check(&text.parse().map_err(refused)?)?;
        let mut file: TenantFile = toml::from_str(&text).map_err(refused)?;
        let marked = check_paths(&mut dir, &mut file)?;
        Ok(FilesState {
            files: digest_files(&dir, &file_path, &bytes, &marked)?,
            enabled: file.enabled,
            places: Places {
                tenant_toml: ContentSha256::of(&bytes),
                at: places(&file),
            },
        })
    };
    state().map_err(|e: String| format!("tenant `{id}`: {}", short(e, parent)))
}

/// The largest `tenant.toml` that [`moved_now`] reads. A load reads up to 4 MiB
/// ([`MAX_TENANT_FILE_BYTES`]), which takes long to parse; this is room for more than a thousand entries.
pub(crate) const LOOK_BYTES: u64 = 256 * 1024;

/// How long [`moved_now`] follows the paths of one tenant.
pub(crate) const LOOK_TIME: std::time::Duration = std::time::Duration::from_millis(500);

// Some tenants that use up their time still leave some for the others.
const _: () = assert!(
    LOOK_TIME.as_millis() * 10 <= crate::tenancy::readiness::LIST_READS_DEADLINE.as_millis()
);

/// Whether a path of the tenant of `spec`, loaded from `parent`, leads to another place now
/// ([`TenantSpec::moved`]), for a list of many tenants: what one of them has in its directory
/// takes little of the time for the others. Of the files only `tenant.toml` is read, up to
/// [`LOOK_BYTES`], and only the one that was loaded is parsed. Its paths are followed for
/// [`LOOK_TIME`].
///
/// `None` when it cannot be told: one of these bounds is passed, `tenant.toml` is another one,
/// or a path leads to no file it may.
pub(crate) fn moved_now(parent: &Path, spec: &TenantSpec) -> Option<bool> {
    moved_within(parent, spec, LOOK_TIME)
}

/// [`moved_now`], with the paths followed for `limit`.
pub(crate) fn moved_within(
    parent: &Path,
    spec: &TenantSpec,
    limit: std::time::Duration,
) -> Option<bool> {
    let mut dir = TenantDir::open(parent, spec.id.clone()).ok()?;
    let (_, bytes, text) = read_tenant_file(&dir, LOOK_BYTES).ok()?;
    let tenant_toml = ContentSha256::of(&bytes);
    if spec.files.get(TENANT_FILE)?.sha256 != tenant_toml {
        return None;
    }
    let mut file: TenantFile = toml::from_str(&text).ok()?;
    dir.until(std::time::Instant::now() + limit);
    check_paths(&mut dir, &mut file).ok()?;
    spec.moved(&Places {
        tenant_toml,
        at: places(&file),
    })
}

/// The tenant's `tenant.toml`: its path, bytes and text. Refused when it is a link, not a
/// regular file, unreadable, larger than `max` bytes, not UTF-8 or with more parts than a
/// parse is made for ([`crate::tenancy::bounds::count`]).
fn read_tenant_file(dir: &TenantDir, max: u64) -> Result<(PathBuf, Vec<u8>, String), String> {
    let file_path = dir.root().join(TENANT_FILE);
    // First for the text of a refusal; the read itself follows no link either.
    if dir.is_link(TENANT_FILE) {
        return Err(format!(
            "{TENANT_FILE} is a symbolic link, which is refused"
        ));
    }
    let bytes = dir
        .read_file_of(&file_path, max)
        .map_err(|e| format!("{TENANT_FILE} {e}"))?
        .bytes;
    let text =
        String::from_utf8(bytes.to_vec()).map_err(|_| format!("{TENANT_FILE} is not UTF-8"))?;
    bounds::count(&text)?;
    Ok((file_path, bytes.to_vec(), text))
}

#[cfg(test)]
thread_local! {
    /// Tests: the next load on this thread finds every URL of the tenant refused by the
    /// egress rule, as when the platform's rule changed since the tenant was loaded. Taken by
    /// that load.
    pub(crate) static REFUSE_URLS_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// Tests: called on the loading thread once `tenant.toml` is read (and, for a tenant's
    /// route, checked against its digest), before anything in it is used.
    pub(crate) static AFTER_TENANT_FILE: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Tests: called on the loading thread once a tenant's files are read and digested, before
    /// its sections are checked.
    pub(crate) static AFTER_DIGEST: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests: what [`BEFORE_FILE`] calls.
#[cfg(test)]
pub(crate) type FileHook = Box<dyn Fn(&str)>;

#[cfg(test)]
thread_local! {
    /// Tests: called on the reading thread before each file that `tenant.toml` names is read, with
    /// its name.
    pub(crate) static BEFORE_FILE: std::cell::RefCell<Option<FileHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Tests: the tenant each key source the last check of a tenant's sections made on this
    /// thread was bound to (`None`: the platform's rule): its IdPs' and actor issuers' key
    /// caches, its agents' and PEPs' `jwks_url` caches and SPIFFE bundle sources.
    pub(crate) static CHECKED_SOURCES: std::cell::RefCell<Vec<Option<String>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The reading of [`read`], [`read_quietly`] and [`read_for_tenant_route`]; the reason of a
/// refusal is a [`short`] one.
fn read_inner(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
    mode: &LoadMode,
) -> Result<ReadTenant, String> {
    let mut dir = TenantDir::open(parent, id.clone()).map_err(|e| short(e, parent))?;
    read_files(&mut dir, parent, id, cx, mode).map_err(|e| {
        if dir.changed() {
            mode.files_changed.set(true);
        }
        short(e, parent)
    })
}

fn read_files(
    dir: &mut TenantDir,
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
    mode: &LoadMode,
) -> Result<ReadTenant, String> {
    let (file_path, bytes, text) = read_tenant_file(dir, MAX_TENANT_FILE_BYTES)?;
    if let Some(want) = &mode.tenant_file_sha256 {
        if ContentSha256::of(&bytes) != *want {
            mode.files_changed.set(true);
            return Err(format!(
                "{TENANT_FILE} changed since its digest was checked"
            ));
        }
    }
    #[cfg(test)]
    AFTER_TENANT_FILE.with(|h| {
        if let Some(h) = h.borrow().as_ref() {
            h();
        }
    });
    let table: toml::Table = text.parse().map_err(|e| {
        format!(
            "{TENANT_FILE}: {}",
            crate::config::toml_error_text(&text, &e)
        )
    })?;
    check_keys(&table)?;
    bounds::check(&table)?;
    // Before the second parse: together they would take half as much again.
    drop(table);
    let mut file: TenantFile = toml::from_str(&text).map_err(|e| {
        format!(
            "{TENANT_FILE}: {}",
            crate::config::toml_error_text(&text, &e)
        )
    })?;
    if let Some(name) = &file.display_name {
        if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
            return Err(
                "display_name must be 1 to 200 characters with no control character".into(),
            );
        }
    }
    check_console_roles(&file.console_roles)?;
    let console_roles_refused = console_roles_refusal(&file.console_roles, cx.platform);
    if let Some(why) = &console_roles_refused {
        if !mode.quiet_warnings {
            tracing::warn!(tenant = %id, "{why}");
        }
        file.console_roles.clear();
    }
    // The platform's caps for this tenant: its override when the platform config has one.
    // Never from the tenant's own files, which may only lower them below.
    let platform_caps = cx.overrides.get(id.as_str()).unwrap_or(&cx.caps);
    let caps = tenant_caps(platform_caps, &file.limits)?;
    let marked = check_paths(dir, &mut file)?;
    marked.refuse_secret_policies(&file.policy)?;
    #[cfg(test)]
    let refuse_all = REFUSE_URLS_ONCE.with(|r| r.replace(false));
    for (field, url) in urls(&file) {
        let checked = cx.egress.check_url(&url);
        // Tests: the rule refuses every URL now, as one changed since the last load would.
        #[cfg(test)]
        let checked = if refuse_all {
            Err("the address reaches this server's own listeners (a test's rule)".to_owned())
        } else {
            checked
        };
        checked.map_err(|e| {
            if mode.redact_egress {
                if let Some(left_out) = ROUTE_REFUSAL_LOG.allow(id.as_str()) {
                    tracing::warn!(
                        tenant = %id,
                        field = %short(field.clone(), parent),
                        reason = %short(e, parent),
                        left_out,
                        "a tenant's URL is refused by the egress rule; its route is told only that"
                    );
                }
                format!("{field}: {}", crate::tenancy::egress::REFUSED)
            } else {
                format!("{field}: the URL is refused: {e}")
            }
        })?;
    }
    // Every file read once, and its bytes digested; the sections are checked from those very
    // bytes, so the digest covers exactly what was validated (`crate::tenancy::files`).
    let mut checked = crate::tenancy::files::CheckedFiles::default();
    let files = digest_files_keeping(dir, &file_path, &bytes, &marked, Some(&mut checked))?;
    #[cfg(test)]
    AFTER_DIGEST.with(|h| {
        if let Some(h) = h.borrow().as_ref() {
            h();
        }
    });
    dir.recheck()?;
    Ok(ReadTenant {
        id: id.clone(),
        file,
        caps,
        files,
        console_roles_refused,
        bytes: std::sync::Arc::new(checked),
        names: dir.names(),
        quiet_warnings: mode.quiet_warnings,
    })
}

/// Why `roles` give no console role in this tenant: one maps a claim that the platform's
/// `[admin_ui.oidc] tenant_claims` does not list (none is listed without `[admin_ui.oidc]`).
/// A tenant's mapping lets every account whose claim matches sign in to the console, so only
/// the claims the platform chose may be mapped. `None` when every mapping's claim is listed.
pub fn console_roles_refusal(roles: &[TenantConsoleRole], platform: &Config) -> Option<String> {
    let listed: &[String] = platform
        .admin_ui
        .oidc
        .as_ref()
        .map_or(&[], |o| o.tenant_claims.as_slice());
    let (i, m) = roles
        .iter()
        .enumerate()
        .find(|(_, m)| !listed.contains(&m.claim))?;
    Some(format!(
        "[[console_roles]] entry {i}: the claim {:?} is not in the platform's [admin_ui.oidc] \
         tenant_claims ({}); this tenant's console roles give no role until it is",
        m.claim,
        if listed.is_empty() {
            "which lists none".to_owned()
        } else {
            format!("{listed:?}")
        }
    ))
}

/// `[[console_roles]]`: at most [`MAX_CONSOLE_ROLES`], each with a claim and a value.
fn check_console_roles(roles: &[TenantConsoleRole]) -> Result<(), String> {
    if roles.len() > MAX_CONSOLE_ROLES {
        return Err(bounds::refusal(
            "[[console_roles]]",
            roles.len(),
            MAX_CONSOLE_ROLES,
        ));
    }
    for (i, m) in roles.iter().enumerate() {
        if m.claim.is_empty() || m.value.is_empty() {
            return Err(format!(
                "[[console_roles]] entry {i}: claim and value must not be empty"
            ));
        }
        if !crate::config::claim_name_ok(&m.claim) {
            return Err(format!(
                "[[console_roles]] entry {i}: the claim must be a name of 1 to 128 bytes with \
                 no control character"
            ));
        }
    }
    Ok(())
}

/// The top-level keys and the sub-keys with a rule of their own, before the file is
/// deserialized, so that a refusal names the section and the rule.
fn check_keys(table: &toml::Table) -> Result<(), String> {
    for key in table.keys() {
        if ALLOWED.contains(&key.as_str()) {
            continue;
        }
        if PLATFORM_ONLY.contains(&key.as_str()) {
            return Err(format!(
                "[{key}] is platform-only: a {TENANT_FILE} may not set it (ADR-0039 section 2)"
            ));
        }
        if let Some((_, what)) = LATER.iter().find(|(k, _)| k == key) {
            return Err(format!(
                "{what} is not accepted in a {TENANT_FILE} yet: no release defines it"
            ));
        }
        return Err(format!(
            "`{key}` is not a section a {TENANT_FILE} may hold (it may hold {})",
            ALLOWED.join(", ")
        ));
    }
    if let Some(issuer) = table.get("issuer").and_then(toml::Value::as_table) {
        for key in issuer.keys() {
            match key.as_str() {
                "default_ttl_seconds" | "max_ttl_seconds" | "lease_interval_seconds" => {}
                "issuer" | "audience" => {
                    return Err(format!(
                        "[issuer] {key} is refused: a tenant's issuer URL and audience are \
                         derived from its name"
                    ));
                }
                "private_key_pem_path"
                | "previous_key_paths"
                | "previous_audit_key_paths"
                | "dropped_audit_kids"
                | "vault"
                | "gcp_kms"
                | "pkcs11" => {
                    return Err(format!(
                        "[issuer] {key} is refused: a {TENANT_FILE} cannot say where its \
                         signing key is; the platform does ([tenancy] keys_directory or \
                         [tenancy.vault])"
                    ));
                }
                other => {
                    return Err(format!(
                        "[issuer] {other} is refused: a tenant's [issuer] holds lifetimes only \
                         (default_ttl_seconds, max_ttl_seconds, lease_interval_seconds)"
                    ));
                }
            }
        }
    }
    for (i, op) in array_tables(table.get("operators")).enumerate() {
        for key in ["scope", "tenant"] {
            if op.contains_key(key) {
                return Err(format!(
                    "[[operators]] entry {i}: {key} is refused: a tenant's operators act in \
                     that tenant only; a {TENANT_FILE} cannot define a platform operator or an \
                     operator of another tenant (ADR-0039 section 4)"
                ));
            }
        }
    }
    for (i, m) in array_tables(table.get("console_roles")).enumerate() {
        for key in ["scope", "tenant"] {
            if m.contains_key(key) {
                return Err(format!(
                    "[[console_roles]] entry {i}: {key} is refused: a tenant's console roles \
                     give a role in that tenant only; a {TENANT_FILE} cannot give a role on the \
                     platform or in another tenant (ADR-0039 section 9)"
                ));
            }
        }
    }
    if let Some(leases) = table.get("leases").and_then(toml::Value::as_table) {
        if let Some(key) = leases.keys().find(|k| *k != "notify") {
            return Err(format!(
                "[leases] {key} is platform-only: a tenant's [leases] holds [leases.notify] only"
            ));
        }
        refuse_env_notify("[leases.notify]", leases.get("notify"))?;
    }
    if let Some(approvals) = table.get("approvals").and_then(toml::Value::as_table) {
        refuse_env_notify("[approvals.notify]", approvals.get("notify"))?;
    }
    if let Some(audit) = table.get("audit").and_then(toml::Value::as_table) {
        for key in audit.keys() {
            match key.as_str() {
                "export" => {}
                "retention" => {
                    return Err(format!(
                        "[audit.retention] is not accepted in a {TENANT_FILE} yet: a tenant's \
                         retention comes with its own audit chain (plan PR 5)"
                    ));
                }
                other => {
                    return Err(format!(
                        "[audit] {other} is platform-only: a tenant's [audit] holds \
                         [[audit.export]] only"
                    ));
                }
            }
        }
        for (i, sink) in array_tables(audit.get("export")).enumerate() {
            for key in ["token_env", "hmac_secret_env"] {
                if sink.contains_key(key) {
                    return Err(format!(
                        "[[audit.export]] entry {i}: {key} is refused: a tenant may not read \
                         the platform's environment; use the matching *_path key with a file \
                         in the tenant's directory"
                    ));
                }
            }
        }
    }
    for (i, upstream) in array_tables(table.get("upstreams")).enumerate() {
        let credential = upstream.get("credential").and_then(toml::Value::as_table);
        if credential.is_some_and(|c| c.contains_key("secret_env")) {
            return Err(format!(
                "[[upstreams]] entry {i}: [upstreams.credential] secret_env is refused: a \
                 tenant may not read the platform's environment; use secret_path with a file \
                 in the tenant's directory"
            ));
        }
    }
    Ok(())
}

/// The tables of an array of tables, or none.
fn array_tables(v: Option<&toml::Value>) -> impl Iterator<Item = &toml::Table> {
    v.and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
}

/// A tenant notifier may not name the platform's environment variables.
fn refuse_env_notify(section: &str, notify: Option<&toml::Value>) -> Result<(), String> {
    let Some(notify) = notify.and_then(toml::Value::as_table) else {
        return Ok(());
    };
    for key in ["secret_env", "headers"] {
        if notify.contains_key(key) {
            return Err(format!(
                "{section} {key} is refused: it names environment variables, which are the \
                 platform's; a tenant's notifier signs with the secret in its secret_path file, \
                 in the tenant's directory"
            ));
        }
    }
    Ok(())
}

/// The signing secret of a tenant's notifier `section`: its `secret_path`, which a tenant's
/// file must set, read and checked as the notifier reads it.
fn tenant_notify_secret(section: &str, path: Option<&Path>) -> anyhow::Result<()> {
    let path = path.ok_or_else(|| {
        anyhow::anyhow!(
            "{section} needs secret_path: a tenant's notifier signs with the secret in a file \
             of the tenant's directory"
        )
    })?;
    crate::tenancy::workers::notify_secret(section, path).map(drop)
}

/// The platform's caps lowered by the file's `[limits]`.
fn tenant_caps(platform: &TenantCaps, limits: &TenantLimits) -> Result<TenantCaps, String> {
    let lower = |key: &str, own: Option<u64>, max: u64| -> Result<u64, String> {
        match own {
            None => Ok(max),
            Some(0) => Err(format!("[limits] {key} must be at least 1")),
            Some(v) if v > max => Err(format!(
                "[limits] {key} = {v} is above the platform's cap ({max}): a tenant may only \
                 lower its caps"
            )),
            Some(v) => Ok(v),
        }
    };
    let lower_opt = |key: &str, own: Option<u64>, max: Option<u64>| match max {
        Some(m) => lower(key, own, m).map(Some),
        None => match own {
            Some(0) => Err(format!("[limits] {key} must be at least 1")),
            v => Ok(v),
        },
    };
    Ok(TenantCaps {
        max_in_flight: lower(
            "max_in_flight",
            limits.max_in_flight,
            platform.max_in_flight,
        )?,
        rate_limit_max_keys: lower(
            "rate_limit_max_keys",
            limits.rate_limit_max_keys,
            platform.rate_limit_max_keys,
        )?,
        replay_capacity: lower(
            "replay_capacity",
            limits.replay_capacity,
            platform.replay_capacity,
        )?,
        audit_queue_max: lower(
            "audit_queue_max",
            limits.audit_queue_max,
            platform.audit_queue_max,
        )?,
        max_live_leases: lower_opt(
            "max_live_leases",
            limits.max_live_leases,
            platform.max_live_leases,
        )?,
        max_pending_approvals: lower_opt(
            "max_pending_approvals",
            limits.max_pending_approvals,
            platform.max_pending_approvals,
        )?,
        max_policy_bytes: lower(
            "max_policy_bytes",
            limits.max_policy_bytes,
            platform.max_policy_bytes,
        )?,
        max_policy_checks: lower(
            "max_policy_checks",
            limits.max_policy_checks,
            platform.max_policy_checks,
        )?,
        max_sessions: lower("max_sessions", limits.max_sessions, platform.max_sessions)?,
        max_streams: lower("max_streams", limits.max_streams, platform.max_streams)?,
        // Only the platform sets a share by hand. A tenant's own value is an upper bound on
        // its share and nothing else: counting it as set would let one tenant write the whole
        // tenants' total into its own file and take it from the others.
        explicit: platform.explicit,
    })
}

/// What a path field names. Every entry of [`path_fields`] says which, so a new field is judged
/// when it is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A file the server reads that holds no secret: its SHA-256 may be shown.
    NotSecret,
    /// A [`NotSecret`](Self::NotSecret) with the CA certificates that an HTTP client is made
    /// with, and the list whose clients those are: the entries of one list that name one file
    /// share its client ([`crate::idp::jwks::CaClients`]), those of two lists do not. They
    /// are bounded in number ([`crate::tenancy::bounds::clients`]).
    Ca(&'static str),
    /// As [`Ca`](Self::Ca), of a token broker, an upstream provider or an export sink: each has a
    /// client of its own,
    /// whatever file another one names.
    OwnCa,
    /// A [`NotSecret`](Self::NotSecret) that says what the policies are checked against: the tool
    /// catalog and the schema. What is made of one takes many times its size, so it has the bound
    /// of `tenant.toml` ([`MAX_TENANT_FILE_BYTES`]).
    OfPolicy,
    /// A file the server reads that holds a secret: its SHA-256 stays in the process
    /// ([`crate::tenancy::digests`]). A load reads it as a secret file, so it refuses one whose
    /// owner or mode may not be, and so does a build at another place ([`read_checked`]).
    Secret,
    /// A [`Secret`](Self::Secret) that no load reads as one: only the export sink does, when it
    /// starts. With one that may not read it none of the tenant's sinks runs, and the tenant is
    /// served ([`crate::audit_export::check_tenant_tokens`] reads the tokens alone). A build leaves its
    /// owner and mode to the sink too. A new field that holds a secret is a `Secret`, unless it is
    /// certain that a load takes the tenant whatever the owner and mode of the file are.
    SecretOfSink,
    /// A file the server writes (a SPIFFE bundle state file): not in the digest. Each has an HTTP
    /// client of its own, so it counts with [`Ca`](Self::Ca).
    Written,
}

/// Every path a tenant file names, with its field. One list, so that the path rule cannot
/// miss a field another function knows.
fn path_fields(file: &mut TenantFile) -> Vec<(String, &mut PathBuf, Use)> {
    let mut out: Vec<(String, &mut PathBuf, Use)> = Vec::new();
    let p = &mut file.policy;
    for (key, v, usage) in [
        ("policies_path", &mut p.policies_path, Use::NotSecret),
        ("catalog_path", &mut p.catalog_path, Use::OfPolicy),
        ("schema_path", &mut p.schema_path, Use::OfPolicy),
    ] {
        if let Some(v) = v.as_mut() {
            out.push((format!("[policy] {key}"), v, usage));
        }
    }
    for idp in &mut file.idps {
        if let Some(v) = idp.ca_pem_path.as_mut() {
            out.push((
                format!(
                    "[[idps]] `{}` ca_pem_path",
                    crate::idp::jwks::url_for_log(&idp.issuer)
                ),
                v,
                Use::Ca("[[idps]]"),
            ));
        }
    }
    for b in &mut file.token_brokers {
        let name = crate::clientauth::shown(&b.name);
        let at = |key: &str| format!("[[token_brokers]] `{name}` {key}");
        let (secret, ca) = (at("client_secret_path"), at("ca_pem_path"));
        out.push((secret, &mut b.client_secret_path, Use::Secret));
        if let Some(v) = b.ca_pem_path.as_mut() {
            out.push((ca, v, Use::OwnCa));
        }
    }
    for s in file.connect.iter_mut().flat_map(|c| &mut c.sign_in) {
        let secret = format!("{} client_secret_path", s.at());
        out.push((secret, &mut s.client_secret_path, Use::Secret));
    }
    for p in &mut file.upstream_providers {
        let (secret, ca) = (
            format!("{} client_secret_path", p.at()),
            format!("{} ca_pem_path", p.at()),
        );
        out.push((secret, &mut p.client_secret_path, Use::Secret));
        if let Some(v) = p.ca_pem_path.as_mut() {
            out.push((ca, v, Use::OwnCa));
        }
    }
    for (section, list) in [
        ("[[agents]]", &mut file.agents),
        ("[[peps]]", &mut file.peps),
    ] {
        for a in list.iter_mut() {
            let id = crate::clientauth::shown(&a.id);
            let at = |k: &str| format!("{section} `{id}` {k}");
            let mut fields: Vec<(String, &mut PathBuf, Use)> = Vec::new();
            let at_ca = at("ca_pem_path");
            let at_tls_ca = at("tls_client_ca_pem_path");
            let at_crl_issuer = at("tls_client_crl_issuer_pem_path");
            let at_bundle_ca = at("tls_client_spiffe_bundle_ca_pem_path");
            let at_bootstrap = at("tls_client_spiffe_bundle_bootstrap_path");
            let at_state = at("tls_client_spiffe_bundle_state_path");
            let at_crl = at("tls_client_crl_paths");
            if let Some(v) = a.ca_pem_path.as_mut() {
                fields.push((at_ca, v, Use::Ca(section)));
            }
            if let Some(v) = a.tls_client_ca_pem_path.as_mut() {
                fields.push((at_tls_ca, v, Use::NotSecret));
            }
            if let Some(v) = a.tls_client_crl_issuer_pem_path.as_mut() {
                fields.push((at_crl_issuer, v, Use::NotSecret));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_ca_pem_path.as_mut() {
                fields.push((at_bundle_ca, v, Use::Ca("SPIFFE bundles")));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_bootstrap_path.as_mut() {
                fields.push((at_bootstrap, v, Use::NotSecret));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_state_path.as_mut() {
                fields.push((at_state, v, Use::Written));
            }
            for v in a.tls_client_crl_paths.iter_mut().flatten() {
                fields.push((at_crl.clone(), v, Use::NotSecret));
            }
            out.extend(fields);
        }
    }
    for t in &mut file.actor_trust {
        let label = actor_label(t);
        if let Some(v) = t.ca_pem_path.as_mut() {
            out.push((
                format!("[[actor_trust]] `{label}` ca_pem_path"),
                v,
                Use::Ca("[[actor_trust]]"),
            ));
        }
    }
    for u in &mut file.upstreams {
        if let Some(v) = u.credential.as_mut().and_then(|c| c.secret_path.as_mut()) {
            out.push((
                format!("[[upstreams]] `{}` credential secret_path", u.name),
                v,
                Use::Secret,
            ));
        }
    }
    for (section, notify) in [
        (
            "[approvals.notify]",
            file.approvals.notify.as_mut().map(|n| &mut n.secret_path),
        ),
        (
            "[leases.notify]",
            file.leases.notify.as_mut().map(|n| &mut n.secret_path),
        ),
    ] {
        if let Some(v) = notify.and_then(Option::as_mut) {
            out.push((format!("{section} secret_path"), v, Use::Secret));
        }
    }
    for s in &mut file.audit.export {
        let name = crate::clientauth::shown(&s.name);
        for (key, v, usage) in [
            ("token_path", &mut s.token_path, Use::Secret),
            (
                "hmac_secret_path",
                &mut s.hmac_secret_path,
                Use::SecretOfSink,
            ),
            ("ca_pem_path", &mut s.ca_pem_path, Use::OwnCa),
            (
                "client_cert_pem_path",
                &mut s.client_cert_pem_path,
                Use::NotSecret,
            ),
            (
                "client_key_pem_path",
                &mut s.client_key_pem_path,
                Use::SecretOfSink,
            ),
        ] {
            if let Some(v) = v.as_mut() {
                out.push((format!("[[audit.export]] `{name}` {key}"), v, usage));
            }
        }
    }
    out
}

/// The field of a tenant's policy file, as [`path_fields`] names it.
const POLICIES_PATH: &str = "[policy] policies_path";

/// A path field of a tenant file, for [`policy_file_is_its_own`].
struct Named {
    field: String,
    as_written: PathBuf,
    /// The file it leads to: links resolved, relative to the tenant's directory.
    file: PathBuf,
    /// The file itself, whatever its name.
    id: Option<FileId>,
}

/// Apply the path rule to every path of `file`, replacing each with its canonical path, and
/// refuse a policy file that is another file of the tenant too ([`policy_file_is_its_own`]).
fn check_paths(dir: &mut TenantDir, file: &mut TenantFile) -> Result<Marked, String> {
    let mut marked = Marked::default();
    let mut named = Vec::new();
    let mut with_client = BTreeSet::new();
    let mut own_clients = 0;
    let mut resolved_bytes = 0;
    for (field, path, usage) in path_fields(file) {
        let canonical = match usage {
            Use::NotSecret | Use::Ca(_) | Use::OwnCa => dir.file(&field, path)?,
            Use::OfPolicy => {
                let c = dir.file(&field, path)?;
                marked.of_policy.insert(c.clone());
                c
            }
            Use::Secret | Use::SecretOfSink => {
                let c = dir.file(&field, path)?;
                marked.secret.insert(c.clone());
                if usage != Use::SecretOfSink {
                    marked.judged.insert(c.clone());
                }
                c
            }
            Use::Written => {
                let c = dir.written_file(&field, path)?;
                marked.written.insert(c.clone());
                c
            }
        };
        match usage {
            Use::OwnCa => own_clients += 1,
            Use::Ca(list) => {
                with_client.insert((list, canonical.clone()));
            }
            Use::Written => {
                with_client.insert(("state files", canonical.clone()));
            }
            Use::NotSecret | Use::OfPolicy | Use::Secret | Use::SecretOfSink => {}
        }
        let resolved = canonical
            .strip_prefix(dir.root())
            .unwrap_or(&canonical)
            .to_owned();
        resolved_bytes += resolved.as_os_str().len();
        bounds::resolved_paths(resolved_bytes, &field)?;
        named.push(Named {
            field,
            as_written: path.clone(),
            file: resolved,
            id: dir.file_id(&canonical),
        });
        *path = canonical;
    }
    // The sign-in pages have a client of their own for each CA file of their providers, which
    // the entries share, and each entry has one more, which fetches the keys.
    for sign_in in file.connect.iter().flat_map(|c| &c.sign_in) {
        let idp = file.idps.iter().find(|idp| idp.issuer == sign_in.idp);
        if let Some(ca) = idp.and_then(|idp| idp.ca_pem_path.as_ref()) {
            with_client.insert(("[[connect.sign_in]]", ca.clone()));
            own_clients += 1;
        }
    }
    bounds::clients(with_client.len() + own_clients)?;
    let crl_settings: HashSet<_> = (file.agents.iter().chain(&file.peps))
        .filter(|a| a.tls_client_crl_paths.is_some())
        .map(|a| {
            (
                &a.tls_client_ca_pem_path,
                &a.tls_client_crl_paths,
                &a.tls_client_crl_issuer_pem_path,
                a.tls_client_crl_stale.unwrap_or(ClientCrlRule::Refuse),
                a.tls_client_crl_missing.unwrap_or(ClientCrlRule::Refuse),
            )
        })
        .collect();
    bounds::crl_sets(crl_settings.len())?;
    policy_file_is_its_own(&named, dir.file_id(&dir.root().join(TENANT_FILE)))?;
    Ok(marked)
}

/// What [`path_fields`] says of the files a tenant file names, by canonical path.
#[derive(Default)]
struct Marked {
    /// The files the server writes: left out of the digest.
    written: BTreeSet<PathBuf>,
    /// The files that hold a secret. A file two fields name holds one when either says so.
    secret: BTreeSet<PathBuf>,
    /// Those of `secret` whose owner and mode a load judges: all but the ones that only a
    /// [`Use::SecretOfSink`] names.
    judged: BTreeSet<PathBuf>,
    /// The tool catalog and the schema of the policies: at most [`MAX_TENANT_FILE_BYTES`] each.
    of_policy: BTreeSet<PathBuf>,
}

impl Marked {
    /// Refuse a file that is both a secret's and the catalog or the schema of `policy`: errors
    /// about them quote their text. The policy file is no other file at all
    /// ([`policy_file_is_its_own`]).
    fn refuse_secret_policies(&self, policy: &PolicySection) -> Result<(), String> {
        for (key, path) in [
            ("catalog_path", &policy.catalog_path),
            ("schema_path", &policy.schema_path),
        ] {
            if path.as_ref().is_some_and(|p| self.secret.contains(p)) {
                return Err(format!(
                    "[policy] {key} names a file that another key names as a secret: a secret \
                     needs a file of its own"
                ));
            }
        }
        Ok(())
    }
}

/// Refuse a tenant whose policy file is also its `tenant.toml` (the file `tenant_toml`) or a file
/// that another field of `named` leads to, links resolved: by its name, and by the file itself,
/// since one file can have two names that no link shows (a file system that ignores case, a file
/// mounted at a second place). A tenant's policy reload
/// ([`crate::tenancy::policy_reload`]) takes a change of the policy file alone and puts the
/// policies in force: whatever else is made from that file (a notifier's or a sink's secret)
/// would stay as it was until the next tenants reload.
fn policy_file_is_its_own(named: &[Named], tenant_toml: Option<FileId>) -> Result<(), String> {
    const WHY: &str = "a tenant's policy file must be a file of its own, since a policy reload \
                       puts a change of it in force for the policies only";
    let Some(policy) = named.iter().find(|n| n.field == POLICIES_PATH) else {
        return Ok(());
    };
    let is_policy =
        |file: &Path, id: Option<FileId>| file == policy.file || (id.is_some() && id == policy.id);
    if is_policy(Path::new(TENANT_FILE), tenant_toml) {
        return Err(format!(
            "{POLICIES_PATH} `{}` is the tenant's {TENANT_FILE}: {WHY}",
            policy.as_written.display()
        ));
    }
    let also = named
        .iter()
        .find(|n| n.field != POLICIES_PATH && is_policy(&n.file, n.id));
    also.map_or(Ok(()), |other| {
        Err(format!(
            "{} `{}` is the file of {POLICIES_PATH} too: {WHY}",
            other.field,
            other.as_written.display()
        ))
    })
}

/// How a refusal names an `[[actor_trust]]` entry: its issuer, without the user info of a URL,
/// or its trust domain.
fn actor_label(t: &ActorTrustConfig) -> String {
    let name = t.issuer.as_ref().or(t.spiffe_trust_domain.as_ref());
    name.map(|n| crate::idp::jwks::url_for_log(n))
        .unwrap_or_default()
}

/// Every URL a tenant file names that the server fetches or calls, with its field. Not
/// `[[ext_authz]] dpop_url` (compared with a proof's `htu`, never fetched), nor identifiers
/// that are not fetched (`[idps.id_jag_ceiling] resources`, `tls_client_auth_san_uri`).
pub(crate) fn urls(file: &TenantFile) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for idp in &file.idps {
        // The field is part of a refusal, and an issuer can be a URL with user info.
        let shown = crate::idp::jwks::url_for_log(&idp.issuer);
        match &idp.jwks_url {
            Some(u) => out.push((format!("[[idps]] `{shown}` jwks_url"), u.clone())),
            // Without `jwks_url` the keys are found through the issuer's discovery document,
            // fetched from the issuer's own URL.
            None => out.push((
                format!("[[idps]] `{shown}` issuer (its discovery document)"),
                idp.issuer.clone(),
            )),
        }
    }
    for b in &file.token_brokers {
        out.push((
            format!("[[token_brokers]] `{}` token_url", b.name),
            b.token_url.clone(),
        ));
    }
    // A sign-in on the pages reads the provider's discovery document, also when its `[[idps]]`
    // entry has a `jwks_url`.
    for s in file.connect.iter().flat_map(|c| &c.sign_in) {
        out.push((
            format!("{} idp (its discovery document)", s.at()),
            s.idp.clone(),
        ));
    }
    for p in &file.upstream_providers {
        let urls = p.called_urls().into_iter();
        out.extend(urls.map(|(key, url)| (format!("{} {key}", p.at()), url)));
    }
    for (section, list) in [("[[agents]]", &file.agents), ("[[peps]]", &file.peps)] {
        for a in list {
            if let Some(u) = &a.jwks_url {
                out.push((format!("{section} `{}` jwks_url", a.id), u.clone()));
            }
            if let Some(u) = &a.tls_client_spiffe_bundle_url {
                out.push((
                    format!("{section} `{}` tls_client_spiffe_bundle_url", a.id),
                    u.clone(),
                ));
            }
        }
    }
    for t in &file.actor_trust {
        let label = actor_label(t);
        if let Some(u) = &t.jwks_url {
            out.push((format!("[[actor_trust]] `{label}` jwks_url"), u.clone()));
        }
        if let Some(u) = &t.spiffe_bundle_url {
            out.push((
                format!("[[actor_trust]] `{label}` spiffe_bundle_url"),
                u.clone(),
            ));
        }
    }
    for u in &file.upstreams {
        out.push((format!("[[upstreams]] `{}` url", u.name), u.url.clone()));
    }
    if let Some(n) = &file.approvals.notify {
        out.push(("[approvals.notify] url".into(), n.url.clone()));
    }
    if let Some(n) = &file.leases.notify {
        out.push(("[leases.notify] url".into(), n.url.clone()));
    }
    for s in &file.audit.export {
        out.push((format!("[[audit.export]] `{}` url", s.name), s.url.clone()));
    }
    out
}

/// The platform config with the tenant's sections in place: what the platform's own checks
/// of those sections run on.
pub(crate) fn as_config(platform: &Config, file: &TenantFile) -> Config {
    let mut c = platform.clone();
    c.policy = file.policy.clone();
    c.idps = file.idps.clone();
    // A tenant file cannot hold `[[wag_issuers]]` yet (`LATER`): the platform's entries are
    // the platform's alone, never a tenant's.
    c.wag_issuers = Vec::new();
    c.token_brokers = file.token_brokers.clone();
    c.connect = file.connect.clone();
    c.upstream_providers = file.upstream_providers.clone();
    c.agents = file.agents.clone();
    c.peps = file.peps.clone();
    c.actor_trust = file.actor_trust.clone();
    c.root_grants = file.root_grants.clone();
    c.upstreams = file.upstreams.clone();
    c.ext_authz = file.ext_authz.clone();
    c.approvals = file.approvals.clone();
    c.leases.notify = file.leases.notify.clone();
    c.audit.export = file.audit.export.clone();
    if let Some(v) = file.issuer.default_ttl_seconds {
        c.issuer.default_ttl_seconds = v;
    }
    if let Some(v) = file.issuer.max_ttl_seconds {
        c.issuer.max_ttl_seconds = Some(v);
    }
    if let Some(v) = file.issuer.lease_interval_seconds {
        c.issuer.lease_interval_seconds = v;
    }
    c.tenancy = None;
    c.source_path = None;
    c
}

/// The platform's checks of the sections a tenant may set, on [`as_config`]. Builds what
/// they build (the policy engine, the client lists, the registries) and drops it. The policy
/// engine is built as the tenant's state builds it (plan PR 9): its policy file within the
/// tenant's `max_policy_bytes`, no `platform:` id in its set, and the guard in force validated
/// against its schema. With `quiet_warnings` nothing of it is logged.
fn check_sections(
    cx: &LoadContext<'_>,
    id: &TenantId,
    caps: &TenantCaps,
    file: &TenantFile,
    quiet_warnings: bool,
) -> Result<(), String> {
    let c = as_config(cx.platform, file);
    // What the checks build is built as the tenant's state builds it: every key source under
    // the egress rule, though nothing is fetched and all of it is dropped.
    let egress = crate::tenancy::egress::Egress::new(cx.egress.clone());
    let run = || -> anyhow::Result<()> {
        crate::state::issuer_config(&c)?;
        crate::state::lease_interval(&c)?;
        c.check_server_names()?;
        c.check_ext_authz()?;
        c.check_upstream_credentials_of(quiet_warnings)?;
        check_credential_headers(&c)?;
        // `c` has the platform's own `[issuer]`, so the tenant's names are given beside it.
        c.check_token_brokers_of(Some(id), quiet_warnings)?;
        c.check_user_connections_of(Some(id), quiet_warnings)?;
        c.refuse_user_connections()?;
        // The secret files only: no variable of the platform is read.
        crate::upstream_credentials::resolve(&c, |_| None)?;
        c.approvals.check()?;
        // A tenant's notifier signs with the secret of its own file: required, and read now
        // (from the bytes the digest covers), so one too short is refused at load.
        if let Some(n) = &c.approvals.notify {
            n.validate_for_tenant()?;
            tenant_notify_secret(n.section(), n.secret_path.as_deref())?;
        }
        if let Some(n) = &c.leases.notify {
            n.validate_for_tenant()?;
            tenant_notify_secret(n.section(), n.secret_path.as_deref())?;
        }
        crate::audit_export::config::check(&c.audit.export)?;
        crate::audit_export::check_tenant_tokens(&c.audit.export)?;
        let policies = crate::state::PolicyInputs::read(
            &c,
            id.as_str(),
            &crate::state::PolicyBounds::of_caps(caps, cx.guard.clone()),
        )?;
        let asks = if quiet_warnings {
            cx.policies.check_quietly(policies)?
        } else {
            cx.policies.check(policies)?
        };
        // `c` has the platform's own `[server]`: the tenant's approval route is on its listeners.
        let exposed = c.clients_exposed().is_some();
        if c.approvals.tenant_audience_check(asks, exposed)? && !quiet_warnings {
            tracing::warn!(tenant = %id, "{}", crate::config::UNSET_APPROVAL_CLIENT_ID);
        }
        crate::config::check_idp_skews(&c.idps)?;
        let idps = crate::idp::IdpRegistry::load(&c.idps, &c.issuer.issuer, quiet_warnings)?;
        let actor_trust = crate::actor::ActorTrustRegistry::load(&c.actor_trust, quiet_warnings)?;
        #[cfg(test)]
        CHECKED_SOURCES.with(|s| {
            *s.borrow_mut() = idps
                .bound_to()
                .into_iter()
                .chain(actor_trust.bound_to())
                .map(|b| b.map(str::to_owned))
                .collect();
        });
        drop(idps);
        if c.token.actor_auth == crate::config::ActorAuth::ActorToken && actor_trust.is_empty() {
            anyhow::bail!(
                "[token] actor_auth = \"actor_token\" (the platform's) needs at least one \
                 [[actor_trust]] entry"
            );
        }
        let (_clients, warnings) = crate::clientauth::ClientRules::from_config(&c)
            .quietly(quiet_warnings)
            .check(&c.agents, &c.peps, cx.now)?;
        if !quiet_warnings {
            for warning in warnings {
                tracing::warn!(tenant = %id, "{warning}");
            }
        }
        #[cfg(test)]
        CHECKED_SOURCES.with(|s| {
            s.borrow_mut().extend(
                _clients
                    .bound_to()
                    .into_iter()
                    .map(|b| b.map(str::to_owned)),
            );
        });
        Ok(())
    };
    crate::idp::jwks::with_egress(&egress, id.as_str(), run).map_err(|e| format!("{e:#}"))
}

/// Header names a tenant's upstream credential may not use, beyond those no credential may use
/// (`attenuo_proxy::credential::RESERVED_HEADERS`, `X-Attenuo-*`): the headers a proxy in front
/// of a server states facts with. A tenant upstream may point at a host of the platform's (one
/// of this server's own listeners is refused by the egress rule, another service is not), and
/// a credential header is the one header a tenant chooses the value of, so it must not be one
/// a listener there reads as the proxy's word: the forwarded client certificate headers this
/// server reads ([`crate::forwarded::READ_HEADERS`]), `Forwarded`, `X-Real-IP`, every
/// `X-Forwarded-*` and every `X-Envoy-*`.
const TENANT_HEADERS_REFUSED: &[&str] = &["forwarded", "x-real-ip"];
/// Prefixes of the header names of [`TENANT_HEADERS_REFUSED`].
const TENANT_HEADER_PREFIXES_REFUSED: &[&str] = &["x-forwarded-", "x-envoy-"];

/// Whether a tenant's upstream credential may not use the header `name`
/// ([`TENANT_HEADERS_REFUSED`]).
fn refused_tenant_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    crate::forwarded::READ_HEADERS.contains(&lower.as_str())
        || TENANT_HEADERS_REFUSED.contains(&lower.as_str())
        || TENANT_HEADER_PREFIXES_REFUSED
            .iter()
            .any(|p| lower.starts_with(p))
}

/// The tenant-only rule on credential header names ([`TENANT_HEADERS_REFUSED`]).
fn check_credential_headers(c: &crate::config::Config) -> anyhow::Result<()> {
    for u in &c.upstreams {
        if let Some(name) = u.credential.as_ref().and_then(|cr| cr.header.as_deref()) {
            if refused_tenant_header(name) {
                anyhow::bail!(
                    "[[upstreams]] {:?}: a tenant's credential cannot use the header {name:?}, \
                     which a proxy in front of a server uses to state facts about a request",
                    u.name
                );
            }
        }
    }
    Ok(())
}

/// Why [`read_checked`] gives no files.
#[derive(Debug)]
pub(crate) enum NotAsChecked {
    /// The files are other ones than those `spec` was loaded from: their names, a digest, which
    /// of them hold a secret or the place of one the server writes. Nothing in them was looked at.
    OtherFiles(String),
    /// Anything else, so every cause that is not named above.
    Refused(String),
}

impl From<String> for NotAsChecked {
    fn from(why: String) -> Self {
        Self::Refused(why)
    }
}

impl std::fmt::Display for NotAsChecked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherFiles(why) | Self::Refused(why) => f.write_str(why),
        }
    }
}

/// The files of the tenant of `spec` for a build of its state (plan PR 8,
/// [`crate::tenancy::files`]): `tenant.toml` and every file it names, each read once through
/// the path rule, and the digest of those very bytes compared with `spec.files`. The build
/// then reads these bytes only, so a file changed since the tenants reload checked it is
/// never built from.
///
/// **At another place.** The names can lead elsewhere than when `spec` was loaded, as when a
/// mounted volume is written again. The files are then those the names lead to now, all of them
/// found in one pass, and they are given only when that `tenant.toml`, the names, every digest and
/// which files hold a secret are what `spec` has, and each secret file has an owner and mode that
/// a load takes. A load does not judge those of a file that only an export sink reads as a secret
/// ([`Use::SecretOfSink`]), so they are not judged here: the sink gets the owner and mode with
/// the bytes, and judges them as after a load. The files are given under the places that `spec` has
/// for them, which is where a build from `spec` asks for them. Nothing is kept of it: the next
/// build looks again, and only a load puts places in force, that of a tenants reload or of a
/// tenant's policy reload that found another policy file. A file the server writes has no digest,
/// so its place has to be the one of `spec`.
///
/// # Errors
///
/// When a file cannot be read through the path rule, a name leads elsewhere while they are read,
/// or they are not those of `spec` (the files changed since they were loaded: a tenants reload
/// checks them and puts them in force).
pub(crate) fn read_checked(
    parent: &Path,
    spec: &TenantSpec,
) -> Result<crate::tenancy::files::CheckedFiles, NotAsChecked> {
    read_as_checked(parent, spec).map_err(|e| match e {
        NotAsChecked::Refused(why) => NotAsChecked::Refused(short(why, parent)),
        others @ NotAsChecked::OtherFiles(_) => others,
    })
}

fn read_as_checked(
    parent: &Path,
    spec: &TenantSpec,
) -> Result<crate::tenancy::files::CheckedFiles, NotAsChecked> {
    let mut dir = TenantDir::open(parent, spec.id.clone())?;
    let (file_path, bytes, text) = read_tenant_file(&dir, MAX_TENANT_FILE_BYTES)?;
    let no_longer = |_| format!("{TENANT_FILE} no longer parses");
    bounds::check(&text.parse().map_err(no_longer)?)?;
    let mut fresh: TenantFile = toml::from_str(&text).map_err(no_longer)?;
    let marked = check_paths(&mut dir, &mut fresh)?;
    let others = || {
        NotAsChecked::OtherFiles(
            "the tenant's files are at another place than when they were loaded, and they are not \
             the files that were checked; a tenants reload checks them and puts them in force"
                .into(),
        )
    };
    let changed = || {
        NotAsChecked::OtherFiles(
            "the tenant's files changed since the tenants reload checked them; a tenants reload \
             checks them and puts them in force"
                .into(),
        )
    };
    let (now, loaded) = (places(&fresh), places(&spec.file));
    let moved = now != loaded;
    // Before a file is read: with the same `tenant.toml` the two lists have the same fields.
    if moved {
        let same =
            spec.files.get(TENANT_FILE).map(|f| &f.sha256) == Some(&ContentSha256::of(&bytes));
        if !same {
            return Err(changed());
        }
        let mut of_both = now.iter().zip(&loaded);
        if of_both.any(|(n, l)| l.1 == Use::Written && n != l) {
            return Err(NotAsChecked::OtherFiles(
                "the path of a file that the server writes leads to another place than when the \
                 tenant was loaded; a tenants reload puts that place in force"
                    .into(),
            ));
        }
    }
    let mut out = crate::tenancy::files::CheckedFiles::default();
    let files = digest_files_keeping(&dir, &file_path, &bytes, &marked, Some(&mut out))?;
    // After the reads, as a load does: they are all of the places found above, none of which
    // was left meanwhile.
    dir.recheck()?;
    if moved {
        if files != spec.files {
            return Err(others());
        }
        let names = dir.names();
        for path in &marked.judged {
            out.may_be_secret(path)
                .map_err(|why| format!("`{}`: {why}", names.of(path).unwrap_or_default()))?;
        }
        let read = now.iter().zip(&loaded).filter(|(_, l)| l.1 != Use::Written);
        return out
            .placed(read.map(|(n, l)| (n.0.as_path(), l.0.as_path())))
            .ok_or_else(others);
    }
    if files != spec.files {
        return Err(changed());
    }
    Ok(out)
}

/// Each file the digest covers, with its SHA-256: `tenant.toml` first, then every name of a file
/// the server reads ([`name_of`]), each once, in the order of the names. A file with two names,
/// one of them a link, is there under each, so the list does not depend on what is a link; it is
/// read once. Files the server writes are left out (they change as it runs).
fn digest_files(
    dir: &TenantDir,
    file_path: &Path,
    toml_bytes: &[u8],
    marked: &Marked,
) -> Result<FileDigests, String> {
    digest_files_keeping(dir, file_path, toml_bytes, marked, None)
}

/// [`digest_files`], keeping each file's bytes, by canonical path, in `keep` when given.
///
/// The files have at most [`MAX_TENANT_BYTES`] together: one that would pass that is not read,
/// and the tenant is refused. A load, the build of a tenant's state, a policy reload and the
/// cluster report read a tenant's files here. Besides, a policy reload measures the policy file
/// alone first ([`crate::tenancy::policy_reload::size_of`]).
///
/// The files that the server writes count where they are read, so with `keep`. The report,
/// which has no digest of them, does not open them.
fn digest_files_keeping(
    dir: &TenantDir,
    file_path: &Path,
    toml_bytes: &[u8],
    marked: &Marked,
    mut keep: Option<&mut crate::tenancy::files::CheckedFiles>,
) -> Result<FileDigests, String> {
    let mut contents: BTreeMap<&Path, ContentSha256> = BTreeMap::new();
    let mut named: BTreeMap<String, FileDigest> = BTreeMap::new();
    let digest = |name: String, path: &Path, sha256: ContentSha256| FileDigest {
        name,
        sha256,
        secret: marked.secret.contains(path),
    };
    let mut left = MAX_TENANT_BYTES.saturating_sub(toml_bytes.len() as u64);
    let too_much = |name: &str| {
        format!(
            "`{name}`: with it the tenant's files have more than {MAX_TENANT_BYTES} bytes together, \
             which is the most for {TENANT_FILE} and all the files it names"
        )
    };
    for (written_as, canonical) in dir.checked() {
        if marked.written.contains(canonical) {
            continue;
        }
        let sha256 = match contents.get(canonical.as_path()) {
            Some(known) => known.clone(),
            None => {
                #[cfg(test)]
                BEFORE_FILE.with(|h| {
                    if let Some(h) = h.borrow().as_ref() {
                        h(&name_of(written_as));
                    }
                });
                // `tenant.toml` is counted already, also where one of its keys names it, and has
                // the size it was counted with.
                let counted = canonical == file_path;
                let most_of_one = if marked.of_policy.contains(canonical) {
                    MAX_TENANT_FILE_BYTES
                } else {
                    MAX_FILE_BYTES
                };
                let most = if counted {
                    toml_bytes.len() as u64
                } else {
                    left.min(most_of_one)
                };
                let read = dir.read_file_of(canonical, most).map_err(|e| {
                    if counted && e.starts_with(&larger_than(most)) {
                        dir.note_change();
                        format!("{TENANT_FILE} changed while the tenant's files were read")
                    } else if most < most_of_one && e.starts_with(&larger_than(most)) {
                        too_much(&name_of(written_as))
                    } else {
                        format!("`{}` {e}", written_as.display())
                    }
                })?;
                if !counted {
                    left -= read.bytes.len() as u64;
                }
                let sha256 = ContentSha256::of(&read.bytes);
                if let Some(keep) = keep.as_deref_mut() {
                    keep.insert(canonical.clone(), read);
                }
                contents.insert(canonical, sha256.clone());
                sha256
            }
        };
        let name = name_of(written_as);
        named.insert(name.clone(), digest(name, canonical, sha256));
    }
    // The files the server writes, for the checks that read them: not in the digest, and one
    // that cannot be read is theirs to refuse. Each is small, and read before it is counted.
    if let Some(keep) = keep {
        for canonical in &marked.written {
            let now = crate::client_spiffe_endpoint::read_written(dir, canonical)?;
            let bytes = now.file.as_ref().ok().and_then(Option::as_ref);
            left = left
                .checked_sub(bytes.map_or(0, |f| f.bytes.len() as u64))
                .ok_or_else(|| {
                    let name = canonical.strip_prefix(dir.root()).unwrap_or(canonical);
                    too_much(&name.display().to_string())
                })?;
            keep.insert_written(canonical.clone(), now);
        }
    }
    let of_toml = ContentSha256::of(toml_bytes);
    let mut out = vec![digest(TENANT_FILE.to_owned(), file_path, of_toml)];
    out.extend(named.into_values().filter(|f| f.name != TENANT_FILE));
    Ok(FileDigests::new(out))
}

/// Tests: each path field `file` sets, as [`path_fields`] names it, and what it names: `secret`,
/// `secret of a sink`, `not secret` or `written`.
#[cfg(test)]
pub(crate) fn path_marks_for_tests(file: &TenantFile) -> BTreeMap<String, &'static str> {
    path_fields(&mut file.clone())
        .into_iter()
        .map(|(field, _, usage)| {
            let mark = match usage {
                Use::NotSecret | Use::OfPolicy | Use::Ca(_) | Use::OwnCa => "not secret",
                Use::Secret => "secret",
                Use::SecretOfSink => "secret of a sink",
                Use::Written => "written",
            };
            (field, mark)
        })
        .collect()
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod spec_tests;
