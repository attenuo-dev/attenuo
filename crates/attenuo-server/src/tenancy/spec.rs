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
//!   `previous_key_paths` and `[issuer.vault]` are refused;
//! - `[policy]`, `[[idps]]`, `[[agents]]`, `[[peps]]`, `[[actor_trust]]`, `[[root_grants]]`,
//!   `[[upstreams]]`, `[[ext_authz]]`, `[approvals]` with `[approvals.notify]`,
//!   `[leases.notify]` and `[[audit.export]]`, each with the platform's own keys and checks;
//! - `[[token_brokers]]` (ADR-0046, experimental), with the platform's own keys and checks: the
//!   token endpoints that give its users' own tokens for its upstreams with `kind =
//!   "user_exchange"`;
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
//! Every platform-only section (`[server]`, `[store]`, `[admin]`, `[admin_ui]`, `[dev]`,
//! `[metrics]`, `[telemetry]`, `[logging]`, `[proxy]`, `[token]`, `[authzen]`,
//! `[oauth_discovery]`, `[tenancy]`, the other keys of `[audit]` and `[leases]`) is refused, and
//! so is any unknown key. `[audit.retention]` is in the ADR's list but is refused until the
//! PR that defines it.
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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use attenuo_core::TenantId;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::config::{
    ActorTrustConfig, AgentConfig, ApprovalsSection, Config, IdpConfig, LeaseNotifySection,
    PepConfig, PolicySection, RootGrant, TenantCaps,
};
use crate::tenancy::egress::EgressAllow;
use crate::tenancy::paths::TenantDir;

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
    /// The SHA-256 (hex) of the tenant's files ([`digest`]).
    pub digest: String,
    /// Each file the digest covers, relative to the tenant directory, `tenant.toml` first,
    /// with the SHA-256 (hex) of its content.
    pub files: Vec<(String, String)>,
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
}

/// What [`load`] needs from the platform.
pub struct LoadContext<'a> {
    /// The platform config: the sections a tenant cannot set, and the base of the checks.
    pub platform: &'a Config,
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

/// The files of a tenant as [`read`] read them, not checked yet.
pub(crate) struct ReadTenant {
    id: TenantId,
    /// `tenant.toml`, with canonical paths.
    file: TenantFile,
    caps: TenantCaps,
    /// As [`TenantSpec::files`].
    files: Vec<(String, String)>,
    console_roles_refused: Option<String>,
    bytes: std::sync::Arc<crate::tenancy::files::CheckedFiles>,
    /// Where they are: how `files` names them.
    dir: TenantDir,
    /// Whether the read was a quiet one (for one of the tenant's own routes): then
    /// [`check`](Self::check) logs nothing of what it builds either.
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
            dir,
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
                |path| {
                    let name = dir.relative_name(path);
                    let digest = files.iter().find(|(n, _)| *n == name);
                    digest.map(|(_, sha256)| sha256.clone())
                },
            )
            .map_err(|e| format!("{e:#}"))?;
            Ok((operators, user_exchange))
        };
        let (operators, user_exchange) = check().map_err(|e| {
            cx.policies.forget(id.as_str());
            format!("tenant `{id}`: {e}")
        })?;
        Ok(LoadedTenant {
            spec: TenantSpec {
                enabled: file.enabled,
                id,
                digest: digest(&files),
                files,
                file,
                caps,
                operators: std::sync::Arc::new(operators),
                console_roles_refused,
                user_exchange: std::sync::Arc::new(user_exchange),
            },
            files: bytes,
        })
    }
}

/// Why a load for a tenant's own route ([`read_for_tenant_route`]) refused the tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteLoadError {
    /// `tenant.toml` is not the one whose digest the route checked: the files changed while
    /// it ran. Nothing else is said.
    FilesChanged,
    /// The tenant does not load. The text names no reason of the egress rule: a URL the rule
    /// refuses reads as [`crate::tenancy::egress::REFUSED`], and the reason is in the
    /// platform's log.
    Refused(String),
}

/// How [`read_inner`] reads: the defaults are a tenants reload's.
#[derive(Debug, Default)]
struct LoadMode {
    /// The SHA-256 (hex) `tenant.toml` must have: the bytes read are checked against it
    /// before anything in them is used, so the load works from the one read the caller
    /// checked.
    tenant_file_sha256: Option<String>,
    /// Set when `tenant.toml` did not have [`tenant_file_sha256`](Self::tenant_file_sha256).
    files_changed: std::cell::Cell<bool>,
    /// A URL the egress rule refuses reads as the fixed text, its reason logged.
    redact_egress: bool,
    /// The warnings of the console roles, and all that the checks of the sections log of what
    /// they build, are not logged. The tenant's own admin can ask for such a load at any time,
    /// so its route would write them to the platform's log again and again.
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
/// [`RouteLoadError::FilesChanged`] when `tenant.toml` is not that one, else
/// [`RouteLoadError::Refused`] with why it does not load.
pub(crate) fn read_for_tenant_route(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
    tenant_file_sha256: &str,
) -> Result<ReadTenant, RouteLoadError> {
    let mode = LoadMode {
        tenant_file_sha256: Some(tenant_file_sha256.to_owned()),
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

/// The digest of the tenant `id`'s files as they are on disk now, for the periodic cluster
/// report: `tenant.toml` and every file it names, read through the path rule, as [`load`]
/// digests them. Nothing else is checked and nothing is built (no policy engine, registry or
/// client list), so it is cheap enough to run every few seconds. A file that a load would
/// refuse for its content gives a digest all the same: the report compares bytes.
///
/// # Errors
///
/// When `tenant.toml` or a file it names cannot be found or read through the path rule, or
/// `tenant.toml` does not parse; the text starts with ``tenant `<name>`:``.
pub fn files_digest(parent: &Path, id: &TenantId) -> Result<String, String> {
    file_digests(parent, id).map(|files| digest(&files))
}

/// Each file of the tenant `id` as it is on disk now, read through the path rule, with its
/// SHA-256 (hex), in the order [`digest`] takes them (`tenant.toml` first): what
/// [`files_digest`] digests, file by file. Nothing is checked or built.
///
/// # Errors
///
/// As [`files_digest`].
pub fn file_digests(parent: &Path, id: &TenantId) -> Result<Vec<(String, String)>, String> {
    files_read(parent, id).map(|(files, _)| files)
}

/// [`files_digest`], and whether `tenant.toml` enables the tenant (`enabled`, as it reads
/// now): what the cluster report needs to tell a tenant that would have keys from one that
/// would not.
///
/// # Errors
///
/// As [`files_digest`].
pub fn files_digest_enabled(parent: &Path, id: &TenantId) -> Result<(String, bool), String> {
    files_read(parent, id).map(|(files, enabled)| (digest(&files), enabled))
}

/// [`file_digests`], and `enabled` of `tenant.toml`.
fn files_read(parent: &Path, id: &TenantId) -> Result<(Vec<(String, String)>, bool), String> {
    let inner = || -> Result<(Vec<(String, String)>, bool), String> {
        let mut dir = TenantDir::open(parent, id.clone())?;
        let (file_path, bytes, text) = read_tenant_file(&dir)?;
        let mut file: TenantFile = toml::from_str(&text).map_err(|e| {
            format!(
                "{TENANT_FILE}: {}",
                crate::config::toml_error_text(&text, &e)
            )
        })?;
        let written = check_paths(&mut dir, &mut file)?;
        digest_files(&dir, &file_path, &bytes, &written).map(|files| (files, file.enabled))
    };
    inner().map_err(|e| format!("tenant `{id}`: {e}"))
}

/// The tenant's `tenant.toml`: its path, bytes and text. Refused when it is a link, not a
/// regular file, unreadable or not UTF-8.
fn read_tenant_file(dir: &TenantDir) -> Result<(PathBuf, Vec<u8>, String), String> {
    let file_path = dir.root().join(TENANT_FILE);
    match std::fs::symlink_metadata(&file_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "{TENANT_FILE} is a symbolic link, which is refused"
            ));
        }
        Ok(m) if !m.is_file() => return Err(format!("{TENANT_FILE} is not a regular file")),
        Ok(_) => {}
        Err(e) => return Err(format!("{TENANT_FILE} cannot be read: {e}")),
    }
    let bytes = dir
        .read(&file_path)
        .map_err(|e| format!("{TENANT_FILE} {e}"))?;
    let text =
        String::from_utf8(bytes.to_vec()).map_err(|_| format!("{TENANT_FILE} is not UTF-8"))?;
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

#[cfg(test)]
thread_local! {
    /// Tests: the tenant each key source the last check of a tenant's sections made on this
    /// thread was bound to (`None`: the platform's rule): its IdPs' and actor issuers' key
    /// caches, its agents' and PEPs' `jwks_url` caches and SPIFFE bundle sources.
    pub(crate) static CHECKED_SOURCES: std::cell::RefCell<Vec<Option<String>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn read_inner(
    parent: &Path,
    id: &TenantId,
    cx: &LoadContext<'_>,
    mode: &LoadMode,
) -> Result<ReadTenant, String> {
    let mut dir = TenantDir::open(parent, id.clone())?;
    let (file_path, bytes, text) = read_tenant_file(&dir)?;
    if let Some(want) = &mode.tenant_file_sha256 {
        if hex::encode(sha2::Sha256::digest(&bytes)) != *want {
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
    let written = check_paths(&mut dir, &mut file)?;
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
                        field = %field,
                        reason = %e,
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
    let files = digest_files_keeping(&dir, &file_path, &bytes, &written, Some(&mut checked))?;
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
        dir,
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
        return Err(format!(
            "[[console_roles]] has {} entries; at most {MAX_CONSOLE_ROLES} are allowed",
            roles.len()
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
                "private_key_pem_path" | "previous_key_paths" | "vault" => {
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
        // Only the platform sets a share by hand. A tenant's own value is an upper bound on
        // its share and nothing else: counting it as set would let one tenant write the whole
        // tenants' total into its own file and take it from the others.
        explicit: platform.explicit,
    })
}

/// How a path field is checked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A file the server reads.
    Read,
    /// A file the server writes (a SPIFFE bundle state file): not in the digest.
    Written,
}

/// Every path a tenant file names, with its field. One list, so that the path rule cannot
/// miss a field another function knows.
fn path_fields(file: &mut TenantFile) -> Vec<(String, &mut PathBuf, Use)> {
    let mut out: Vec<(String, &mut PathBuf, Use)> = Vec::new();
    let p = &mut file.policy;
    for (key, v) in [
        ("policies_path", &mut p.policies_path),
        ("catalog_path", &mut p.catalog_path),
        ("schema_path", &mut p.schema_path),
    ] {
        if let Some(v) = v.as_mut() {
            out.push((format!("[policy] {key}"), v, Use::Read));
        }
    }
    for idp in &mut file.idps {
        if let Some(v) = idp.ca_pem_path.as_mut() {
            out.push((
                format!("[[idps]] `{}` ca_pem_path", idp.issuer),
                v,
                Use::Read,
            ));
        }
    }
    for b in &mut file.token_brokers {
        let at = |key: &str| format!("[[token_brokers]] `{}` {key}", b.name);
        let (secret, ca) = (at("client_secret_path"), at("ca_pem_path"));
        out.push((secret, &mut b.client_secret_path, Use::Read));
        if let Some(v) = b.ca_pem_path.as_mut() {
            out.push((ca, v, Use::Read));
        }
    }
    for (section, list) in [
        ("[[agents]]", &mut file.agents),
        ("[[peps]]", &mut file.peps),
    ] {
        for a in list.iter_mut() {
            let at = |k: &str| format!("{section} `{}` {k}", a.id);
            let mut fields: Vec<(String, &mut PathBuf, Use)> = Vec::new();
            let at_ca = at("ca_pem_path");
            let at_tls_ca = at("tls_client_ca_pem_path");
            let at_crl_issuer = at("tls_client_crl_issuer_pem_path");
            let at_bundle_ca = at("tls_client_spiffe_bundle_ca_pem_path");
            let at_bootstrap = at("tls_client_spiffe_bundle_bootstrap_path");
            let at_state = at("tls_client_spiffe_bundle_state_path");
            let at_crl = at("tls_client_crl_paths");
            if let Some(v) = a.ca_pem_path.as_mut() {
                fields.push((at_ca, v, Use::Read));
            }
            if let Some(v) = a.tls_client_ca_pem_path.as_mut() {
                fields.push((at_tls_ca, v, Use::Read));
            }
            if let Some(v) = a.tls_client_crl_issuer_pem_path.as_mut() {
                fields.push((at_crl_issuer, v, Use::Read));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_ca_pem_path.as_mut() {
                fields.push((at_bundle_ca, v, Use::Read));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_bootstrap_path.as_mut() {
                fields.push((at_bootstrap, v, Use::Read));
            }
            if let Some(v) = a.tls_client_spiffe_bundle_state_path.as_mut() {
                fields.push((at_state, v, Use::Written));
            }
            for v in a.tls_client_crl_paths.iter_mut().flatten() {
                fields.push((at_crl.clone(), v, Use::Read));
            }
            out.extend(fields);
        }
    }
    for t in &mut file.actor_trust {
        let label = t
            .issuer
            .clone()
            .or_else(|| t.spiffe_trust_domain.clone())
            .unwrap_or_default();
        if let Some(v) = t.ca_pem_path.as_mut() {
            out.push((
                format!("[[actor_trust]] `{label}` ca_pem_path"),
                v,
                Use::Read,
            ));
        }
    }
    for u in &mut file.upstreams {
        if let Some(v) = u.credential.as_mut().and_then(|c| c.secret_path.as_mut()) {
            out.push((
                format!("[[upstreams]] `{}` credential secret_path", u.name),
                v,
                Use::Read,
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
            out.push((format!("{section} secret_path"), v, Use::Read));
        }
    }
    for s in &mut file.audit.export {
        let name = s.name.clone();
        for (key, v) in [
            ("token_path", &mut s.token_path),
            ("hmac_secret_path", &mut s.hmac_secret_path),
            ("ca_pem_path", &mut s.ca_pem_path),
            ("client_cert_pem_path", &mut s.client_cert_pem_path),
            ("client_key_pem_path", &mut s.client_key_pem_path),
        ] {
            if let Some(v) = v.as_mut() {
                out.push((format!("[[audit.export]] `{name}` {key}"), v, Use::Read));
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
    /// The file it leads to, by the name [`digest_files_keeping`] keeps its digest under: links
    /// resolved, relative to the tenant's directory.
    file: String,
    /// The file itself, whatever its name.
    id: Option<FileId>,
}

/// The device and inode of a file.
type FileId = (u64, u64);

/// The [`FileId`] of the file at `path`: none when there is no file yet, or on a system without
/// inodes.
fn file_id(path: &Path) -> Option<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(path).ok()?;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Apply the path rule to every path of `file`, replacing each with its canonical path, and
/// refuse a policy file that is another file of the tenant too ([`policy_file_is_its_own`]).
/// Returns the canonical paths of the files the server writes (left out of the digest).
fn check_paths(dir: &mut TenantDir, file: &mut TenantFile) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    let mut named = Vec::new();
    for (field, path, usage) in path_fields(file) {
        let canonical = match usage {
            Use::Read => dir.file(&field, path)?,
            Use::Written => {
                let c = dir.written_file(&field, path)?;
                written.push(c.clone());
                c
            }
        };
        named.push(Named {
            field,
            as_written: path.clone(),
            file: dir.relative_name(&canonical),
            id: file_id(&canonical),
        });
        *path = canonical;
    }
    policy_file_is_its_own(&named, file_id(&dir.root().join(TENANT_FILE)))?;
    Ok(written)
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
        |file: &str, id: Option<FileId>| file == policy.file || (id.is_some() && id == policy.id);
    if is_policy(TENANT_FILE, tenant_toml) {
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

/// Every URL a tenant file names that the server fetches or calls, with its field. Not
/// `[[ext_authz]] dpop_url` (compared with a proof's `htu`, never fetched), nor identifiers
/// that are not fetched (`[idps.id_jag_ceiling] resources`, `tls_client_auth_san_uri`).
pub(crate) fn urls(file: &TenantFile) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for idp in &file.idps {
        match &idp.jwks_url {
            Some(u) => out.push((format!("[[idps]] `{}` jwks_url", idp.issuer), u.clone())),
            // Without `jwks_url` the keys are found through the issuer's discovery document,
            // fetched from the issuer's own URL.
            None => out.push((
                format!("[[idps]] `{}` issuer (its discovery document)", idp.issuer),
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
        let label = t
            .issuer
            .clone()
            .or_else(|| t.spiffe_trust_domain.clone())
            .unwrap_or_default();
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
        let policies = crate::state::PolicyInputs::read(
            &c,
            id.as_str(),
            &crate::state::PolicyBounds::of_caps(caps, cx.guard.clone()),
        )?;
        if quiet_warnings {
            cx.policies.check_quietly(policies)?;
        } else {
            cx.policies.check(policies)?;
        }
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
    /// The files were read and are other ones than those `spec` was loaded from: a path they
    /// name resolves elsewhere, or their digest is another. Nothing in them was looked at.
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
/// the path rule, and the digest of those very bytes compared with `spec.digest`. The build
/// then reads these bytes only, so a file changed since the tenants reload checked it is
/// never built from.
///
/// # Errors
///
/// When a file cannot be read through the path rule, a path now resolves elsewhere, or the
/// digest of what was read is not `spec.digest` (the files changed since they were loaded:
/// a tenants reload checks them and puts them in force).
pub(crate) fn read_checked(
    parent: &Path,
    spec: &TenantSpec,
) -> Result<crate::tenancy::files::CheckedFiles, NotAsChecked> {
    let mut dir = TenantDir::open(parent, spec.id.clone())?;
    let (file_path, bytes, text) = read_tenant_file(&dir)?;
    let mut fresh: TenantFile =
        toml::from_str(&text).map_err(|_| format!("{TENANT_FILE} no longer parses"))?;
    let written = check_paths(&mut dir, &mut fresh)?;
    let mut loaded = spec.file.clone();
    let paths = |f: &mut TenantFile| -> Vec<PathBuf> {
        path_fields(f)
            .into_iter()
            .map(|(_, p, _)| p.clone())
            .collect()
    };
    if paths(&mut fresh) != paths(&mut loaded) {
        return Err(NotAsChecked::OtherFiles(
            "a path the tenant's files name resolves elsewhere since they were loaded".into(),
        ));
    }
    dir.recheck()?;
    let mut out = crate::tenancy::files::CheckedFiles::default();
    let files = digest_files_keeping(&dir, &file_path, &bytes, &written, Some(&mut out))?;
    if digest(&files) != spec.digest {
        return Err(NotAsChecked::OtherFiles(
            "the tenant's files changed since the tenants reload checked them; a \
                    tenants reload checks them and puts them in force"
                .into(),
        ));
    }
    Ok(out)
}

/// Each file the digest covers, relative name and SHA-256 hex: `tenant.toml` first, then every
/// file the server reads, by name, each once. Files the server writes are left out (they
/// change as it runs).
fn digest_files(
    dir: &TenantDir,
    file_path: &Path,
    toml_bytes: &[u8],
    written: &[PathBuf],
) -> Result<Vec<(String, String)>, String> {
    digest_files_keeping(dir, file_path, toml_bytes, written, None)
}

/// [`digest_files`], keeping each file's bytes, by canonical path, in `keep` when given.
fn digest_files_keeping(
    dir: &TenantDir,
    file_path: &Path,
    toml_bytes: &[u8],
    written: &[PathBuf],
    mut keep: Option<&mut crate::tenancy::files::CheckedFiles>,
) -> Result<Vec<(String, String)>, String> {
    let mut named: BTreeMap<String, String> = BTreeMap::new();
    for (written_as, canonical) in dir.checked().to_vec() {
        if written.contains(&canonical) {
            continue;
        }
        let name = dir.relative_name(&canonical);
        if named.contains_key(&name) {
            continue;
        }
        let read = dir
            .read_file(&canonical)
            .map_err(|e| format!("`{}` {e}", written_as.display()))?;
        named.insert(name, hex::encode(sha2::Sha256::digest(&*read.bytes)));
        if let Some(keep) = keep.as_deref_mut() {
            keep.insert(canonical, read);
        }
    }
    // The files the server writes, for the checks that read them: not in the digest, and one
    // that cannot be read is theirs to refuse.
    if let Some(keep) = keep {
        for canonical in written {
            let now = crate::client_spiffe_endpoint::read_written(canonical);
            keep.insert_written(canonical.clone(), now);
        }
    }
    let mut out = vec![(
        dir.relative_name(file_path),
        hex::encode(sha2::Sha256::digest(toml_bytes)),
    )];
    out.extend(named.into_iter().filter(|(n, _)| n != TENANT_FILE));
    Ok(out)
}

/// The digest of a tenant's files: the SHA-256 (hex) of `attenuo-tenant-v1`, then a line
/// `<length of name>:<name> <sha256>` per file in the order of `files` (`tenant.toml` first,
/// then by name). The length makes a name that holds a space or a line break unambiguous.
pub fn digest(files: &[(String, String)]) -> String {
    let mut h = sha2::Sha256::new();
    h.update(b"attenuo-tenant-v1\n");
    for (name, sha) in files {
        h.update(name.len().to_string().as_bytes());
        h.update(b":");
        h.update(name.as_bytes());
        h.update(b" ");
        h.update(sha.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod spec_tests;
