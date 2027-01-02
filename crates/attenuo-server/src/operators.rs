//! Admin credentials and roles (ADR-0016).
//!
//! The admin API accepts a bearer token from one of these credentials:
//!
//! - `[[admin.operators]]` entries, each a `name`, the SHA-256 of its token (`token_sha256`)
//!   and a [`AdminRole`]. The configuration never holds an operator's token itself;
//!   `attenuo admin operator new` generates one and prints the entry.
//! - The legacy `[admin] token` (or `ATTENUO_ADMIN_TOKEN`), which is the operator named
//!   [`LEGACY_OPERATOR`] (`admin`) with role [`AdminRole::Admin`].
//!
//! [`AdminCredentials::authenticate`] hashes the presented bearer and compares the digest in
//! constant time against every credential, without stopping at a match; only then does it
//! check the matched operator's `expires_at`. The route a request may reach is decided by
//! [`required_role`], from the one table [`ROUTE_ROLES`]; a route missing from the table
//! requires [`AdminRole::Admin`].
//!
//! The credentials in force are a [`SharedAdminCredentials`]: `POST /admin/operators/reload`
//! re-reads `[[admin.operators]]` from the config file ([`operators_from_toml`]), validates the
//! new list against the `[admin] token` in force ([`AdminCredentials::with_operators`]) and
//! swaps it in whole. `[admin] token` itself is never reloaded.
//!
//! Plain SHA-256 is enough here because the tokens are not passwords: the CLI generates them
//! from 32 random bytes, so there is nothing for a slow hash to protect against guessing.
//!
//! **Scopes (ADR-0039 section 4).** With tenancy off there is one scope: every credential
//! reaches every route its role allows, as ADR-0016 says ([`AdminScope::Unscoped`]). With
//! tenancy on, every credential has a scope: the platform, one tenant, or both the platform and
//! the default tenant for `[admin] token`; and every route of [`ROUTE_ROLES`] has a
//! [`ScopeKind`]. [`reaches`] decides whether a credential's scope covers the route and the
//! tenant of its path. A credential with no scope reaches nothing with tenancy on: it is never
//! read as the platform's. A platform admin reaches a tenant's routes only through a live
//! grant of `POST /admin/tenants/{tenant}/access` ([`AccessGrants`]), for one hour.

use std::fmt;
use std::sync::Arc;

use attenuo_core::TenantId;
use axum::http::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::AdminOperator;
use crate::routes::ADMIN_SUBJECT;

/// The name of the operator that `[admin] token` authenticates. Reserved: no
/// `[[admin.operators]]` entry may use it.
pub const LEGACY_OPERATOR: &str = "admin";

/// What stands for the account in the subject of [`AdminIdentity::unknown_sso`].
const UNKNOWN_SSO: &str = "unknown";

/// Longest operator name.
pub const MAX_OPERATOR_NAME: usize = 64;

/// What an admin credential may do. Ordered: each role may do everything the roles below it
/// may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdminRole {
    /// Read-only routes: lists, the audit log and its export, the policy dry run.
    Viewer,
    /// A viewer that may also revoke leases and decide approvals.
    Operator,
    /// Every admin route.
    Admin,
}

impl AdminRole {
    /// The configuration and wire name: `viewer`, `operator` or `admin`.
    pub fn as_str(self) -> &'static str {
        match self {
            AdminRole::Viewer => "viewer",
            AdminRole::Operator => "operator",
            AdminRole::Admin => "admin",
        }
    }

    /// Parse a role name.
    ///
    /// # Errors
    ///
    /// When `s` is not `viewer`, `operator` or `admin`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "viewer" => Ok(AdminRole::Viewer),
            "operator" => Ok(AdminRole::Operator),
            "admin" => Ok(AdminRole::Admin),
            _ => Err(format!(
                "unknown role `{s}`: expected viewer, operator or admin"
            )),
        }
    }
}

impl fmt::Display for AdminRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an admin route acts on: its entry in [`ROUTE_ROLES`] says (ADR-0039 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    /// The tenant of the path: the default tenant without a prefix, and the tenant the path
    /// names under `/t/{tenant}/admin/`. A credential reaches it when its scope covers that
    /// tenant.
    Tenant,
    /// The platform: the tenants, the guard, TLS, the cluster, the platform's operators and
    /// console sessions. Never mounted under a tenant's prefix.
    Platform,
    /// `GET /admin/whoami`, which reads nothing but the caller's own credential: without a
    /// prefix every credential reaches it; under a tenant's prefix it is a [`Tenant`] route.
    ///
    /// [`Tenant`]: ScopeKind::Tenant
    Caller,
}

impl ScopeKind {
    /// `tenant`, `platform` or `caller`, as the docs name them.
    pub fn as_str(self) -> &'static str {
        match self {
            ScopeKind::Tenant => "tenant",
            ScopeKind::Platform => "platform",
            ScopeKind::Caller => "caller",
        }
    }
}

/// Where an admin credential may act (ADR-0039 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminScope {
    /// Tenancy is off: every admin route its role allows, as ADR-0016. With tenancy on it
    /// reaches no route at all ([`reaches`]): a credential without a scope is never read as the
    /// platform's.
    Unscoped,
    /// `[admin] token` with tenancy on, the break-glass credential: the platform's routes and
    /// the default tenant's.
    PlatformAndDefault,
    /// The platform's routes. A tenant's routes, the default tenant's included, only with a
    /// live grant of `POST /admin/tenants/{tenant}/access`.
    Platform,
    /// One tenant's routes: the default tenant's without a prefix, or another tenant's under
    /// `/t/{tenant}/admin/`.
    Tenant(TenantId),
}

impl AdminScope {
    /// The scope as `GET /admin/whoami` shows it with tenancy on: whether it covers the
    /// platform, and the tenant it covers, if one. `None` for [`AdminScope::Unscoped`], which
    /// shows nothing (the answer with tenancy off is as before).
    pub fn shown(&self) -> Option<(bool, Option<&str>)> {
        match self {
            AdminScope::Unscoped => None,
            AdminScope::PlatformAndDefault => Some((true, Some(crate::tenant::DEFAULT_TENANT))),
            AdminScope::Platform => Some((true, None)),
            AdminScope::Tenant(t) => Some((false, Some(t.as_str()))),
        }
    }
}

/// Who sent an admin request: put into the request's extensions by
/// [`crate::routes::admin::require_admin`] once the bearer matched a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminIdentity {
    /// The operator's name (`admin` for `[admin] token`).
    pub name: String,
    /// The operator's role.
    pub role: AdminRole,
    /// Where the operator may act ([`AdminScope`]); [`AdminScope::Unscoped`] with tenancy off.
    pub scope: AdminScope,
    /// When the credential stops authenticating (`expires_at` of its entry); `None` for one
    /// that does not expire, `[admin] token` included.
    pub expires_at: Option<OffsetDateTime>,
    /// The identity provider's account behind a console sign-in session
    /// (`[admin_ui.oidc]`); `None` for every bearer credential.
    pub sso: Option<Arc<SsoOperator>>,
    /// The credential the request authenticated with (the SHA-256 of its token), set by
    /// [`authenticate_among`]; for a request of a console sign-in session, a value derived from
    /// the session id (`crate::console_oidc::roles::session_credential`); `None` for an identity
    /// made by hand (a takeover's records, a sign-in's own records). A grant of `POST
    /// /admin/tenants/{tenant}/access` is held by it, so a new token given the same name, or
    /// a new session of the same account, does not hold the old one's grant.
    pub credential: Option<CredentialId>,
}

/// What [`AdminCredentials::platform_admin_at`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformAdmin {
    /// Role `admin` with a platform scope, not expired.
    Holds,
    /// No such credential: removed, or its token or name changed.
    Unknown,
    /// Its `expires_at` has passed.
    Expired,
    /// Its scope is no longer the platform's.
    NotPlatform,
    /// Its role is below `admin`.
    NotAdmin,
}

/// The SHA-256 of an admin credential's token, as an identity carries it. Its `Debug` shows
/// no digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialId([u8; 32]);

impl CredentialId {
    /// A credential id from a digest made elsewhere: a console session's access credential
    /// (`crate::console_oidc::roles::session_credential`), which no admin token has.
    pub(crate) fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialId(..)")
    }
}

/// The provider account of an operator signed in to the console (ADR-0039 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoOperator {
    /// The provider's issuer, as configured.
    pub issuer: String,
    /// The ID token's `sub`.
    pub sub: String,
    /// A name to show: `name`, `preferred_username` or `email` of the ID token, else `sub`,
    /// without control characters and characters that do not show, and cut to
    /// [`MAX_OPERATOR_NAME`] characters.
    pub display: String,
}

impl SsoOperator {
    /// The digest in the operator's subject: the first 32 hex characters of the SHA-256 of
    /// the issuer and `sub`, each prefixed by its length in bytes as 8 bytes big-endian, so
    /// that no two pairs give the same input (`("a", "bc")` and `("ab", "c")` differ).
    pub fn digest(issuer: &str, sub: &str) -> String {
        let mut h = Sha256::new();
        for part in [issuer, sub] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        let mut out = hex::encode(h.finalize());
        out.truncate(32);
        out
    }
}

impl AdminIdentity {
    /// The identity of `[admin] token` with tenancy off.
    pub fn legacy() -> Self {
        Self {
            name: LEGACY_OPERATOR.to_string(),
            role: AdminRole::Admin,
            scope: AdminScope::Unscoped,
            expires_at: None,
            sso: None,
            credential: None,
        }
    }

    /// The identity of `[admin] token` with tenancy on: the platform's admin and the default
    /// tenant's (ADR-0039 section 4).
    pub fn legacy_with_tenancy() -> Self {
        Self {
            scope: AdminScope::PlatformAndDefault,
            ..Self::legacy()
        }
    }

    /// A console session whose account is not known, for the record of its logout: the session
    /// could not be opened (ADR-0040 section 4). It has the least role and no scope, and no
    /// request is made with it.
    pub(crate) fn unknown_sso() -> Self {
        Self {
            name: UNKNOWN_SSO.to_string(),
            role: AdminRole::Viewer,
            scope: AdminScope::Unscoped,
            expires_at: None,
            sso: Some(Arc::new(SsoOperator {
                issuer: String::new(),
                sub: String::new(),
                display: String::new(),
            })),
            credential: None,
        }
    }

    /// The subject the audit log and approvals record for this operator: `urn:attenuo:admin`
    /// for `[admin] token` (as before operators existed, so old and new records of it read
    /// the same), `urn:attenuo:admin:<name>` for a named operator, and
    /// `urn:attenuo:admin:oidc:<digest>` for a console sign-in ([`SsoOperator::digest`]), with
    /// `unknown` for the digest, which no digest is, in the record of a logout whose session
    /// could not be opened. All
    /// are under the reserved `urn:attenuo:` prefix, which no user can have (SR-34). An
    /// operator name cannot hold `:`, so no named operator has an SSO operator's subject.
    /// An operator of a tenant other than the default (the `[[operators]]` of its
    /// `tenant.toml`) is `urn:attenuo:admin:t:<tenant>:<name>` (ADR-0039 section 4): neither a
    /// tenant name nor an operator name holds `:`, so it is never another operator's subject.
    pub fn subject(&self) -> String {
        if let Some(sso) = &self.sso {
            // An ID token with no issuer or an empty `sub` does not verify.
            if sso.issuer.is_empty() && sso.sub.is_empty() {
                return format!("{ADMIN_SUBJECT}:oidc:{UNKNOWN_SSO}");
            }
            return format!(
                "{ADMIN_SUBJECT}:oidc:{}",
                SsoOperator::digest(&sso.issuer, &sso.sub)
            );
        }
        if let AdminScope::Tenant(t) = &self.scope {
            if !t.is_default() {
                return format!("{ADMIN_SUBJECT}:t:{t}:{}", self.name);
            }
        }
        if self.name == LEGACY_OPERATOR {
            ADMIN_SUBJECT.to_string()
        } else {
            format!("{ADMIN_SUBJECT}:{}", self.name)
        }
    }
}

/// SHA-256 of a bearer token's bytes.
pub fn token_sha256(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// [`token_sha256`] as 64 lowercase hex characters, the form `token_sha256` takes in the
/// configuration.
pub fn token_sha256_hex(token: &str) -> String {
    hex::encode(token_sha256(token))
}

/// Check an operator name: 1 to [`MAX_OPERATOR_NAME`] characters of `a-z`, `0-9`, `_` and
/// `-`, and not the reserved [`LEGACY_OPERATOR`].
///
/// # Errors
///
/// When the name breaks one of those rules; the message says which.
pub fn check_operator_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_OPERATOR_NAME {
        return Err(format!(
            "operator name `{name}` must be 1 to {MAX_OPERATOR_NAME} characters"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "operator name `{name}` may hold only a-z, 0-9, `_` and `-`"
        ));
    }
    if name == LEGACY_OPERATOR {
        return Err(format!(
            "operator name `{LEGACY_OPERATOR}` is reserved for [admin] token"
        ));
    }
    Ok(())
}

/// Parse a `token_sha256` value: exactly 64 lowercase hex characters.
///
/// # Errors
///
/// When `s` is not 64 characters of `0-9a-f`. The message never repeats the value.
pub fn parse_token_sha256(s: &str) -> Result<[u8; 32], String> {
    let well_formed = s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let bad = || "token_sha256 must be 64 lowercase hex characters (the SHA-256 of the token)";
    if !well_formed {
        return Err(bad().to_string());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| bad().to_string())?;
    Ok(out)
}

/// The scope of an `[[admin.operators]]` entry (ADR-0039 section 4). Its `scope` may only be
/// `"platform"` and its `tenant` only `"default"` (the operators of other tenants are in their
/// own `tenant.toml`), and not both. With tenancy off that is all, and the scope is
/// [`AdminScope::Unscoped`], as before. With tenancy on an entry that sets neither is refused,
/// so nobody keeps platform rights by accident.
///
/// # Errors
///
/// When the entry breaks one of those rules; the message names the entry and the rule.
pub fn scope_of(op: &AdminOperator, tenancy: bool) -> Result<AdminScope, String> {
    let name = &op.name;
    if let Some(scope) = &op.scope {
        if scope != "platform" {
            return Err(format!(
                "[[admin.operators]] `{name}`: scope may only be \"platform\""
            ));
        }
    }
    if let Some(tenant) = &op.tenant {
        if tenant != crate::tenant::DEFAULT_TENANT {
            return Err(format!(
                "[[admin.operators]] `{name}`: tenant may only be \"default\" here; the \
                 operators of any other tenant are the [[operators]] of its own tenant.toml"
            ));
        }
    }
    let scope = match (&op.scope, &op.tenant) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "[[admin.operators]] `{name}`: set scope or tenant, not both"
            ));
        }
        (Some(_), None) => AdminScope::Platform,
        (None, Some(_)) => AdminScope::Tenant(TenantId::default_tenant()),
        (None, None) if tenancy => {
            return Err(format!(
                "[[admin.operators]] `{name}` has no scope: with tenancy on every entry must say \
                 scope = \"platform\" or tenant = \"default\" (ADR-0039 section 4)"
            ));
        }
        (None, None) => AdminScope::Unscoped,
    };
    Ok(if tenancy { scope } else { AdminScope::Unscoped })
}

/// Check a list of `[[admin.operators]]` entries (ADR-0016), at startup and on a reload:
/// every name passes [`check_operator_name`] and is unique, every `token_sha256` is 64
/// lowercase hex characters, no two operators share a digest, no operator's digest is
/// `legacy`, the SHA-256 of the `[admin] token` in force, and every entry has a scope
/// [`scope_of`] accepts (`tenancy`: whether tenancy is on).
///
/// # Errors
///
/// On the first entry that breaks one of those rules; the message names the entry, never a
/// digest or a token.
pub fn check_operators(
    ops: &[AdminOperator],
    legacy: Option<[u8; 32]>,
    tenancy: bool,
) -> anyhow::Result<()> {
    let mut seen: Vec<(&str, [u8; 32])> = Vec::with_capacity(ops.len());
    for op in ops {
        check_operator_name(&op.name).map_err(|e| anyhow::anyhow!("[[admin.operators]]: {e}"))?;
        scope_of(op, tenancy).map_err(|e| anyhow::anyhow!(e))?;
        let digest = parse_token_sha256(&op.token_sha256)
            .map_err(|e| anyhow::anyhow!("[[admin.operators]] `{}`: {e}", op.name))?;
        if seen.iter().any(|(name, _)| *name == op.name) {
            anyhow::bail!(
                "[[admin.operators]]: the name `{}` is used twice; names must be unique",
                op.name
            );
        }
        if let Some((other, _)) = seen.iter().find(|(_, d)| *d == digest) {
            anyhow::bail!(
                "[[admin.operators]] `{}` and `{other}` have the same token_sha256; give \
                 each operator a token of its own",
                op.name
            );
        }
        if legacy == Some(digest) {
            anyhow::bail!(
                "[[admin.operators]] `{}`: token_sha256 is the digest of [admin] token; \
                 give the operator a token of its own",
                op.name
            );
        }
        seen.push((&op.name, digest));
    }
    Ok(())
}

/// The `[[admin.operators]]` array of a config file's text, and nothing else of it: what
/// `POST /admin/operators/reload` reads. The other sections are not looked at (they are not
/// reloaded), but the text must be TOML. A file without `[admin]` or without operators gives
/// an empty list.
///
/// # Errors
///
/// When the text is not TOML, `admin` is not a table, or an entry does not have the shape of
/// [`AdminOperator`] (an unknown key, a missing one, an unknown role, an `expires_at` that is
/// not an RFC 3339 time with an offset).
pub fn operators_from_toml(text: &str) -> anyhow::Result<Vec<AdminOperator>> {
    /// The file, read for `[[admin.operators]]` alone: every other key is ignored.
    #[derive(Deserialize)]
    struct File {
        #[serde(default)]
        admin: Option<AdminOnly>,
    }
    #[derive(Deserialize)]
    struct AdminOnly {
        #[serde(default)]
        operators: Vec<AdminOperator>,
    }
    // Deserialized from the text, so that an error points into it: its message then names
    // the line and key and leaves out every value ([`crate::config::toml_error_text`]); the
    // default rendering quotes the line, which can be `[admin] token = "..."`.
    let file: File = toml::from_str(text)
        .map_err(|e| anyhow::anyhow!(crate::config::toml_error_text(text, &e)))?;
    Ok(file.admin.map(|a| a.operators).unwrap_or_default())
}

#[derive(Clone)]
struct Credential {
    identity: AdminIdentity,
    sha256: [u8; 32],
}

/// Why [`AdminCredentials::authenticate`] refused a bearer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    /// The token is no credential's.
    Unknown,
    /// The token is the credential of this operator, whose `expires_at` has passed.
    Expired {
        /// The operator's name.
        name: String,
    },
}

/// Every admin credential the server accepts, by the SHA-256 of its token. Built at startup
/// ([`AdminCredentials::from_config`]) and rebuilt by an operators reload
/// ([`AdminCredentials::with_operators`]); the set in force is a [`SharedAdminCredentials`].
#[derive(Default, Clone)]
pub struct AdminCredentials {
    creds: Vec<Credential>,
    /// Whether tenancy is on: every credential then has a scope ([`scope_of`]), and a reload
    /// keeps the rule.
    tenancy: bool,
}

impl fmt::Debug for AdminCredentials {
    /// Names and roles only, never a digest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(
                self.creds
                    .iter()
                    .map(|c| (&c.identity.name, c.identity.role)),
            )
            .finish()
    }
}

/// What an operators reload changed, by operator name (never a digest). `[admin] token` is
/// never in it: it is not reloaded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OperatorChanges {
    /// Operators in the new list and not in the old one.
    pub added: Vec<String>,
    /// Operators in the old list and not in the new one: their tokens stop working.
    pub removed: Vec<String>,
    /// Operators in both whose role, `token_sha256` or `expires_at` differs.
    pub changed: Vec<String>,
}

impl AdminCredentials {
    /// The credentials of `[admin]`: `token` (as the operator `admin`, role `admin`) and each
    /// `[[admin.operators]]` entry.
    ///
    /// # Errors
    ///
    /// When an operator's `token_sha256` does not parse. The other rules are checked by
    /// [`crate::config::Config::check_admin_operators`].
    pub fn from_config(admin: &crate::config::AdminSection) -> anyhow::Result<Self> {
        Self::build(admin, false)
    }

    /// [`AdminCredentials::from_config`] with tenancy on (ADR-0039 section 4): `[admin] token`
    /// is the platform's admin and the default tenant's, and every `[[admin.operators]]` entry
    /// must have a scope ([`scope_of`]). The one place tenancy turns on
    /// (`AppState::install_tenancy`) builds the set this way.
    ///
    /// # Errors
    ///
    /// As [`check_operators`] with tenancy on: an entry without a scope is refused.
    pub fn with_tenancy(admin: &crate::config::AdminSection) -> anyhow::Result<Self> {
        check_operators(
            &admin.operators,
            admin.token.as_deref().map(token_sha256),
            true,
        )?;
        Self::build(admin, true)
    }

    fn build(admin: &crate::config::AdminSection, tenancy: bool) -> anyhow::Result<Self> {
        let mut creds = Vec::with_capacity(admin.operators.len() + 1);
        if let Some(token) = admin.token.as_deref() {
            creds.push(Credential {
                identity: if tenancy {
                    AdminIdentity::legacy_with_tenancy()
                } else {
                    AdminIdentity::legacy()
                },
                sha256: token_sha256(token),
            });
        }
        Self::push_operators(&mut creds, &admin.operators, tenancy)?;
        Ok(Self { creds, tenancy })
    }

    /// The operators of the tenant `tenant`, from the `[[operators]]` of its `tenant.toml`
    /// (ADR-0039 section 4): each in the scope of that tenant only, whatever the entry says
    /// (the tenant file's checks refuse `scope` and `tenant` keys before this), with the
    /// subject `urn:attenuo:admin:t:<tenant>:<name>`. Checked as `[[admin.operators]]` are:
    /// names, digests, no name or digest used twice. At most [`MAX_TENANT_OPERATORS`]. Never
    /// the default tenant, whose operators are the platform config's.
    ///
    /// # Errors
    ///
    /// On the first entry that breaks a rule, for more than [`MAX_TENANT_OPERATORS`] entries,
    /// or for the default tenant.
    pub fn of_tenant(tenant: &TenantId, ops: &[AdminOperator]) -> anyhow::Result<Self> {
        if tenant.is_default() {
            anyhow::bail!("the default tenant's operators are the platform config's");
        }
        if ops.len() > MAX_TENANT_OPERATORS {
            anyhow::bail!(crate::tenancy::bounds::refusal(
                "[[operators]]",
                ops.len(),
                MAX_TENANT_OPERATORS
            ));
        }
        let plain: Vec<AdminOperator> = ops
            .iter()
            .map(|op| AdminOperator {
                scope: None,
                tenant: None,
                ..op.clone()
            })
            .collect();
        check_operators(&plain, None, false).map_err(|e| {
            anyhow::anyhow!(e
                .to_string()
                .replace("[[admin.operators]]", "[[operators]]"))
        })?;
        let mut creds = Vec::with_capacity(ops.len());
        for op in &plain {
            let sha256 = parse_token_sha256(&op.token_sha256)
                .map_err(|e| anyhow::anyhow!("[[operators]] `{}`: {e}", op.name))?;
            creds.push(Credential {
                identity: AdminIdentity {
                    name: op.name.clone(),
                    role: op.role,
                    scope: AdminScope::Tenant(tenant.clone()),
                    expires_at: op.expires_at,
                    sso: None,
                    credential: None,
                },
                sha256,
            });
        }
        Ok(Self {
            creds,
            tenancy: true,
        })
    }

    fn push_operators(
        creds: &mut Vec<Credential>,
        ops: &[AdminOperator],
        tenancy: bool,
    ) -> anyhow::Result<()> {
        for op in ops {
            let sha256 = parse_token_sha256(&op.token_sha256)
                .map_err(|e| anyhow::anyhow!("[[admin.operators]] `{}`: {e}", op.name))?;
            let scope = scope_of(op, tenancy).map_err(|e| anyhow::anyhow!(e))?;
            creds.push(Credential {
                identity: AdminIdentity {
                    name: op.name.clone(),
                    role: op.role,
                    scope,
                    expires_at: op.expires_at,
                    sso: None,
                    credential: None,
                },
                sha256,
            });
        }
        Ok(())
    }

    /// Each credential's name with the SHA-256 of its token: for the check that no tenant's
    /// operator shares a token with another credential (`crate::tenancy`). Never shown.
    pub(crate) fn named_digests(&self) -> impl Iterator<Item = (&str, [u8; 32])> {
        self.creds
            .iter()
            .map(|c| (c.identity.name.as_str(), c.sha256))
    }

    /// Whether this set holds the credential `credential` as `subject`, with role `admin` and
    /// a platform scope: a grant of `POST /admin/tenants/{tenant}/access` made to it stays
    /// after an operators reload only then.
    pub fn holds_platform_admin(&self, credential: &CredentialId, subject: &str) -> bool {
        self.creds.iter().any(|c| {
            c.sha256 == credential.0
                && c.identity.role == AdminRole::Admin
                && matches!(
                    c.identity.scope,
                    AdminScope::Platform | AdminScope::PlatformAndDefault
                )
                && c.identity.subject() == subject
        })
    }

    /// How the credential `credential`, which authenticated as `subject`, stands in this set at
    /// `now` for a platform access (`POST /admin/tenants/{tenant}/access`), checked as a
    /// request with its token would be: unknown (removed, its token or name changed), expired,
    /// outside the platform's scope, below role `admin`, or a platform admin.
    pub fn platform_admin_at(
        &self,
        credential: &CredentialId,
        subject: &str,
        now: OffsetDateTime,
    ) -> PlatformAdmin {
        let (_, one) = matches_in(&[self], &credential.0);
        let identity = match identity_of(one, now) {
            Err(AuthFailure::Unknown) => return PlatformAdmin::Unknown,
            Err(AuthFailure::Expired { .. }) => return PlatformAdmin::Expired,
            Ok(identity) => identity,
        };
        if identity.subject() != subject {
            return PlatformAdmin::Unknown;
        }
        if !matches!(
            identity.scope,
            AdminScope::Platform | AdminScope::PlatformAndDefault
        ) {
            return PlatformAdmin::NotPlatform;
        }
        if identity.role != AdminRole::Admin {
            return PlatformAdmin::NotAdmin;
        }
        PlatformAdmin::Holds
    }

    /// The SHA-256 of `[admin] token`, when one is configured.
    fn legacy_sha256(&self) -> Option<[u8; 32]> {
        self.creds
            .iter()
            .find(|c| c.identity.name == LEGACY_OPERATOR)
            .map(|c| c.sha256)
    }

    /// A digest of every credential: name, role, token digest and expiry, in name order.
    /// Two sets with the same digest authenticate the same tokens as the same operators.
    /// For the cluster's digests of the file sets ([`crate::cluster_status`]); it names no
    /// token, and a token's digest only under a second hash.
    pub(crate) fn fingerprint(&self) -> String {
        use sha2::Digest as _;
        let mut rows: Vec<String> = self
            .creds
            .iter()
            .map(|c| {
                let row = format!(
                    "{}\t{}\t{}\t{}",
                    c.identity.name,
                    c.identity.role.as_str(),
                    hex::encode(c.sha256),
                    c.identity
                        .expires_at
                        .map(|t| t.unix_timestamp().to_string())
                        .unwrap_or_default()
                );
                // The scope only when there is one (tenancy on), so that a set with tenancy off
                // keeps the digest it had before scopes existed.
                match c.identity.scope.shown() {
                    None => row,
                    Some((platform, tenant)) => {
                        format!("{row}\t{platform}\t{}", tenant.unwrap_or_default())
                    }
                }
            })
            .collect();
        rows.sort();
        hex::encode(sha2::Sha256::digest(rows.join("\n").as_bytes()))
    }

    /// These credentials with `[[admin.operators]]` replaced by `ops`, checked as at startup
    /// ([`check_operators`], against the `[admin] token` kept from `self`). `[admin] token` is
    /// kept as it is.
    ///
    /// # Errors
    ///
    /// As [`check_operators`].
    pub fn with_operators(&self, ops: &[AdminOperator]) -> anyhow::Result<Self> {
        let legacy = self.legacy_sha256();
        check_operators(ops, legacy, self.tenancy)?;
        let mut creds: Vec<Credential> = self
            .creds
            .iter()
            .filter(|c| c.identity.name == LEGACY_OPERATOR)
            .cloned()
            .collect();
        Self::push_operators(&mut creds, ops, self.tenancy)?;
        Ok(Self {
            creds,
            tenancy: self.tenancy,
        })
    }

    /// No credential is configured: the admin API answers 403 `admin_disabled`.
    pub fn is_empty(&self) -> bool {
        self.creds.is_empty()
    }

    /// Is there a credential with role `admin` that has not expired at `now`: `[admin] token`
    /// or an operator? An operators reload that would leave none is refused, so that a typo
    /// cannot lock everyone out of the admin routes until a restart.
    pub fn has_live_admin(&self, now: OffsetDateTime) -> bool {
        self.creds.iter().any(|c| {
            c.identity.role == AdminRole::Admin && c.identity.expires_at.is_none_or(|t| now < t)
        })
    }

    /// The operators whose `expires_at` is at or before `now`, with it: their tokens are
    /// refused with `admin_credential_expired`. Logged as warnings at startup and on a reload.
    pub fn expired(&self, now: OffsetDateTime) -> Vec<(&str, OffsetDateTime)> {
        self.creds
            .iter()
            .filter_map(|c| {
                c.identity
                    .expires_at
                    .filter(|t| *t <= now)
                    .map(|t| (c.identity.name.as_str(), t))
            })
            .collect()
    }

    /// Log a warning for each operator [`expired`](Self::expired) at `now`, naming it. `when`
    /// says where the list was read (`at startup`, `by the reload`).
    pub fn warn_expired(&self, now: OffsetDateTime, when: &str) {
        for (name, at) in self.expired(now) {
            let at = at.format(&Rfc3339).unwrap_or_else(|_| at.to_string());
            tracing::warn!(
                operator = %name,
                expires_at = %at,
                "[[admin.operators]] `{name}` expired at {at} and its token is refused; the \
                 entry was accepted {when}: remove it from the config file"
            );
        }
    }

    /// What changed from `self` to `new`, by operator name; `[admin] token` is left out.
    pub fn changes_to(&self, new: &Self) -> OperatorChanges {
        let ops = |s: &Self| -> Vec<Credential> {
            s.creds
                .iter()
                .filter(|c| c.identity.name != LEGACY_OPERATOR)
                .cloned()
                .collect()
        };
        let (old, new) = (ops(self), ops(new));
        let mut out = OperatorChanges::default();
        for n in &new {
            match old.iter().find(|o| o.identity.name == n.identity.name) {
                None => out.added.push(n.identity.name.clone()),
                Some(o) => {
                    if o.identity.role != n.identity.role
                        || o.identity.scope != n.identity.scope
                        || o.identity.expires_at != n.identity.expires_at
                        || !ct_eq32(&o.sha256, &n.sha256)
                    {
                        out.changed.push(n.identity.name.clone());
                    }
                }
            }
        }
        for o in &old {
            if !new.iter().any(|n| n.identity.name == o.identity.name) {
                out.removed.push(o.identity.name.clone());
            }
        }
        out.added.sort();
        out.removed.sort();
        out.changed.sort();
        out
    }

    /// Whether `new` only takes away from `self`: every credential of `new` is one of `self`
    /// (the same name and the same `token_sha256`) with the same role or a lower one, and an
    /// `expires_at` no later (a credential that expires is never made one that does not), and
    /// `[admin] token` is the same. Removing operators, demoting them and bringing their expiry
    /// forward pass; anything else (a new operator, a new token, a higher role, a later or
    /// dropped expiry) does not. Such a reload is a defensive action (ADR-0035): it is applied
    /// even when its audit record must use the checkpoint slack.
    pub fn only_narrows(&self, new: &Self) -> bool {
        let legacy = |s: &Self| {
            s.creds
                .iter()
                .find(|c| c.identity.name == LEGACY_OPERATOR)
                .map(|c| (c.sha256, c.identity.role, c.identity.expires_at))
        };
        if legacy(self) != legacy(new) {
            return false;
        }
        new.creds
            .iter()
            .filter(|n| n.identity.name != LEGACY_OPERATOR)
            .all(|n| {
                self.creds.iter().any(|o| {
                    o.identity.name == n.identity.name
                        && ct_eq32(&o.sha256, &n.sha256)
                        && n.identity.role <= o.identity.role
                        && n.identity.scope == o.identity.scope
                        && match (o.identity.expires_at, n.identity.expires_at) {
                            (_, None) => o.identity.expires_at.is_none(),
                            (None, Some(_)) => true,
                            (Some(was), Some(now)) => now <= was,
                        }
                })
            })
    }

    /// The identity whose token is `token`, if it has not expired at `now`.
    ///
    /// The token is hashed once, and the digest is compared with every credential in constant
    /// time; the loop never stops early, so the time taken does not tell which credential
    /// matched or whether one did. Only then is the matched credential's `expires_at`
    /// compared with `now`. The startup and reload checks refuse two credentials with one
    /// digest, so at most one matches.
    ///
    /// # Errors
    ///
    /// [`AuthFailure::Unknown`] when the token matches no credential, and
    /// [`AuthFailure::Expired`] when it matches one whose `expires_at` is at or before `now`.
    pub fn authenticate(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<AdminIdentity, AuthFailure> {
        authenticate_among(&[self], token, now)
    }

    /// Whether `tenancy` was on when the set was built.
    pub fn tenancy(&self) -> bool {
        self.tenancy
    }
}

/// Compare `presented` with every credential of `sets` in constant time, without stopping at
/// a match: the number of matches, and the match when there is exactly one.
fn matches_in<'a>(
    sets: &[&'a AdminCredentials],
    presented: &[u8; 32],
) -> (usize, Option<&'a Credential>) {
    // 1 + the index of the match across all sets, 0 for none, and the number of matches,
    // selected without a branch on the result.
    let mut found = 0usize;
    let mut hits = 0usize;
    let mut i = 0usize;
    for set in sets {
        for c in &set.creds {
            let hit = usize::from(ct_eq32(presented, &c.sha256));
            found |= hit.wrapping_neg() & (i + 1);
            hits += hit;
            i += 1;
        }
    }
    let one = if hits == 1 {
        found
            .checked_sub(1)
            .and_then(|i| sets.iter().flat_map(|s| s.creds.iter()).nth(i))
    } else {
        None
    };
    (hits, one)
}

/// The identity of the credential `c` matched, or why it does not authenticate.
fn identity_of(c: Option<&Credential>, now: OffsetDateTime) -> Result<AdminIdentity, AuthFailure> {
    let c = c.ok_or(AuthFailure::Unknown)?;
    let mut identity = c.identity.clone();
    identity.credential = Some(CredentialId(c.sha256));
    match identity.expires_at {
        Some(at) if at <= now => Err(AuthFailure::Expired {
            name: identity.name,
        }),
        _ => Ok(identity),
    }
}

/// [`AdminCredentials::authenticate`] over several sets at once. The token is hashed once and
/// compared with every credential of every set in constant time, without stopping at a match.
/// A token that matches more than one credential matches none: it is
/// [`AuthFailure::Unknown`], never one of them picked by order.
///
/// # Errors
///
/// As [`AdminCredentials::authenticate`].
pub fn authenticate_among(
    sets: &[&AdminCredentials],
    token: &str,
    now: OffsetDateTime,
) -> Result<AdminIdentity, AuthFailure> {
    let (_, one) = matches_in(sets, &token_sha256(token));
    identity_of(one, now)
}

/// The admin credentials of one request (ADR-0039 section 4): the platform config's set and,
/// on a `/t/{tenant}/admin/` route, the `[[operators]]` of that one tenant, each as it was
/// when the request arrived (`AppState::admin_credentials_now`). A tenant's operator is never
/// tried on another tenant's path, on an unprefixed route or on the console.
#[derive(Debug, Clone)]
pub struct CredentialsNow {
    /// `[admin] token` and `[[admin.operators]]`.
    pub platform: Arc<AdminCredentials>,
    /// The `[[operators]]` of the tenant the request's path names, when it is enabled (none
    /// on an unprefixed route, on the default tenant's path and with tenancy off).
    pub tenant: Option<Arc<AdminCredentials>>,
    /// The identity provider's tokens (`[[admin_ui.scim.tokens]]`), when `tenant` is set and
    /// `[admin_ui.scim]` is on. None of them, expired or not, is an operator of the tenant here.
    pub provider: Option<Arc<crate::console_scim::ScimTokens>>,
}

impl CredentialsNow {
    /// No credential at all: the admin API answers 403 `admin_disabled`.
    pub fn is_empty(&self) -> bool {
        self.platform.is_empty() && self.tenant.as_ref().is_none_or(|t| t.is_empty())
    }

    /// The credential `token` is, among the platform's and the routed tenant's (ADR-0039
    /// section 4). The token is compared with every credential of both sets in constant time.
    /// Exactly one match authenticates; a token that matches both a platform credential and
    /// the tenant's operator (which the loads and reloads refuse in both directions)
    /// authenticates nobody, and so does one that is both the tenant's operator and the
    /// identity provider's, whether either has expired or not.
    ///
    /// # Errors
    ///
    /// As [`authenticate_among`].
    pub fn authenticate(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<AdminIdentity, AuthFailure> {
        if self.providers_operator(token).is_some() {
            return Err(AuthFailure::Unknown);
        }
        match &self.tenant {
            Some(tenant) => authenticate_among(&[&self.platform, tenant], token, now),
            None => authenticate_among(&[&self.platform], token, now),
        }
    }

    /// The name of the routed tenant's operator that `token` belongs to, when `token` is one of
    /// the identity provider's too, whether either of them has expired or not (ADR-0045). The
    /// loads and reloads refuse such a tenant, but a refused tenant keeps the operators it had,
    /// also after a takeover that brought the provider's tokens with it. The provider's own
    /// listener does not ask this: it goes on taking the token.
    pub(crate) fn providers_operator(&self, token: &str) -> Option<&str> {
        let (tenant, provider) = (self.tenant.as_ref()?, self.provider.as_ref()?);
        let presented = token_sha256(token);
        let (_, operator) = matches_in(&[tenant], &presented);
        let providers = provider.holds(&presented);
        operator
            .filter(|_| providers)
            .map(|c| c.identity.name.as_str())
    }

    /// Whether `token` is an operator of the routed tenant whose credential has expired.
    pub fn is_tenants_expired(&self, token: &str, now: OffsetDateTime) -> bool {
        self.tenant.as_ref().is_some_and(|t| {
            matches!(
                authenticate_among(&[t], token, now),
                Err(AuthFailure::Expired { .. })
            )
        })
    }
}

/// The admin credentials in force, swapped whole by `POST /admin/operators/reload`, the way
/// [`crate::authz::SharedPolicy`] holds the policy engine. A request takes one
/// [`snapshot`](Self::snapshot) in [`crate::routes::admin::require_admin`] and authenticates
/// against it; a reload builds the new set with no lock held and swaps it in (`swap`).
/// The lock is held only to copy or replace the pointer, so a request that was admitted before
/// a swap completes, and none sees half of two sets.
///
/// The set is in an [`InForce`](crate::in_force::InForce) cell: only a change checked by the
/// node's term may swap it.
#[derive(Debug, Default)]
pub struct SharedAdminCredentials {
    current: crate::in_force::InForce<AdminCredentials>,
}

impl SharedAdminCredentials {
    /// Put `creds` in force.
    pub fn new(creds: AdminCredentials) -> Self {
        Self {
            current: crate::in_force::InForce::new(Arc::new(creds)),
        }
    }

    /// The credentials in force now. They stay usable, unchanged, after a later swap.
    pub fn snapshot(&self) -> Arc<AdminCredentials> {
        self.current.snapshot()
    }

    /// Put `creds` in force and return the set they replace.
    pub(crate) fn swap(
        &self,
        creds: Arc<AdminCredentials>,
        changing: &crate::in_force::Changing<'_>,
    ) -> Arc<AdminCredentials> {
        self.current.replace(changing, creds)
    }
}

/// Constant-time equality of two digests.
pub(crate) fn ct_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The least role each admin route needs, and what it acts on ([`ScopeKind`]), by method and
/// route template (the path as registered with axum, `{param}` included). The one place this
/// is decided: a route that is not listed here needs [`AdminRole::Admin`] in the platform's
/// scope ([`required_role`], [`route_scope`]), and a test checks that every admin route the
/// server mounts is listed, with a scope kind that fits where it is mounted.
///
/// - viewer: reads, including `GET /admin/audit/checkpoint` (it signs a checkpoint of the
///   head when it has none, which records no new fact) and the `POST /admin/policies/evaluate`
///   dry run (writes nothing);
/// - operator: revoking leases (by id or by selector, the `?preview=true` dry run included),
///   deleting a user's connections to the tools (which takes access away, as a revocation does)
///   and deciding approvals;
/// - admin: everything else (policy reload, operators reload, agents reload, keys reload,
///   budget refunds, the dev root mint, the audit retention routes: the prune plan, the
///   prune and the anchors, `GET /admin/cluster`, which a standby serves with the
///   operators it loaded, so it asks for the highest role, the tenant registry's platform
///   routes `GET /admin/tenants`, `POST /admin/tenants/reload`,
///   `POST /admin/tenants/{tenant}/access`, `POST /admin/tenants/{tenant}/retire` and
///   `POST /admin/guard/reload`, mounted only with
///   tenancy on, and `POST /admin/console/sessions/revoke`, which ends every console session
///   of an account, a platform route of ADR-0039).
///
/// The scope kinds (ADR-0039 section 4): the platform's routes are the tenant registry's, the
/// guard reload, TLS reload, the cluster view, console session revocation and the reload of
/// `[[admin.operators]]` (the platform config's operators); `GET /admin/whoami` names its
/// caller ([`ScopeKind::Caller`]); every other route acts on the tenant of its path. The
/// default chain's keys reload and prune are the default tenant's (D4 and D5 of the tenancy
/// design): with tenancy on the store is enabled for it, and the platform's records are in the
/// platform chain, not in the default chain. With tenancy off the kinds change nothing.
pub const ROUTE_ROLES: &[(&str, &str, AdminRole, ScopeKind)] = &[
    ("GET", "/admin/whoami", AdminRole::Viewer, ScopeKind::Caller),
    // Mounted under a tenant's prefix only (`GET /t/{tenant}/admin/readyz`).
    ("GET", "/admin/readyz", AdminRole::Viewer, ScopeKind::Tenant),
    (
        "GET",
        "/admin/leases/{lease_id}",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/leases/{lease_id}/tree",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    ("GET", "/admin/audit", AdminRole::Viewer, ScopeKind::Tenant),
    (
        "GET",
        "/admin/audit/verify",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/entries/{seq}",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/records/{id}",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/checkpoints",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/checkpoint",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/export",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/export/sinks",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/encryption/keys",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/encryption/rewrap",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/policies",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/policies/check",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/policies/evaluate",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/approvals",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/approvals/{id}",
        AdminRole::Viewer,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/leases/{lease_id}/revoke",
        AdminRole::Operator,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/leases/revoke",
        AdminRole::Operator,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/approvals/{id}",
        AdminRole::Operator,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/budgets/refund",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/connections/delete",
        AdminRole::Operator,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/policies/reload",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/operators/reload",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/agents/reload",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/keys/reload",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/tls/reload",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/cluster",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/tenants",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/tenants/reload",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/tenants/{tenant}/access",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/tenants/{tenant}/retire",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/guard/reload",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/console/sessions/revoke",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/console/accounts",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/console/groups",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    // The platform chain's audit reads and its key's reload (the tenancy design, section
    // 3.8): mounted with tenancy on only, never under a tenant's prefix.
    (
        "GET",
        "/admin/platform/audit",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/verify",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/entries/{seq}",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/records/{id}",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/checkpoints",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/checkpoint",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/export",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "GET",
        "/admin/platform/audit/keys",
        AdminRole::Viewer,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/platform/keys/reload",
        AdminRole::Admin,
        ScopeKind::Platform,
    ),
    (
        "POST",
        "/admin/root-token",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/prune/plan",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "POST",
        "/admin/audit/prune",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
    (
        "GET",
        "/admin/audit/anchors",
        AdminRole::Admin,
        ScopeKind::Tenant,
    ),
];

/// The entry of [`ROUTE_ROLES`] for a request's method and route template. `HEAD` is looked up
/// as `GET`, as axum serves it.
fn route_entry(method: &Method, route: Option<&str>) -> Option<(AdminRole, ScopeKind)> {
    let method = if method == Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    route.and_then(|route| {
        ROUTE_ROLES
            .iter()
            .find(|(m, p, _, _)| *m == method && *p == route)
            .map(|(_, _, role, kind)| (*role, *kind))
    })
}

/// The least role a request needs: its entry in [`ROUTE_ROLES`], or [`AdminRole::Admin`] when
/// there is none or the route template is unknown (fail closed). `HEAD` is looked up as `GET`,
/// as axum serves it.
pub fn required_role(method: &Method, route: Option<&str>) -> AdminRole {
    route_entry(method, route).map_or(AdminRole::Admin, |(role, _)| role)
}

/// What a request's route acts on: its entry in [`ROUTE_ROLES`], or [`ScopeKind::Platform`]
/// when there is none or the route template is unknown (fail closed: such a route needs the
/// highest role in the platform's scope, ADR-0039 section 4).
pub fn route_scope(method: &Method, route: Option<&str>) -> ScopeKind {
    route_entry(method, route).map_or(ScopeKind::Platform, |(_, kind)| kind)
}

/// Whether a credential reaches a route (ADR-0039 section 4), before its role is checked.
///
/// - Tenancy off (`tenancy` false): always, as ADR-0016.
/// - A route under a tenant's prefix (`path_tenant` is that tenant, `prefixed` true): a
///   [`ScopeKind::Platform`] route is never served there; any other needs a scope that
///   covers that tenant.
/// - A [`ScopeKind::Tenant`] route without a prefix acts on the default tenant: the scope must
///   cover it.
/// - A [`ScopeKind::Platform`] route: the platform's scope (`[admin] token` or
///   `scope = "platform"`).
/// - [`ScopeKind::Caller`] without a prefix: every credential with a scope.
///
/// A scope covers a tenant when it is that tenant's, when it is `[admin] token`'s and the
/// tenant is the default, or when it is the platform's, the credential's role is `admin` and
/// `granted(subject, tenant)` says a grant of `POST /admin/tenants/{tenant}/access` is live
/// for it. [`AdminScope::Unscoped`] with tenancy on reaches nothing.
pub fn reaches(
    identity: &AdminIdentity,
    kind: ScopeKind,
    path_tenant: &TenantId,
    prefixed: bool,
    tenancy: bool,
    granted: impl Fn(&AdminIdentity, &TenantId) -> bool,
) -> bool {
    if !tenancy {
        return true;
    }
    let covers_tenant = |t: &TenantId| match &identity.scope {
        AdminScope::Unscoped => false,
        AdminScope::Tenant(own) => own == t,
        AdminScope::PlatformAndDefault if t.is_default() => true,
        AdminScope::PlatformAndDefault | AdminScope::Platform => {
            identity.role == AdminRole::Admin && granted(identity, t)
        }
    };
    let covers_platform = matches!(
        identity.scope,
        AdminScope::Platform | AdminScope::PlatformAndDefault
    );
    match (kind, prefixed) {
        (ScopeKind::Platform, true) => false,
        (ScopeKind::Platform, false) => covers_platform,
        (ScopeKind::Tenant | ScopeKind::Caller, true) | (ScopeKind::Tenant, false) => {
            covers_tenant(path_tenant)
        }
        (ScopeKind::Caller, false) => !matches!(identity.scope, AdminScope::Unscoped),
    }
}

/// The most `[[operators]]` entries one `tenant.toml` may hold: every admin request compares
/// its token with every tenant's operators, so each tenant's share of that work is bounded.
pub const MAX_TENANT_OPERATORS: usize = 32;

/// How long a grant of `POST /admin/tenants/{tenant}/access` lasts (ADR-0039 section 1: at
/// most one hour).
pub const ACCESS_LIFETIME: time::Duration = time::Duration::hours(1);

/// One grant's key: the credential it was made to, that credential's subject, the tenant.
type GrantKey = (CredentialId, String, String);

/// The live grants of `POST /admin/tenants/{tenant}/access`: which platform admin may act as
/// the admin of which tenant, until when (ADR-0039 sections 1 and 4). A grant is held by the
/// credential it was made to and that credential's subject together, so neither a new token
/// given the same name nor another platform admin holds it. Kept in the memory of the node
/// that granted it, which is the leader, and in the term it was granted in: a restart ends
/// every grant, a takeover ends them all ([`AccessGrants::clear`]), a grant is not live in any
/// other (term, epoch) than its own, and a node that did not grant it knows none (fail
/// closed). A
/// tenant's grants end when the tenant is disabled, removed or loaded with new files, and a
/// credential's when an operators reload removes it or changes its role or token.
#[derive(Debug, Default)]
pub struct AccessGrants {
    held: std::sync::Mutex<Held>,
}

/// What [`AccessGrants`] holds under its lock.
#[derive(Debug, Default)]
struct Held {
    grants: std::collections::HashMap<GrantKey, Grant>,
    /// For each tenant, how many times its grants were ended ([`AccessGrants::forget_tenant`])
    /// since this node started: an access checked before such an end grants nothing after it
    /// ([`AccessGrants::grant_unless_ended`]).
    ended: std::collections::HashMap<String, u64>,
}

/// One grant: when it ends, and the (term, epoch) it was made in
/// ([`crate::cluster::Leadership::serving`]).
#[derive(Debug, Clone, Copy)]
struct Grant {
    until: OffsetDateTime,
    term: Option<(u64, u64)>,
}

impl AccessGrants {
    fn key(who: &AdminIdentity, tenant: &str) -> Option<GrantKey> {
        who.credential
            .map(|c| (c, who.subject(), tenant.to_owned()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many times `tenant`'s grants were ended so far: the mark an access takes when it
    /// checks the tenant, for [`grant_unless_ended`](Self::grant_unless_ended).
    pub fn ended_for(&self, tenant: &str) -> u64 {
        self.lock().ended.get(tenant).copied().unwrap_or(0)
    }

    /// [`grant`](Self::grant), unless `tenant`'s grants were ended since `mark`
    /// ([`ended_for`](Self::ended_for)): then `None`, and nothing is granted. A tenants reload
    /// that loads the tenant with other files, disables or removes it ends them; a reload of
    /// the tenant's policies does not.
    pub fn grant_unless_ended(
        &self,
        who: &AdminIdentity,
        tenant: &TenantId,
        mark: u64,
        until: OffsetDateTime,
        now: OffsetDateTime,
        term: Option<(u64, u64)>,
    ) -> Option<bool> {
        let Some(key) = Self::key(who, tenant.as_str()) else {
            return Some(false);
        };
        let mut h = self.lock();
        if h.ended.get(tenant.as_str()).copied().unwrap_or(0) != mark {
            return None;
        }
        h.grants
            .retain(|_, held| now < held.until && held.term == term);
        h.grants.insert(key, Grant { until, term });
        Some(true)
    }

    /// Let `who` act as `tenant`'s admin until `until`, in the (term, epoch) `term` only,
    /// replacing an earlier grant of the same credential, subject and tenant. Grants that have
    /// ended by `now`, or were made in another term, are dropped first. `false`, and nothing
    /// granted, for an identity that did not authenticate with a credential.
    pub fn grant(
        &self,
        who: &AdminIdentity,
        tenant: &TenantId,
        until: OffsetDateTime,
        now: OffsetDateTime,
        term: Option<(u64, u64)>,
    ) -> bool {
        let Some(key) = Self::key(who, tenant.as_str()) else {
            return false;
        };
        let mut h = self.lock();
        h.grants
            .retain(|_, held| now < held.until && held.term == term);
        h.grants.insert(key, Grant { until, term });
        true
    }

    /// Whether `who` holds a grant for `tenant` that is live at `now` in the (term, epoch)
    /// `term`. `None` for `term` (the node serves no term) matches no grant made in one.
    pub fn live(
        &self,
        who: &AdminIdentity,
        tenant: &TenantId,
        now: OffsetDateTime,
        term: Option<(u64, u64)>,
    ) -> bool {
        let Some(key) = Self::key(who, tenant.as_str()) else {
            return false;
        };
        self.lock()
            .grants
            .get(&key)
            .is_some_and(|held| now < held.until && held.term.is_some() && held.term == term)
    }

    /// The tenants `who` holds a grant for that is live at `now` in the (term, epoch) `term`,
    /// by name, each with its end: what `GET /admin/whoami` shows.
    pub fn held_by(
        &self,
        who: &AdminIdentity,
        now: OffsetDateTime,
        term: Option<(u64, u64)>,
    ) -> Vec<(String, OffsetDateTime)> {
        let Some(credential) = who.credential else {
            return Vec::new();
        };
        let subject = who.subject();
        let mut out: Vec<(String, OffsetDateTime)> = self
            .lock()
            .grants
            .iter()
            .filter(|((c, s, _), held)| {
                *c == credential
                    && *s == subject
                    && now < held.until
                    && held.term.is_some()
                    && held.term == term
            })
            .map(|((_, _, t), held)| (t.clone(), held.until))
            .collect();
        out.sort();
        out
    }

    /// End every grant for the tenant named `tenant`.
    pub fn forget_tenant(&self, tenant: &str) {
        let mut h = self.lock();
        h.grants.retain(|(_, _, t), _| t != tenant);
        *h.ended.entry(tenant.to_owned()).or_default() += 1;
    }

    /// Keep only the grants whose credential and subject `keep` accepts.
    pub fn retain(&self, keep: impl Fn(&CredentialId, &str) -> bool) {
        self.lock()
            .grants
            .retain(|(c, subject, _), _| keep(c, subject));
    }

    /// End every grant.
    pub fn clear(&self) {
        self.lock().grants.clear();
    }

    /// How many grants are held, ended ones included until the next grant drops them.
    pub fn len(&self) -> usize {
        self.lock().grants.len()
    }

    /// No grant is held.
    pub fn is_empty(&self) -> bool {
        self.lock().grants.is_empty()
    }
}

/// The routers merged into a scanned one from code the scans do not read, each with why it
/// mounts no admin route: [`mounted_routes`] refuses any other merge it cannot follow.
#[cfg(test)]
const MERGED_FROM_ELSEWHERE: &[(&str, &str)] = &[(
    "attenuo_proxy::router_with_clock",
    "the MCP proxy's own routes, under /mcp/: no admin route",
)];

/// The text up to the parenthesis that closes the one already open (the whole of `s` when
/// none does).
#[cfg(test)]
fn until_close(s: &str) -> &str {
    let mut depth = 1usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &s[..i];
                }
            }
            _ => {}
        }
    }
    s
}

/// Whether the router `arg` of a merge in `src` is one the scan reads: built in place
/// (`Router::new()`), a call of a function defined in `sources`, a router of
/// [`MERGED_FROM_ELSEWHERE`], or a local variable whose `let` is one of those.
#[cfg(test)]
fn merge_is_followed(arg: &str, src: &str, sources: &[&str]) -> bool {
    let arg = arg.trim();
    if arg.starts_with("Router::new()") {
        return true;
    }
    if let Some(open) = arg.find('(') {
        let callee = arg[..open].trim();
        if MERGED_FROM_ELSEWHERE
            .iter()
            .any(|(name, _)| *name == callee)
        {
            return true;
        }
        let name = callee.rsplit("::").next().unwrap_or(callee);
        let def = format!("fn {name}(");
        return sources.iter().any(|s| s.contains(&def));
    }
    if !arg.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return false;
    }
    for let_ in [format!("let {arg} = "), format!("let mut {arg} = ")] {
        if let Some(at) = src.find(&let_) {
            let rhs = src[at + let_.len()..].trim_start();
            let end = rhs.find([';', '\n']).unwrap_or(rhs.len());
            return merge_is_followed(&rhs[..end], src, sources);
        }
    }
    false
}

/// The template prefix of the admin routes of a tenant other than the default (ADR-0039
/// section 4): the tenant's admin routes are the default tenant's under it.
pub const TENANT_ADMIN_PREFIX: &str = "/t/{tenant}/admin/";

/// Every route call with a literal `/admin/...` or `/t/{tenant}/admin/...` path in `sources`
/// (the text of Rust files), as (method, path) pairs; with `with_ui`, the console's own
/// `/admin/ui...` routes too. The route
/// scans of the tests read the routes this way, so a route mounted anywhere is seen. What the
/// scan cannot read makes it panic rather than miss a route: a route whose path is not a
/// string literal (but `UI_PREFIX`, the console page's `GET`), a route service, a nested
/// router, and a merge of a router that is not built in `sources` ([`merge_is_followed`]).
#[cfg(test)]
pub(crate) fn mounted_routes(sources: &[&str], with_ui: bool) -> Vec<(String, String)> {
    // Spelled in parts, so that the route scans that read this file do not take this function
    // for a route.
    let call = concat!(".", "route(");
    let refused = [
        concat!(".", "route_service("),
        concat!(".", "nest("),
        concat!(".", "nest_service("),
    ];
    let merge = concat!(".", "merge(");
    let mut out = Vec::new();
    for src in sources {
        for r in refused {
            assert!(
                !src.contains(r),
                "`{r}` is used in a scanned file; the route scan cannot read what it mounts"
            );
        }
        let mut rest: &str = src;
        while let Some(at) = rest.find(merge) {
            rest = &rest[at + merge.len()..];
            let arg = until_close(rest);
            assert!(
                merge_is_followed(arg, src, sources),
                "a router merged from code the route scan does not read: `{}`; scan its file, \
                 or add it to MERGED_FROM_ELSEWHERE with the reason it mounts no admin route",
                arg.trim()
            );
        }
        let mut rest: &str = src;
        while let Some(at) = rest.find(call) {
            rest = &rest[at + call.len()..];
            let trimmed = rest.trim_start();
            let (path, body) = if let Some(after) = trimmed.strip_prefix("UI_PREFIX") {
                (crate::admin_ui::UI_PREFIX, after)
            } else {
                let Some(after_quote) = trimmed.strip_prefix('"') else {
                    panic!(
                        "a route whose path is not a string literal: `{call}{}`; the route \
                         scan reads literals only",
                        trimmed.chars().take(40).collect::<String>()
                    );
                };
                let end = after_quote
                    .find('"')
                    .expect("a route path literal is closed");
                (&after_quote[..end], &after_quote[end + 1..])
            };
            let admin = path.starts_with("/admin/") || path.starts_with(TENANT_ADMIN_PREFIX);
            if !admin || (!with_ui && path.starts_with("/admin/ui")) {
                continue;
            }
            // The method router: up to the parenthesis that closes the route call.
            let router = until_close(body);
            let mut methods = 0;
            for (token, method) in [
                ("get(", "GET"),
                ("post(", "POST"),
                ("put(", "PUT"),
                ("patch(", "PATCH"),
                ("delete(", "DELETE"),
            ] {
                let mut from = 0;
                while let Some(i) = router[from..].find(token) {
                    let pos = from + i;
                    let before = router[..pos].chars().next_back();
                    if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        out.push((method.to_string(), path.to_string()));
                        methods += 1;
                    }
                    from = pos + token.len();
                }
            }
            assert!(methods > 0, "no method found for the route {path}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AdminOperator, AdminSection};

    fn op(name: &str, token: &str, role: AdminRole) -> AdminOperator {
        AdminOperator {
            name: name.into(),
            token_sha256: token_sha256_hex(token),
            role,
            expires_at: None,
            scope: None,
            tenant: None,
        }
    }

    #[test]
    fn every_credential_authenticates_as_itself() {
        let admin = AdminSection {
            token: Some("legacy-token".into()),
            operators: vec![
                op("alice", "alice-token", AdminRole::Viewer),
                op("bob", "bob-token", AdminRole::Operator),
            ],
            ..AdminSection::default()
        };
        let creds = AdminCredentials::from_config(&admin).unwrap();
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            creds.authenticate("legacy-token", now).map(no_credential),
            Ok(AdminIdentity::legacy())
        );
        let alice = creds.authenticate("alice-token", now).unwrap();
        assert_eq!(
            (alice.name.as_str(), alice.role),
            ("alice", AdminRole::Viewer)
        );
        let bob = creds.authenticate("bob-token", now).unwrap();
        assert_eq!((bob.name.as_str(), bob.role), ("bob", AdminRole::Operator));
        for wrong in ["", "alice", "alice-token ", "Legacy-token"] {
            assert_eq!(
                creds.authenticate(wrong, now),
                Err(AuthFailure::Unknown),
                "{wrong:?}"
            );
        }
        assert_eq!(
            AdminCredentials::default().authenticate("x", now),
            Err(AuthFailure::Unknown)
        );
        // Debug shows names and roles, never a digest.
        let shown = format!("{creds:?}");
        assert!(shown.contains("alice") && !shown.contains(&token_sha256_hex("alice-token")));
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &Rfc3339).unwrap()
    }

    fn expiring(name: &str, token: &str, role: AdminRole, expires_at: &str) -> AdminOperator {
        AdminOperator {
            expires_at: Some(at(expires_at)),
            ..op(name, token, role)
        }
    }

    /// `expires_at` is compared with the `now` passed in: valid before it, refused from it on,
    /// with the operator named in the failure. Other credentials are unaffected.
    #[test]
    fn an_operator_authenticates_until_its_expiry() {
        let admin = AdminSection {
            token: Some("legacy-token".into()),
            operators: vec![
                expiring(
                    "alice",
                    "alice-token",
                    AdminRole::Operator,
                    "2026-11-13T12:00:00Z",
                ),
                op("bob", "bob-token", AdminRole::Viewer),
            ],
            ..AdminSection::default()
        };
        let creds = AdminCredentials::from_config(&admin).unwrap();
        let before = at("2026-11-13T11:59:59Z");
        let alice = creds.authenticate("alice-token", before).unwrap();
        assert_eq!(alice.expires_at, Some(at("2026-11-13T12:00:00Z")));
        for when in [
            "2026-11-13T12:00:00Z",
            "2026-11-13T12:00:01Z",
            "2030-01-01T00:00:00Z",
        ] {
            assert_eq!(
                creds.authenticate("alice-token", at(when)),
                Err(AuthFailure::Expired {
                    name: "alice".into()
                }),
                "{when}"
            );
            // The others still authenticate, and a wrong token is still unknown.
            assert!(creds.authenticate("bob-token", at(when)).is_ok());
            assert!(creds.authenticate("legacy-token", at(when)).is_ok());
            assert_eq!(
                creds.authenticate("alice-token-x", at(when)),
                Err(AuthFailure::Unknown)
            );
        }
        assert_eq!(
            creds.expired(at("2026-11-13T12:00:00Z")),
            vec![("alice", at("2026-11-13T12:00:00Z"))]
        );
        assert!(creds.expired(before).is_empty());
    }

    #[test]
    fn expires_at_parses_as_a_string_or_a_toml_datetime_with_an_offset() {
        let digest = token_sha256_hex("t");
        let parse = |expires: &str| {
            operators_from_toml(&format!(
                "[server]\nlisten = \"127.0.0.1:0\"\n[admin]\ntoken = \"x\"\n\
                 [[admin.operators]]\nname = \"alice\"\ntoken_sha256 = \"{digest}\"\n\
                 role = \"viewer\"\nexpires_at = {expires}\n"
            ))
        };
        let want = at("2026-11-13T10:00:00Z");
        for ok in [
            "\"2026-11-13T10:00:00Z\"",
            "\"2026-11-13T12:00:00+02:00\"",
            "2026-11-13T10:00:00Z",
            "2026-11-13 12:00:00+02:00",
        ] {
            let ops = parse(ok).unwrap();
            assert_eq!(ops[0].expires_at, Some(want), "{ok}");
        }
        for bad in [
            "\"2026-11-13\"",
            "\"2026-11-13T10:00:00\"",
            "\"tomorrow\"",
            "2026-11-13T10:00:00",
            "2026-11-13",
            "1700000000",
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(err.contains("expires_at"), "{bad}: {err}");
        }
        // Without the key, no expiry.
        let ops = operators_from_toml(&format!(
            "[[admin.operators]]\nname = \"a\"\ntoken_sha256 = \"{digest}\"\nrole = \"admin\"\n"
        ))
        .unwrap();
        assert_eq!(ops[0].expires_at, None);
    }

    /// The reload reads `[[admin.operators]]` and nothing else; a file that is not TOML is
    /// refused without quoting its lines (one may be `[admin] token`).
    #[test]
    fn the_reload_reads_only_the_operators() {
        assert!(operators_from_toml("").unwrap().is_empty());
        assert!(operators_from_toml("[admin]\ntoken = \"x\"\n")
            .unwrap()
            .is_empty());
        // Other sections are not looked at, even ones the server would refuse.
        let ops = operators_from_toml(&format!(
            "[server]\nno_such_key = 1\n[[admin.operators]]\nname = \"a\"\n\
             token_sha256 = \"{}\"\nrole = \"admin\"\n",
            token_sha256_hex("t")
        ))
        .unwrap();
        assert_eq!(ops.len(), 1);
        let err = operators_from_toml("[admin]\ntoken = \"secret-admin-token\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 2"), "{err}");
        assert!(!err.contains("secret-admin-token"), "{err}");
        assert!(operators_from_toml("admin = 1\n").is_err());
        let err = operators_from_toml(
            "[[admin.operators]]\nname = \"a\"\ntoken_sha256 = \"x\"\nrole = \"hunter2-role\"\n",
        )
        .unwrap_err()
        .to_string();
        // The key and the expected values, never the value refused.
        assert!(
            err.contains("key `role` in [[admin.operators]]): unknown variant `…`, expected"),
            "{err}"
        );
        assert!(!err.contains("hunter2"), "{err}");
    }

    /// `only_narrows`: removing an operator, lowering a role and bringing an expiry forward
    /// only take away; a new operator, a new token, a higher role, a later expiry and a
    /// dropped expiry each widen.
    #[test]
    fn only_removing_lowering_or_shortening_narrows() {
        let tok: Vec<String> = (0..4).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let base = [
            op("alice", &tok[0], AdminRole::Operator),
            expiring("bob", &tok[1], AdminRole::Admin, "2027-01-01T00:00:00Z"),
            op("carol", &tok[2], AdminRole::Viewer),
        ];
        let old = AdminCredentials::from_config(&AdminSection {
            operators: base.to_vec(),
            ..AdminSection::default()
        })
        .unwrap();
        let narrows = |ops: &[AdminOperator]| old.only_narrows(&old.with_operators(ops).unwrap());
        let bob = |role, until: &str| expiring("bob", &tok[1], role, until);
        // Taking away.
        assert!(narrows(&base));
        assert!(narrows(&base[..2]));
        assert!(narrows(&[]));
        assert!(narrows(&[
            op("alice", &tok[0], AdminRole::Viewer),
            bob(AdminRole::Admin, "2026-12-01T00:00:00Z"),
        ]));
        assert!(narrows(&[expiring(
            "alice",
            &tok[0],
            AdminRole::Operator,
            "2026-12-01T00:00:00Z"
        )]));
        // Widening.
        assert!(!narrows(&[op("alice", &tok[0], AdminRole::Admin)]));
        assert!(!narrows(&[op("dave", &tok[3], AdminRole::Viewer)]));
        assert!(!narrows(&[op("alice", &tok[3], AdminRole::Operator)]));
        assert!(!narrows(&[bob(AdminRole::Admin, "2027-06-01T00:00:00Z")]));
        assert!(!narrows(&[op("bob", &tok[1], AdminRole::Admin)]));
        // A name that changes hands with the token is a new operator.
        assert!(!narrows(&[op("dave", &tok[2], AdminRole::Viewer)]));
        // `[admin] token` is never narrowed by an operators reload: a different one is not
        // the same set.
        let with_legacy = AdminCredentials::from_config(&AdminSection {
            token: Some(tok[3].clone()),
            operators: base.to_vec(),
            ..AdminSection::default()
        })
        .unwrap();
        assert!(!old.only_narrows(&with_legacy));
        assert!(!with_legacy.only_narrows(&old));
    }

    /// A reload keeps `[admin] token`, checks the new list as at startup against it, and
    /// reports what changed by name.
    #[test]
    fn with_operators_keeps_the_legacy_token_and_reports_changes() {
        let admin = AdminSection {
            token: Some("legacy-token".into()),
            operators: vec![
                op("alice", "alice-token", AdminRole::Viewer),
                op("bob", "bob-token", AdminRole::Operator),
                op("carol", "carol-token", AdminRole::Admin),
                op("dave", "dave-token", AdminRole::Viewer),
                op("erin", "erin-token", AdminRole::Viewer),
            ],
            ..AdminSection::default()
        };
        let old = AdminCredentials::from_config(&admin).unwrap();
        let now = at("2026-11-13T12:00:00Z");
        let new = old
            .with_operators(&[
                // unchanged
                op("alice", "alice-token", AdminRole::Viewer),
                // role changed
                op("bob", "bob-token", AdminRole::Viewer),
                // digest changed
                op("carol", "carol-token-2", AdminRole::Admin),
                // expiry added
                expiring(
                    "dave",
                    "dave-token",
                    AdminRole::Viewer,
                    "2027-01-01T00:00:00Z",
                ),
                // added; erin removed
                op("frank", "frank-token", AdminRole::Operator),
            ])
            .unwrap();
        assert_eq!(
            old.changes_to(&new),
            OperatorChanges {
                added: vec!["frank".into()],
                removed: vec!["erin".into()],
                changed: vec!["bob".into(), "carol".into(), "dave".into()],
            }
        );
        assert_eq!(
            new.authenticate("legacy-token", now).map(no_credential),
            Ok(AdminIdentity::legacy())
        );
        assert_eq!(
            new.authenticate("erin-token", now),
            Err(AuthFailure::Unknown)
        );
        assert_eq!(
            new.authenticate("carol-token", now),
            Err(AuthFailure::Unknown)
        );
        assert!(new.authenticate("carol-token-2", now).is_ok());
        assert_eq!(
            new.authenticate("bob-token", now).unwrap().role,
            AdminRole::Viewer
        );
        // Nothing changed: empty lists.
        assert_eq!(new.changes_to(&new), OperatorChanges::default());
        // The startup rules, against the token kept.
        let err = old
            .with_operators(&[op("x", "legacy-token", AdminRole::Viewer)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("[admin] token"), "{err}");
        let err = old
            .with_operators(&[
                op("x", "a", AdminRole::Viewer),
                op("x", "b", AdminRole::Viewer),
            ])
            .unwrap_err()
            .to_string();
        assert!(err.contains("used twice"), "{err}");
        assert!(old
            .with_operators(&[op("admin", "a", AdminRole::Viewer)])
            .is_err());
    }

    #[test]
    fn a_live_admin_is_the_legacy_token_or_an_unexpired_admin_operator() {
        let now = at("2026-11-13T12:00:00Z");
        let none = AdminCredentials::default();
        assert!(!none.has_live_admin(now));
        let legacy = AdminCredentials::from_config(&AdminSection {
            token: Some("legacy-token".into()),
            ..AdminSection::default()
        })
        .unwrap();
        assert!(legacy.has_live_admin(now));
        // Without the legacy token: only viewers, an expired admin, then a live one.
        let empty = AdminCredentials::default();
        let viewers = empty
            .with_operators(&[
                op("v", "v", AdminRole::Viewer),
                op("o", "o", AdminRole::Operator),
            ])
            .unwrap();
        assert!(!viewers.has_live_admin(now));
        let expired = empty
            .with_operators(&[expiring("a", "a", AdminRole::Admin, "2026-11-13T12:00:00Z")])
            .unwrap();
        assert!(!expired.has_live_admin(now));
        let live = empty
            .with_operators(&[expiring("a", "a", AdminRole::Admin, "2026-11-13T12:00:01Z")])
            .unwrap();
        assert!(live.has_live_admin(now));
    }

    /// A snapshot taken before a swap keeps the old set; the next one sees the new set.
    #[test]
    fn a_snapshot_outlives_a_swap() {
        let now = OffsetDateTime::now_utc();
        let shared = SharedAdminCredentials::new(
            AdminCredentials::default()
                .with_operators(&[op("a", "a-token", AdminRole::Admin)])
                .unwrap(),
        );
        let before = shared.snapshot();
        let old = shared.swap(
            Arc::new(
                AdminCredentials::default()
                    .with_operators(&[op("b", "b-token", AdminRole::Admin)])
                    .unwrap(),
            ),
            &crate::cluster::Changing::for_tests(),
        );
        assert!(before.authenticate("a-token", now).is_ok());
        assert!(old.authenticate("a-token", now).is_ok());
        assert_eq!(
            shared.snapshot().authenticate("a-token", now),
            Err(AuthFailure::Unknown)
        );
        assert!(shared.snapshot().authenticate("b-token", now).is_ok());
    }

    #[test]
    fn subjects_keep_the_legacy_form() {
        assert_eq!(AdminIdentity::legacy().subject(), "urn:attenuo:admin");
        let alice = AdminIdentity {
            name: "alice".into(),
            role: AdminRole::Viewer,
            scope: AdminScope::Unscoped,
            expires_at: None,
            sso: None,
            credential: None,
        };
        assert_eq!(alice.subject(), "urn:attenuo:admin:alice");
        assert!(crate::routes::is_reserved_subject(&alice.subject()));
    }

    /// The subject of a console session whose account is not known is no account's and no
    /// operator's, and is reserved as theirs are.
    #[test]
    fn an_unknown_console_account_has_a_subject_of_its_own() {
        let subject = AdminIdentity::unknown_sso().subject();
        assert_eq!(subject, "urn:attenuo:admin:oidc:unknown");
        assert!(crate::routes::is_reserved_subject(&subject));
        let digest = SsoOperator::digest("", "");
        assert!(digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn an_sso_subject_is_a_length_prefixed_digest_of_issuer_and_sub() {
        let sso = |issuer: &str, sub: &str| AdminIdentity {
            name: "Alice".into(),
            role: AdminRole::Viewer,
            scope: AdminScope::Unscoped,
            expires_at: None,
            sso: Some(Arc::new(SsoOperator {
                issuer: issuer.into(),
                sub: sub.into(),
                display: "Alice".into(),
            })),
            credential: None,
        };
        let a = sso("https://idp.example", "alice");
        // The exact bytes hashed: 8-byte big-endian length, then the text, for each.
        let mut input = Vec::new();
        for part in ["https://idp.example", "alice"] {
            input.extend_from_slice(&(part.len() as u64).to_be_bytes());
            input.extend_from_slice(part.as_bytes());
        }
        let want = &hex::encode(Sha256::digest(&input))[..32];
        assert_eq!(a.subject(), format!("urn:attenuo:admin:oidc:{want}"));
        assert!(crate::routes::is_reserved_subject(&a.subject()));
        // The name is not part of it, and the split between the two parts is.
        assert_eq!(sso("https://idp.example", "alice").subject(), a.subject());
        assert_ne!(sso("ab", "c").subject(), sso("a", "bc").subject());
        assert_ne!(sso("https://other.example", "alice").subject(), a.subject());
    }

    #[test]
    fn names_and_digests_are_checked() {
        for ok in ["a", "alice", "ops-1", "on_call", &"x".repeat(64)] {
            check_operator_name(ok).unwrap();
        }
        for bad in ["", "admin", "Alice", "a b", "a.b", "é", &"x".repeat(65)] {
            assert!(check_operator_name(bad).is_err(), "{bad:?}");
        }
        let good = token_sha256_hex("t");
        assert_eq!(parse_token_sha256(&good).unwrap(), token_sha256("t"));
        for bad in [
            String::new(),
            good[..63].to_string(),
            format!("{good}0"),
            good.to_uppercase(),
            "g".repeat(64),
        ] {
            let err = parse_token_sha256(&bad).unwrap_err();
            // The message never repeats the value.
            assert!(bad.is_empty() || !err.contains(&bad), "{err}");
        }
    }

    #[test]
    fn roles_are_ordered_and_parse() {
        assert!(AdminRole::Viewer < AdminRole::Operator && AdminRole::Operator < AdminRole::Admin);
        for r in [AdminRole::Viewer, AdminRole::Operator, AdminRole::Admin] {
            assert_eq!(AdminRole::parse(r.as_str()).unwrap(), r);
        }
        assert!(AdminRole::parse("root").is_err());
    }

    #[test]
    fn an_unlisted_route_needs_admin() {
        assert_eq!(
            required_role(&Method::GET, Some("/admin/audit")),
            AdminRole::Viewer
        );
        assert_eq!(
            required_role(&Method::HEAD, Some("/admin/audit")),
            AdminRole::Viewer
        );
        assert_eq!(
            required_role(&Method::POST, Some("/admin/approvals/{id}")),
            AdminRole::Operator
        );
        for (method, route) in [
            (Method::GET, Some("/admin/something-new")),
            (Method::DELETE, Some("/admin/audit")),
            (Method::POST, Some("/admin/audit")),
            (Method::GET, None),
        ] {
            assert_eq!(required_role(&method, route), AdminRole::Admin, "{route:?}");
        }
    }

    #[test]
    fn the_route_table_has_no_duplicates() {
        for (i, (m, p, _, _)) in ROUTE_ROLES.iter().enumerate() {
            assert!(
                !ROUTE_ROLES[..i]
                    .iter()
                    .any(|(m2, p2, _, _)| m == m2 && p == p2),
                "{m} {p} listed twice"
            );
        }
    }

    /// Every `.route("/admin/...", <method router>)` in the files that mount admin routes,
    /// and every `.route("/t/{tenant}/admin/...", ...)` of the tenants' admin routes, as
    /// (method, path) pairs. The console's own asset routes (`/admin/ui...`) sit outside
    /// `require_admin` and are left out.
    fn mounted_admin_routes() -> Vec<(String, String)> {
        super::mounted_routes(
            &[
                include_str!("lib.rs"),
                include_str!("admin_ui.rs"),
                include_str!("console_oidc/mod.rs"),
                include_str!("tenancy/admin_routes.rs"),
                include_str!("routes/platform_chain.rs"),
            ],
            false,
        )
    }

    /// The entry of `method` and `path` in [`ROUTE_ROLES`].
    fn entry(
        method: &str,
        path: &str,
    ) -> Option<&'static (&'static str, &'static str, AdminRole, ScopeKind)> {
        ROUTE_ROLES
            .iter()
            .find(|(m, p, _, _)| *m == method && *p == path)
    }

    /// Fail closed is the fallback, not the plan: every admin route the server mounts has
    /// its own entry in [`ROUTE_ROLES`], and every entry is mounted somewhere. Each route
    /// mounted under a tenant's prefix (`/t/{tenant}/admin/...`) is mounted as the route
    /// without the prefix, both in the outer template and in the tenant's handlers
    /// (`/admin/...` in `tenancy/admin_routes.rs`), and its entry's scope kind is one that may
    /// be served under a tenant: never [`ScopeKind::Platform`] (ADR-0039 section 4).
    #[test]
    fn every_mounted_admin_route_has_an_explicit_role() {
        let mounted = mounted_admin_routes();
        // A sanity floor, so a parser that finds nothing cannot pass.
        assert!(mounted.len() >= ROUTE_ROLES.len(), "{mounted:?}");
        let inner = super::mounted_routes(&[include_str!("tenancy/admin_routes.rs")], false);
        let (outer, inner): (Vec<_>, Vec<_>) = inner
            .into_iter()
            .partition(|(_, p)| p.starts_with(TENANT_ADMIN_PREFIX));
        assert!(
            outer.len() > 10 && outer.len() == inner.len(),
            "{outer:?} {inner:?}"
        );
        for (method, path) in &mounted {
            let unprefixed = path
                .strip_prefix("/t/{tenant}")
                .map_or(path.as_str(), |rest| rest);
            let found = entry(method, unprefixed);
            assert!(
                found.is_some(),
                "{method} {path} is mounted but has no entry in ROUTE_ROLES"
            );
            if path.starts_with(TENANT_ADMIN_PREFIX) {
                let (_, _, _, kind) = found.unwrap();
                assert_ne!(
                    *kind,
                    ScopeKind::Platform,
                    "{method} {path}: a platform route is mounted under a tenant's prefix"
                );
                assert!(
                    inner.iter().any(|(m, p)| m == method && p == unprefixed),
                    "{method} {path} has no handler route {unprefixed} for the tenants"
                );
            }
        }
        for (m, p) in &inner {
            let outer_path = format!("/t/{{tenant}}{p}");
            assert!(
                outer.iter().any(|(m2, p2)| m2 == m && *p2 == outer_path),
                "{m} {p} is a tenant handler route with no outer template {outer_path}"
            );
            let (_, _, _, kind) = entry(m, p).expect("listed");
            assert_ne!(*kind, ScopeKind::Platform, "{m} {p}");
        }
        for (m, p, _, _) in ROUTE_ROLES {
            assert!(
                mounted.iter().any(|(m2, p2)| m == m2 && p == p2),
                "{m} {p} is in ROUTE_ROLES but not mounted"
            );
        }
        // The platform's routes of ADR-0039 section 4 are platform routes, and nothing else
        // is but the platform config's operators reload.
        let platform: Vec<&str> = ROUTE_ROLES
            .iter()
            .filter(|(_, _, _, k)| *k == ScopeKind::Platform)
            .map(|(_, p, _, _)| *p)
            .collect();
        assert_eq!(
            platform,
            [
                "/admin/operators/reload",
                "/admin/tls/reload",
                "/admin/cluster",
                "/admin/tenants",
                "/admin/tenants/reload",
                "/admin/tenants/{tenant}/access",
                "/admin/tenants/{tenant}/retire",
                "/admin/guard/reload",
                "/admin/console/sessions/revoke",
                "/admin/console/accounts",
                "/admin/console/groups",
                "/admin/platform/audit",
                "/admin/platform/audit/verify",
                "/admin/platform/audit/entries/{seq}",
                "/admin/platform/audit/records/{id}",
                "/admin/platform/audit/checkpoints",
                "/admin/platform/audit/checkpoint",
                "/admin/platform/audit/export",
                "/admin/platform/audit/keys",
                "/admin/platform/keys/reload",
            ]
        );
        // The default chain's keys reload and prune are the default tenant's (D4 and D5 of
        // the tenancy design): the platform's records are in the platform chain.
        for (m, p) in [
            ("POST", "/admin/keys/reload"),
            ("POST", "/admin/audit/prune"),
        ] {
            let (_, _, _, kind) = entry(m, p).expect("listed");
            assert_eq!(*kind, ScopeKind::Tenant, "{m} {p}");
        }
    }

    /// `identity` without the credential it authenticated with, to compare with one made by
    /// hand.
    fn no_credential(identity: AdminIdentity) -> AdminIdentity {
        assert!(
            identity.credential.is_some(),
            "an authenticated identity has its credential"
        );
        AdminIdentity {
            credential: None,
            ..identity
        }
    }

    fn who(scope: AdminScope, role: AdminRole) -> AdminIdentity {
        AdminIdentity {
            name: "op".into(),
            role,
            scope,
            expires_at: None,
            sso: None,
            credential: Some(CredentialId([7; 32])),
        }
    }

    /// [`reaches`] for every scope, kind and path (ADR-0039 section 4): a tenant's credential
    /// reaches its own tenant only; the platform's reaches the platform, and a tenant only
    /// with a live grant and the role `admin`; `[admin] token` the platform and the default;
    /// a credential with no scope reaches nothing with tenancy on and everything with it off;
    /// no platform route is served under a tenant's prefix.
    #[test]
    fn a_scope_reaches_its_own_routes_only() {
        let alpha = TenantId::parse("alpha").unwrap();
        let beta = TenantId::parse("beta").unwrap();
        let default = TenantId::default_tenant();
        let none = |_: &AdminIdentity, _: &TenantId| false;
        let to_alpha = |_: &AdminIdentity, t: &TenantId| t.as_str() == "alpha";
        let a = who(AdminScope::Tenant(alpha.clone()), AdminRole::Admin);
        let plat = who(AdminScope::Platform, AdminRole::Admin);
        let plat_viewer = who(AdminScope::Platform, AdminRole::Viewer);
        let legacy = AdminIdentity::legacy_with_tenancy();
        let unscoped = who(AdminScope::Unscoped, AdminRole::Admin);
        let r = |w: &AdminIdentity,
                 k,
                 t: &TenantId,
                 pre,
                 g: &dyn Fn(&AdminIdentity, &TenantId) -> bool| {
            reaches(w, k, t, pre, true, |w, t| g(w, t))
        };
        // A tenant's credential.
        assert!(r(&a, ScopeKind::Tenant, &alpha, true, &none));
        assert!(r(&a, ScopeKind::Caller, &alpha, true, &none));
        assert!(r(&a, ScopeKind::Caller, &default, false, &none));
        assert!(!r(&a, ScopeKind::Tenant, &beta, true, &none));
        assert!(!r(&a, ScopeKind::Caller, &beta, true, &none));
        assert!(!r(&a, ScopeKind::Tenant, &default, false, &none));
        assert!(!r(&a, ScopeKind::Platform, &default, false, &none));
        // The platform's: no tenant without a grant, a tenant with one, as admin only.
        assert!(r(&plat, ScopeKind::Platform, &default, false, &none));
        assert!(!r(&plat, ScopeKind::Tenant, &default, false, &none));
        assert!(!r(&plat, ScopeKind::Tenant, &alpha, true, &none));
        assert!(r(&plat, ScopeKind::Tenant, &alpha, true, &to_alpha));
        assert!(!r(&plat, ScopeKind::Tenant, &beta, true, &to_alpha));
        assert!(!r(&plat_viewer, ScopeKind::Tenant, &alpha, true, &to_alpha));
        assert!(!r(&plat_viewer, ScopeKind::Tenant, &default, false, &none));
        // No platform route under a prefix, whoever asks.
        for w in [&a, &plat, &legacy, &unscoped] {
            assert!(!r(w, ScopeKind::Platform, &alpha, true, &to_alpha));
        }
        // `[admin] token`: the platform and the default, a tenant with a grant.
        assert!(r(&legacy, ScopeKind::Platform, &default, false, &none));
        assert!(r(&legacy, ScopeKind::Tenant, &default, false, &none));
        assert!(!r(&legacy, ScopeKind::Tenant, &alpha, true, &none));
        assert!(r(&legacy, ScopeKind::Tenant, &alpha, true, &to_alpha));
        // No scope: nothing with tenancy on, never the platform's.
        for (k, t, pre) in [
            (ScopeKind::Platform, &default, false),
            (ScopeKind::Tenant, &default, false),
            (ScopeKind::Caller, &default, false),
            (ScopeKind::Tenant, &alpha, true),
        ] {
            assert!(!r(&unscoped, k, t, pre, &to_alpha), "{k:?} {t}");
            // Tenancy off: everything, as ADR-0016.
            assert!(reaches(&unscoped, k, t, pre, false, none));
        }
        // The default chain's keys reload and prune, tenant routes: the default tenant's own
        // operator and `[admin] token` reach them; a platform operator only with an access to
        // the default tenant; another tenant's operator never.
        let d = who(AdminScope::Tenant(default.clone()), AdminRole::Admin);
        let to_default = |_: &AdminIdentity, t: &TenantId| t.is_default();
        let k = ScopeKind::Tenant;
        assert!(r(&d, k, &default, false, &none));
        assert!(r(&legacy, k, &default, false, &none));
        assert!(!r(&plat, k, &default, false, &none));
        assert!(r(&plat, k, &default, false, &to_default));
        assert!(!r(&a, k, &default, false, &none));
        assert!(!r(&d, ScopeKind::Platform, &default, false, &none));
        // An unlisted route is a platform route.
        assert_eq!(
            route_scope(&Method::GET, Some("/admin/something-new")),
            ScopeKind::Platform
        );
        assert_eq!(route_scope(&Method::GET, None), ScopeKind::Platform);
        assert_eq!(
            route_scope(&Method::HEAD, Some("/admin/audit")),
            ScopeKind::Tenant
        );
    }

    /// An entry without a scope is refused with tenancy on and is unscoped with it off; a
    /// scope or tenant other than the two values, or both, is refused either way.
    #[test]
    fn an_operator_without_a_scope_is_refused_with_tenancy_on() {
        let base = op("alice", "alice-token", AdminRole::Admin);
        let with = |scope: Option<&str>, tenant: Option<&str>| AdminOperator {
            scope: scope.map(Into::into),
            tenant: tenant.map(Into::into),
            ..base.clone()
        };
        let err = scope_of(&base, true).unwrap_err();
        assert!(err.contains("has no scope"), "{err}");
        assert_eq!(scope_of(&base, false).unwrap(), AdminScope::Unscoped);
        assert_eq!(
            scope_of(&with(Some("platform"), None), true).unwrap(),
            AdminScope::Platform
        );
        assert_eq!(
            scope_of(&with(None, Some("default")), true).unwrap(),
            AdminScope::Tenant(TenantId::default_tenant())
        );
        assert_eq!(
            scope_of(&with(Some("platform"), None), false).unwrap(),
            AdminScope::Unscoped
        );
        for (scope, tenant) in [
            (Some("Platform"), None),
            (Some("tenant"), None),
            (None, Some("alpha")),
            (None, Some("platform")),
            (Some("platform"), Some("default")),
        ] {
            for tenancy in [true, false] {
                assert!(
                    scope_of(&with(scope, tenant), tenancy).is_err(),
                    "{scope:?} {tenant:?}"
                );
            }
        }
        // The set with tenancy on refuses the entry; with it off it is built as before.
        let admin = crate::config::AdminSection {
            token: Some("legacy-token".into()),
            operators: vec![base.clone()],
            ..crate::config::AdminSection::default()
        };
        let err = AdminCredentials::with_tenancy(&admin)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has no scope"), "{err}");
        let off = AdminCredentials::from_config(&admin).unwrap();
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            off.authenticate("alice-token", now).unwrap().scope,
            AdminScope::Unscoped
        );
        // A reload keeps the rule of the set it replaces.
        let on = AdminCredentials::with_tenancy(&crate::config::AdminSection {
            operators: vec![with(Some("platform"), None)],
            ..admin.clone()
        })
        .unwrap();
        assert!(on.with_operators(&[base]).is_err());
        let legacy = on.authenticate("legacy-token", now).unwrap();
        assert!(legacy.credential.is_some());
        assert_eq!(
            AdminIdentity {
                credential: None,
                ..legacy
            },
            AdminIdentity::legacy_with_tenancy()
        );
    }

    fn provider_tokens(
        entries: &[(&str, Option<OffsetDateTime>)],
    ) -> crate::console_scim::ScimTokens {
        let entries: Vec<_> = entries
            .iter()
            .map(|(token, expires_at)| crate::config::ConsoleScimToken {
                token_sha256: token_sha256_hex(token),
                expires_at: *expires_at,
            })
            .collect();
        crate::console_scim::ScimTokens::from_entries(&entries).unwrap()
    }

    /// A tenant's operators: their scope is the tenant's, their subject names it; a token that
    /// the platform's set and the routed tenant's both hold authenticates as nobody, and a
    /// tenant's operators are tried only for that tenant.
    #[test]
    fn a_tenants_operators_are_its_own_and_a_shared_digest_is_nobodys() {
        let alpha = TenantId::parse("alpha").unwrap();
        let ops = AdminCredentials::of_tenant(
            &alpha,
            &[
                op("ann", "ann-token", AdminRole::Admin),
                op("dup", "dup-token", AdminRole::Viewer),
            ],
        )
        .unwrap();
        let now = OffsetDateTime::now_utc();
        let ann = ops.authenticate("ann-token", now).unwrap();
        assert_eq!(ann.scope, AdminScope::Tenant(alpha.clone()));
        assert_eq!(ann.subject(), "urn:attenuo:admin:t:alpha:ann");
        assert!(crate::routes::is_reserved_subject(&ann.subject()));
        let platform = AdminCredentials::with_tenancy(&crate::config::AdminSection {
            operators: vec![AdminOperator {
                scope: Some("platform".into()),
                ..op("pat", "dup-token", AdminRole::Admin)
            }],
            ..crate::config::AdminSection::default()
        })
        .unwrap();
        let platform = Arc::new(platform);
        let ops = Arc::new(ops);
        let routed = CredentialsNow {
            platform: Arc::clone(&platform),
            tenant: Some(Arc::clone(&ops)),
            provider: None,
        };
        assert_eq!(
            routed.authenticate("dup-token", now),
            Err(AuthFailure::Unknown)
        );
        assert_eq!(routed.authenticate("ann-token", now).unwrap().name, "ann");
        let unprefixed = CredentialsNow {
            platform: Arc::clone(&platform),
            tenant: None,
            provider: None,
        };
        assert_eq!(
            unprefixed.authenticate("dup-token", now).unwrap().name,
            "pat"
        );
        assert_eq!(
            unprefixed.authenticate("ann-token", now),
            Err(AuthFailure::Unknown)
        );
        // The identity provider's token is no operator of the tenant's, whichever of the two has
        // expired. Every other credential stays what it was, the platform's too.
        let ended = AdminOperator {
            expires_at: Some(now - time::Duration::HOUR),
            ..op("old", "old-token", AdminRole::Admin)
        };
        let staff = [op("ann", "ann-token", AdminRole::Admin), ended];
        let staff = Arc::new(AdminCredentials::of_tenant(&alpha, &staff).unwrap());
        let with = |provider: &[(&str, Option<OffsetDateTime>)]| CredentialsNow {
            platform: Arc::clone(&platform),
            tenant: Some(Arc::clone(&staff)),
            provider: Some(Arc::new(provider_tokens(provider))),
        };
        for ends in [
            None,
            Some(now),
            Some(now - time::Duration::HOUR),
            Some(now + time::Duration::HOUR),
        ] {
            for (token, name) in [("ann-token", "ann"), ("old-token", "old")] {
                let creds = with(&[("scim-token", None), (token, ends)]);
                let got = creds.authenticate(token, now);
                assert_eq!(got, Err(AuthFailure::Unknown), "{token} {ends:?}");
                assert_eq!(creds.providers_operator(token), Some(name));
            }
        }
        let creds = with(&[("scim-token", None), ("dup-token", None)]);
        assert_eq!(creds.authenticate("ann-token", now).unwrap().name, "ann");
        assert_eq!(creds.authenticate("dup-token", now).unwrap().name, "pat");
        assert_eq!(
            creds.authenticate("old-token", now),
            Err(AuthFailure::Expired { name: "old".into() })
        );
        for token in ["ann-token", "old-token", "dup-token", "scim-token", "x"] {
            assert_eq!(creds.providers_operator(token), None, "{token}");
        }
        assert_eq!(
            creds.authenticate("scim-token", now),
            Err(AuthFailure::Unknown)
        );
        // The same digest in two tenants: each is its own tenant's operator.
        let beta = Arc::new(
            AdminCredentials::of_tenant(
                &TenantId::parse("beta").unwrap(),
                &[op("bob", "ann-token", AdminRole::Admin)],
            )
            .unwrap(),
        );
        let on_beta = CredentialsNow {
            platform: Arc::new(AdminCredentials::default()),
            tenant: Some(beta),
            provider: None,
        };
        let bob = on_beta.authenticate("ann-token", now).unwrap();
        assert_eq!(
            (bob.name.as_str(), &bob.scope),
            ("bob", &AdminScope::Tenant(TenantId::parse("beta").unwrap()))
        );
        assert!(AdminCredentials::of_tenant(&TenantId::default_tenant(), &[]).is_err());
        let err = AdminCredentials::of_tenant(
            &alpha,
            &[
                op("x", "a", AdminRole::Viewer),
                op("x", "b", AdminRole::Viewer),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("[[operators]]") && err.contains("used twice"),
            "{err}"
        );
    }

    /// A grant is live until its end, for its credential, subject and tenant only: another
    /// platform admin, `[admin] token` and a new token given the same name hold none of it.
    #[test]
    fn an_access_grant_ends_at_its_time() {
        let grants = AccessGrants::default();
        let alpha = TenantId::parse("alpha").unwrap();
        let beta = TenantId::parse("beta").unwrap();
        let t0 = at("2026-12-01T10:00:00Z");
        const T: Option<(u64, u64)> = Some((3, 5));
        let pat = AdminIdentity {
            name: "pat".into(),
            ..who(AdminScope::Platform, AdminRole::Admin)
        };
        assert!(grants.grant(&pat, &alpha, t0 + ACCESS_LIFETIME, t0, T));
        assert!(grants.live(&pat, &alpha, t0, T));
        assert!(grants.live(
            &pat,
            &alpha,
            t0 + ACCESS_LIFETIME - time::Duration::seconds(1),
            T
        ));
        assert!(!grants.live(&pat, &alpha, t0 + ACCESS_LIFETIME, T));
        assert!(!grants.live(&pat, &beta, t0, T));
        // Another platform admin, with its own token.
        let other = AdminIdentity {
            name: "other".into(),
            credential: Some(CredentialId([8; 32])),
            ..pat.clone()
        };
        assert!(!grants.live(&other, &alpha, t0, T));
        // The same name with a new token.
        let new_token = AdminIdentity {
            credential: Some(CredentialId([9; 32])),
            ..pat.clone()
        };
        assert!(!grants.live(&new_token, &alpha, t0, T));
        // The same token under another name.
        let renamed = AdminIdentity {
            name: "pat2".into(),
            ..pat.clone()
        };
        assert!(!grants.live(&renamed, &alpha, t0, T));
        // `[admin] token`.
        let legacy = AdminIdentity {
            credential: Some(CredentialId([10; 32])),
            ..AdminIdentity::legacy_with_tenancy()
        };
        assert!(!grants.live(&legacy, &alpha, t0, T));
        // An identity without a credential is granted nothing.
        let hand = AdminIdentity {
            credential: None,
            ..pat.clone()
        };
        assert!(!grants.grant(&hand, &beta, t0 + ACCESS_LIFETIME, t0, T));
        assert!(!grants.live(&hand, &beta, t0, T));
        // Forgetting a tenant, keeping some credentials, clearing.
        assert!(grants.grant(&pat, &beta, t0 + ACCESS_LIFETIME, t0, T));
        assert!(grants.grant(&other, &alpha, t0 + ACCESS_LIFETIME, t0, T));
        grants.forget_tenant("alpha");
        assert!(!grants.live(&pat, &alpha, t0, T) && !grants.live(&other, &alpha, t0, T));
        assert!(grants.live(&pat, &beta, t0, T));
        assert!(grants.grant(&other, &alpha, t0 + ACCESS_LIFETIME, t0, T));
        grants.retain(|c, subject| *c == CredentialId([7; 32]) && subject == pat.subject());
        assert!(grants.live(&pat, &beta, t0, T));
        assert!(!grants.live(&other, &alpha, t0, T));
        // Another term, or none: no grant made in this one is live.
        assert!(!grants.live(&pat, &beta, t0, Some((4, 5))));
        assert!(!grants.live(&pat, &beta, t0, Some((3, 6))));
        assert!(!grants.live(&pat, &beta, t0, None));
        // A grant made in no term is live in none.
        assert!(grants.grant(&pat, &alpha, t0 + ACCESS_LIFETIME, t0, None));
        assert!(!grants.live(&pat, &alpha, t0, None));
        grants.clear();
        assert!(grants.is_empty());
    }

    /// `held_by` lists the grants of the caller's credential and subject that are live in the
    /// term asked, by tenant name, and no other: not another subject's on the same credential,
    /// not another credential's, not one that ended, not one of another term or of none.
    #[test]
    fn held_by_lists_the_callers_live_grants_in_its_term_only() {
        let grants = AccessGrants::default();
        let alpha = TenantId::parse("alpha").unwrap();
        let beta = TenantId::parse("beta").unwrap();
        let gamma = TenantId::parse("gamma").unwrap();
        let t0 = at("2026-12-01T10:00:00Z");
        const T: Option<(u64, u64)> = Some((3, 5));
        let pat = AdminIdentity {
            name: "pat".into(),
            ..who(AdminScope::Platform, AdminRole::Admin)
        };
        let renamed = AdminIdentity {
            name: "pat2".into(),
            ..pat.clone()
        };
        assert_ne!(renamed.subject(), pat.subject());
        let other = AdminIdentity {
            credential: Some(CredentialId([8; 32])),
            ..pat.clone()
        };
        let until = t0 + ACCESS_LIFETIME;
        assert!(grants.grant(&pat, &beta, until, t0, T));
        assert!(grants.grant(&pat, &alpha, t0 + time::Duration::minutes(5), t0, T));
        assert!(grants.grant(&renamed, &gamma, until, t0, T));
        assert!(grants.grant(&other, &gamma, until, t0, T));
        assert_eq!(
            grants.held_by(&pat, t0, T),
            [
                ("alpha".to_owned(), t0 + time::Duration::minutes(5)),
                ("beta".to_owned(), until)
            ]
        );
        assert_eq!(
            grants.held_by(&renamed, t0, T),
            [("gamma".to_owned(), until)]
        );
        assert_eq!(grants.held_by(&other, t0, T), [("gamma".to_owned(), until)]);
        // An ended grant is not listed.
        assert_eq!(
            grants.held_by(&pat, t0 + time::Duration::minutes(5), T),
            [("beta".to_owned(), until)]
        );
        // Another term, or none.
        assert!(grants.held_by(&pat, t0, Some((4, 5))).is_empty());
        assert!(grants.held_by(&pat, t0, Some((3, 6))).is_empty());
        assert!(grants.held_by(&pat, t0, None).is_empty());
        // A grant made in no term is listed in none.
        assert!(grants.grant(&pat, &alpha, until, t0, None));
        assert!(grants.held_by(&pat, t0, None).is_empty());
        // No credential, nothing.
        let hand = AdminIdentity {
            credential: None,
            ..pat.clone()
        };
        assert!(grants.held_by(&hand, t0, T).is_empty());
    }

    /// The route scan (review round 2, item 2) reads the console page's `UI_PREFIX` route and
    /// follows the merges it can see, and refuses what it cannot read rather than miss a
    /// route. The sources are spelled in parts so that the scans of this file skip them.
    #[test]
    fn the_route_scan_reads_what_it_can_and_follows_its_merges() {
        let src = concat!(
            "fn write_routes() -> Router { Router::new() }\n",
            "let extra = Router::new()",
            ".",
            "route(\"/admin/b\", post(b));\n",
            "let api = Router::new()",
            ".",
            "route(UI_PREFIX, get(index))",
            ".",
            "route(\"/admin/a\", get(a).post(a2))",
            ".",
            "merge(extra)",
            ".",
            "merge(write_routes())",
            ".",
            "merge(Router::new()",
            ".",
            "route(\"/admin/c\", delete(c)))",
            ".",
            "merge(attenuo_proxy::router_with_clock(x));\n",
        );
        let mut found = super::mounted_routes(&[src], true);
        found.sort();
        let want: Vec<(String, String)> = [
            ("DELETE", "/admin/c"),
            ("GET", "/admin/a"),
            ("GET", "/admin/ui/"),
            ("POST", "/admin/a"),
            ("POST", "/admin/b"),
        ]
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
        assert_eq!(found, want);
        assert_eq!(super::mounted_routes(&[src], false).len(), 4);
    }

    #[test]
    #[should_panic(expected = "a route whose path is not a string literal")]
    fn the_route_scan_refuses_a_path_that_is_not_a_literal() {
        super::mounted_routes(
            &[concat!("Router::new()", ".", "route(", "PATH, post(x))")],
            true,
        );
    }

    #[test]
    #[should_panic(expected = "the route scan cannot read what it mounts")]
    fn the_route_scan_refuses_a_route_service() {
        super::mounted_routes(
            &[concat!("r", ".", "route_service(", "\"/admin/x\", s)")],
            true,
        );
    }

    #[test]
    #[should_panic(expected = "the route scan cannot read what it mounts")]
    fn the_route_scan_refuses_a_nested_router() {
        super::mounted_routes(&[concat!("r", ".", "nest(", "\"/admin\", other())")], true);
    }

    #[test]
    #[should_panic(expected = "the route scan cannot read what it mounts")]
    fn the_route_scan_refuses_a_nested_service() {
        super::mounted_routes(
            &[concat!("r", ".", "nest_service(", "\"/admin\", s)")],
            true,
        );
    }

    #[test]
    #[should_panic(expected = "a router merged from code the route scan does not read")]
    fn the_route_scan_refuses_a_merge_of_a_router_built_elsewhere() {
        super::mounted_routes(
            &[concat!("r", ".", "merge(", "crate::other::routes())")],
            true,
        );
    }

    #[test]
    #[should_panic(expected = "a router merged from code the route scan does not read")]
    fn the_route_scan_refuses_a_merge_of_a_variable_built_elsewhere() {
        super::mounted_routes(
            &[concat!(
                "let more = crate::other::routes();\n",
                "r",
                ".",
                "merge(",
                "more)"
            )],
            true,
        );
    }
}
