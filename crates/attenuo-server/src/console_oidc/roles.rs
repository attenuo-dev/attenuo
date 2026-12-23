//! The roles of a console sign-in, worked out on every request from the claims kept with the
//! session and the mappings in force (ADR-0039 sections 4 and 9).
//!
//! **Tenancy off.** Every `[[admin_ui.oidc.roles]]` mapping gives its role on every route, as
//! before: the session's role is the highest one its claims match ([`role_of`]).
//!
//! **Tenancy on.** A mapping gives a role in one place only:
//!
//! - `scope = "platform"` in `[[admin_ui.oidc.roles]]`: the platform's routes;
//! - `tenant = "default"` in `[[admin_ui.oidc.roles]]`: the default tenant's routes;
//! - `[[console_roles]]` in a tenant's `tenant.toml`: that tenant's routes, while the tenant is
//!   served here (loaded, enabled and with keys: the tenants whose routes answer);
//! - a platform mapping with neither key: nothing, so nobody keeps a role by accident.
//!
//! A tenant's file cannot name the platform or another tenant (`scope` and `tenant` are
//! refused when the file is read), so a team decides who administers its own tenant and
//! nothing else. [`SessionRoles`] holds the result; [`identity_for`] makes the identity of one
//! request from it, for the route and the tenant of its path, and the gate then checks it as
//! it checks a bearer (`check_scope`, `check_role`). A session whose claims map to no role
//! anywhere is ended.
//!
//! **A mapping on `email`** (the platform's or a tenant's) matches only when the provider says
//! it verified the address: `email_verified` is `true`, or the string `"true"`
//! ([`email_verified`]). Many providers let an account show an address it does not own, so
//! an unverified one says nothing about who signed in. `[admin_ui.oidc]
//! allow_unverified_email = true` lifts the rule, for a provider that never sends the claim.
//! The sign-in keeps the provider's answer with the session's claims, so the rule holds on
//! every request; a mapping it holds back is logged once, at the sign-in
//! ([`unverified_email_mappings`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::ConsoleRoleMapping;
use crate::operators::{AdminIdentity, AdminRole, AdminScope, CredentialId, ScopeKind};
use crate::state::AppState;
use attenuo_audit::ConsoleSession;
use attenuo_core::TenantId;

/// The claim whose mappings need an address the provider verified.
pub const EMAIL_CLAIM: &str = "email";

/// The claim in which the provider says it verified `email` (OpenID Connect Core 1.0,
/// section 5.1).
pub const EMAIL_VERIFIED_CLAIM: &str = "email_verified";

/// Whether `claims` say the provider verified the address in `email`: `email_verified` is
/// the boolean `true`, or the string `"true"`, which some providers send in its place. Any
/// other value (`false`, `"false"`, `"True"`, `1`) or no claim at all is not verified.
pub fn email_verified(claims: &Map<String, Value>) -> bool {
    match claims.get(EMAIL_VERIFIED_CLAIM) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    }
}

/// Whether `claims` has `claim` equal to `value`, or a list holding it.
fn has_value(claim: &str, value: &str, claims: &Map<String, Value>) -> bool {
    match claims.get(claim) {
        Some(Value::String(s)) => s == value,
        Some(Value::Array(l)) => l.iter().any(|v| v.as_str() == Some(value)),
        _ => false,
    }
}

/// Whether a mapping on `claim` and `value` matches `claims`: [`has_value`], and for `email`
/// an address the provider verified, unless `allow_unverified_email`.
fn matches(
    claim: &str,
    value: &str,
    claims: &Map<String, Value>,
    allow_unverified_email: bool,
) -> bool {
    if claim == EMAIL_CLAIM && !allow_unverified_email && !email_verified(claims) {
        return false;
    }
    has_value(claim, value, claims)
}

/// Whether the console's sign-in lets a mapping on `email` match an unverified address
/// (`[admin_ui.oidc] allow_unverified_email`); `false` without sign-in.
fn allows_unverified_email(state: &AppState) -> bool {
    state
        .console_oidc()
        .is_some_and(|o| o.allow_unverified_email())
}

/// The highest role a mapping gives for `claims`: a mapping matches when its claim is its
/// value, or is a list holding it, and a mapping on `email` only when the provider verified
/// the address ([`email_verified`]). `None` when none matches.
pub fn role_of(mappings: &[ConsoleRoleMapping], claims: &Map<String, Value>) -> Option<AdminRole> {
    role_with(mappings, claims, false)
}

/// [`role_of`], with `allow_unverified_email` as `[admin_ui.oidc]` sets it.
fn role_with(
    mappings: &[ConsoleRoleMapping],
    claims: &Map<String, Value>,
    allow_unverified_email: bool,
) -> Option<AdminRole> {
    mappings
        .iter()
        .filter(|m| matches(&m.claim, &m.value, claims, allow_unverified_email))
        .map(|m| m.role)
        .max()
}

/// The roles a session's claims map to under the mappings in force.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRoles {
    /// Tenancy off: the role on every route (the highest mapping that matches).
    pub unscoped: Option<AdminRole>,
    /// Tenancy on: the role on the platform's routes.
    pub platform: Option<AdminRole>,
    /// Tenancy on: the role in each tenant served here, by name (`default` included).
    pub tenants: BTreeMap<String, AdminRole>,
}

impl SessionRoles {
    /// The highest role anywhere; `None` when the claims map to no role at all.
    pub fn highest(&self) -> Option<AdminRole> {
        self.unscoped
            .into_iter()
            .chain(self.platform)
            .chain(self.tenants.values().copied())
            .max()
    }

    /// Whether a role comes from the platform's own config: on the platform, or in the default
    /// tenant (`[[admin_ui.oidc.roles]]`), or without tenancy. Otherwise every role is from a
    /// tenant's `[[console_roles]]`.
    pub fn from_platform_config(&self) -> bool {
        self.unscoped.is_some()
            || self.platform.is_some()
            || self.tenants.contains_key(crate::tenant::DEFAULT_TENANT)
    }

    /// The role in `tenant`, if one.
    pub fn in_tenant(&self, tenant: &str) -> Option<AdminRole> {
        self.tenants.get(tenant).copied()
    }
}

/// The tenants other than the default that are served here, each with its
/// `[[console_roles]]`.
fn served_tenants(
    state: &AppState,
) -> Vec<(TenantId, Vec<crate::tenancy::spec::TenantConsoleRole>)> {
    let others = state.tenants().others();
    others
        .entries
        .keys()
        .filter_map(|name| TenantId::parse(name).ok())
        .filter_map(|id| {
            let (spec, _) = state.tenants().routable(&id)?;
            Some((id, spec.file.console_roles.clone()))
        })
        .collect()
}

/// The roles `claims` map to under the platform's `mappings` and, with tenancy on, the
/// `[[console_roles]]` of every tenant served here. See the module docs.
pub fn session_roles(
    state: &AppState,
    mappings: &[ConsoleRoleMapping],
    claims: &Map<String, Value>,
) -> SessionRoles {
    let allow = allows_unverified_email(state);
    if state.tenancy().is_none() {
        return SessionRoles {
            unscoped: role_with(mappings, claims, allow),
            ..SessionRoles::default()
        };
    }
    let best = |pick: &dyn Fn(&ConsoleRoleMapping) -> bool| {
        mappings
            .iter()
            .filter(|m| pick(m) && matches(&m.claim, &m.value, claims, allow))
            .map(|m| m.role)
            .max()
    };
    let platform = best(&|m| m.scope.as_deref() == Some("platform"));
    let mut tenants = BTreeMap::new();
    if let Some(role) = best(&|m| m.tenant.as_deref() == Some(crate::tenant::DEFAULT_TENANT)) {
        tenants.insert(crate::tenant::DEFAULT_TENANT.to_owned(), role);
    }
    for (id, roles) in served_tenants(state) {
        let role = roles
            .iter()
            .filter(|m| matches(&m.claim, &m.value, claims, allow))
            .map(|m| m.role)
            .max();
        if let Some(role) = role {
            tenants.insert(id.as_str().to_owned(), role);
        }
    }
    SessionRoles {
        unscoped: None,
        platform,
        tenants,
    }
}

/// The names of the claims the mappings in force read: the platform's and, with tenancy on,
/// those of every tenant served here. A sign-in keeps these claims with its session.
pub fn claims_read(state: &AppState, mappings: &[ConsoleRoleMapping]) -> Vec<String> {
    let mut out: Vec<String> = mappings.iter().map(|m| m.claim.clone()).collect();
    if state.tenancy().is_some() {
        for (_, roles) in served_tenants(state) {
            out.extend(roles.into_iter().map(|m| m.claim));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// How many mappings on `email` hold `claims`' address but are not applied, because the
/// provider did not say it verified it and `[admin_ui.oidc] allow_unverified_email` is off:
/// the platform's `mappings` and, with tenancy on, the `[[console_roles]]` of every tenant
/// served here. A sign-in logs it once; the requests after it apply the same rule silently.
pub fn unverified_email_mappings(
    state: &AppState,
    mappings: &[ConsoleRoleMapping],
    claims: &Map<String, Value>,
) -> usize {
    if allows_unverified_email(state) || email_verified(claims) {
        return 0;
    }
    let held = |claim: &str, value: &str| claim == EMAIL_CLAIM && has_value(claim, value, claims);
    let mut n = mappings.iter().filter(|m| held(&m.claim, &m.value)).count();
    if state.tenancy().is_some() {
        for (_, roles) in served_tenants(state) {
            n += roles.iter().filter(|m| held(&m.claim, &m.value)).count();
        }
    }
    n
}

/// The credential a console session holds a platform access by (`POST
/// /admin/tenants/{tenant}/access`): derived from the SHA-256 of the session id with a label
/// of its own, so it is never the digest of an admin token and is the session's only. A new
/// session of the same account does not hold it; a session that ended cannot present it.
pub fn session_credential(id_sha256: &[u8; 32]) -> CredentialId {
    let mut h = Sha256::new();
    h.update(b"attenuo console session access\0");
    h.update(id_sha256);
    CredentialId::from_digest(h.finalize().into())
}

/// The identity of one request of `session` with `roles`, for a route of `kind` on the tenant
/// of its path (`path_tenant`, `prefixed` when the path named it). The gate checks it as it
/// checks a bearer: with tenancy on, a scope that does not cover the route answers `404
/// tenant_unknown`, and a role below the route's answers 403.
///
/// With tenancy on:
///
/// - a platform route: the platform's role, else no scope;
/// - a tenant's route: the role in that tenant; a platform `admin` with a live access to the
///   tenant and a lower role there acts as the platform's admin (so the access applies);
///   with no role in the tenant, the platform's role (which reaches the tenant only with a
///   live access); else no scope;
/// - `GET /admin/whoami` without a prefix: the platform's role, else the default tenant's,
///   else the first tenant's, with the scope of that same place.
///
/// No scope ([`AdminScope::Unscoped`]) reaches nothing with tenancy on.
#[allow(clippy::too_many_arguments)]
pub fn identity_for(
    session: &ConsoleSession,
    roles: &SessionRoles,
    kind: ScopeKind,
    path_tenant: &TenantId,
    prefixed: bool,
    tenancy: bool,
    granted: impl Fn(&AdminIdentity, &TenantId) -> bool,
) -> AdminIdentity {
    let mut who = base(session);
    if !tenancy {
        who.role = roles.unscoped.unwrap_or(AdminRole::Viewer);
        return who;
    }
    let platform = |who: &mut AdminIdentity, role: AdminRole| {
        who.scope = AdminScope::Platform;
        who.role = role;
    };
    match (kind, prefixed) {
        (ScopeKind::Platform, false) => {
            if let Some(role) = roles.platform {
                platform(&mut who, role);
            }
        }
        // The role and the scope come from one place: the platform's role when there is one,
        // else the default tenant's, else the first tenant's (by name). `roles` in the answer
        // lists every place.
        (ScopeKind::Caller, false) => {
            if let Some(role) = roles.platform {
                platform(&mut who, role);
            } else if let Some((t, role)) = roles
                .tenants
                .get_key_value(crate::tenant::DEFAULT_TENANT)
                .or_else(|| roles.tenants.iter().next())
            {
                let id = if t == crate::tenant::DEFAULT_TENANT {
                    Some(TenantId::default_tenant())
                } else {
                    TenantId::parse(t).ok()
                };
                if let Some(id) = id {
                    who.scope = AdminScope::Tenant(id);
                    who.role = *role;
                }
            }
        }
        // A platform route under a prefix is never reached: leave no scope.
        (ScopeKind::Platform, true) => {}
        _ => {
            let own = roles.in_tenant(path_tenant.as_str());
            let mut as_platform = who.clone();
            if let Some(role) = roles.platform {
                platform(&mut as_platform, role);
            }
            let access = roles.platform == Some(AdminRole::Admin)
                && own != Some(AdminRole::Admin)
                && granted(&as_platform, path_tenant);
            match (own, access) {
                (_, true) => who = as_platform,
                (Some(role), false) => {
                    who.scope = AdminScope::Tenant(path_tenant.clone());
                    who.role = role;
                }
                (None, false) => who = as_platform,
            }
        }
    }
    who
}

/// A session's identity before a scope and role are chosen: no scope, role `viewer`, the
/// provider's account, and the session's access credential.
fn base(s: &ConsoleSession) -> AdminIdentity {
    AdminIdentity {
        name: if s.display.is_empty() {
            "oidc".into()
        } else {
            s.display.clone()
        },
        role: AdminRole::Viewer,
        scope: AdminScope::Unscoped,
        expires_at: time::OffsetDateTime::from_unix_timestamp(s.expires_at).ok(),
        sso: Some(Arc::new(crate::operators::SsoOperator {
            issuer: s.issuer.clone(),
            sub: s.subject.clone(),
            display: s.display.clone(),
        })),
        credential: Some(session_credential(&s.id_sha256)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A role counts as the platform's own config on the platform, in the default tenant or
    /// without tenancy; a session with tenants' roles only does not.
    #[test]
    fn from_platform_config_names_the_platforms_own_roles() {
        let tenants = |names: &[&str]| -> BTreeMap<String, AdminRole> {
            names
                .iter()
                .map(|n| ((*n).to_owned(), AdminRole::Admin))
                .collect()
        };
        let roles = |unscoped, platform, names: &[&str]| SessionRoles {
            unscoped,
            platform,
            tenants: tenants(names),
        };
        let v = Some(AdminRole::Viewer);
        assert!(roles(None, v, &[]).from_platform_config(), "platform only");
        assert!(
            roles(None, None, &["default"]).from_platform_config(),
            "default only"
        );
        assert!(
            !roles(None, None, &["alpha", "beta"]).from_platform_config(),
            "tenants only"
        );
        assert!(
            roles(None, v, &["alpha"]).from_platform_config(),
            "platform and a tenant"
        );
        assert!(
            roles(None, None, &["alpha", "default"]).from_platform_config(),
            "default and a tenant"
        );
        assert!(roles(v, None, &[]).from_platform_config(), "tenancy off");
        assert!(!roles(None, None, &[]).from_platform_config(), "no role");
    }

    fn session() -> ConsoleSession {
        ConsoleSession {
            id_sha256: [7; 32],
            issuer: "https://idp.example".into(),
            subject: "ada".into(),
            display: "Ada".into(),
            claims: Map::new(),
            role: "viewer".into(),
            csrf_sha256: [0; 32],
            auth_time: None,
            acr: None,
            created_at: 0,
            last_seen: 0,
            expires_at: 4_000_000_000,
            external_id: None,
            client_id: None,
        }
    }

    /// A live access counts for the platform's `admin` only: a session whose platform role
    /// went down (a step-up with new claims) does not reach a tenant it held by an access.
    #[test]
    fn an_access_counts_for_the_platforms_admin_only() {
        let tenant = TenantId::parse("acme").unwrap();
        let reach = |platform: Option<AdminRole>| {
            let roles = SessionRoles {
                unscoped: None,
                platform,
                tenants: BTreeMap::new(),
            };
            let live = |_: &AdminIdentity, _: &TenantId| true;
            let who = identity_for(
                &session(),
                &roles,
                ScopeKind::Tenant,
                &tenant,
                true,
                true,
                live,
            );
            crate::operators::reaches(&who, ScopeKind::Tenant, &tenant, true, true, live)
        };
        assert!(reach(Some(AdminRole::Admin)));
        assert!(!reach(Some(AdminRole::Operator)));
        assert!(!reach(Some(AdminRole::Viewer)));
        assert!(!reach(None));
    }

    /// D4 of the tenancy design for a console session: on the default tenant's keys reload
    /// (unprefixed), a session whose default-tenant role decides the request is the default
    /// tenant's own operator, so a drop flag needs its record; a session acting as the
    /// platform's admin keeps the break-glass rule.
    #[test]
    fn a_session_with_a_default_role_needs_the_record_of_a_drop_flag() {
        let default = TenantId::default_tenant();
        let need = |platform: Option<AdminRole>, in_default: Option<AdminRole>| {
            let roles = SessionRoles {
                unscoped: None,
                platform,
                tenants: in_default
                    .map(|r| (crate::tenant::DEFAULT_TENANT.to_owned(), r))
                    .into_iter()
                    .collect(),
            };
            let who = identity_for(
                &session(),
                &roles,
                ScopeKind::Tenant,
                &default,
                false,
                true,
                |_: &AdminIdentity, _: &TenantId| false,
            );
            (
                crate::routes::keys::drop_flags_need_record(&who, true),
                crate::routes::keys::drop_flags_need_record(&who, false),
            )
        };
        let admin = Some(AdminRole::Admin);
        assert_eq!(
            need(None, admin),
            (true, false),
            "the default tenant's role"
        );
        assert_eq!(
            need(admin, admin),
            (true, false),
            "both: the tenant's role decides"
        );
        assert_eq!(need(admin, None), (false, false), "the platform's admin");
    }
}
