//! Console sign-in through an OpenID Connect provider (`[admin_ui.oidc]`, ADR-0039 section 9,
//! PR 14 of the multi-tenancy plan): the authorization code flow with PKCE, a server-side
//! session in a `__Host-` cookie, and the CSRF rules for requests that the cookie
//! authenticates.
//!
//! **Experimental.** The section is accepted at start with a warning in the log; it has been
//! tried against the test providers of this repository, Keycloak 26.8.2 and authentik
//! 2026.11.1, not against a commercial one.
//! Sign-ins and sessions are kept in the server's store ([`sessions`], schema 12), so they
//! survive a restart and, on Postgres, a failover; only the leader serves the console's admin
//! routes and these routes, and only the leader's store reads or changes a session.
//!
//! # Routes (console listener only)
//!
//! - `GET /admin/ui/login` ([`login`]): makes `state` and a login secret (32 bytes each from
//!   the operating system's generator). The login secret goes in [`LOGIN_COOKIE`] only; the
//!   `nonce` and the PKCE verifier are derived from it ([`derived`]), so the store, which keeps
//!   only the SHA-256 of `state` and of the login secret, cannot finish the sign-in on its own.
//!   The sign-in is kept for [`LOGIN_TTL_SECONDS`]; one client address keeps at most
//!   [`MAX_PENDING_LOGINS_PER_ADDRESS`] sign-ins in progress (its oldest gives way), and when
//!   [`MAX_PENDING_LOGINS`] are in progress the oldest of the address holding the most gives
//!   way. Then it redirects to the provider's `authorization_endpoint`.
//! - `GET /admin/ui/callback` ([`callback`]): takes the sign-in by `state` (once), checks the
//!   login cookie against it in constant time, derives the verifier and the `nonce` from the
//!   cookie, redeems the code with the verifier and the client secret, checks the ID token with
//!   the `[[idps]]` verifier (`IdpRegistry`: JWKS signature and algorithm allow-list, `iss`,
//!   `aud`, `azp`, `exp`, `iat`), then `nonce` in constant time, maps its claims to a role,
//!   makes a session and sets [`SESSION_COOKIE`]. The take keeps the sign-in under a taken
//!   key, and the session is made in the transaction that deletes it: a revocation in between
//!   deleted it, and the callback then makes no session (`console_login_state_invalid`).
//! - `POST /admin/ui/logout` ([`logout`]): the CSRF rules, then deletes the session, clears the
//!   cookie and answers the provider's `end_session_endpoint` when it has one. It needs no key
//!   on an encrypted platform, so it also ends a session that cannot be opened.
//! - `POST /admin/ui/step-up` ([`step_up`]): the CSRF rules, then a sign-in as `login` makes
//!   one, with `prompt=login`, `max_age=0` and `acr_values` (`step_up_acr`, when set), whose
//!   login cookie also names the session (the SHA-256 of its id) after a `.`. The store keeps
//!   the SHA-256 of that whole value, so the session a step-up raises is fixed when it starts
//!   and cannot be changed in the browser. Answers `{"authorization_url": ...}` for the page
//!   to navigate to.
//!
//! # Step-up ([`STEP_UP_ROUTES`])
//!
//! A console session may use a listed route only while the provider's sign-in is recent: the
//! session's `auth_time` (from the ID token, never `iat`) at most `step_up_max_age_seconds`
//! old, and not more than [`CLOCK_STEP_SECONDS`] ahead of the server's clock; with
//! `step_up_acr`, its `acr` must also be that value. Otherwise [`console_auth`] answers
//! `401 step_up_required` with a `step_up` member that says where to start one. A session
//! whose ID token had no `auth_time` is never recent enough (fail closed). The callback of a
//! step-up ([`callback`]) re-checks the sign-in from its new ID token: an `auth_time` no older
//! than the step-up's start (not `step_up_max_age_seconds` before now), the `acr` asked for,
//! the same issuer and `sub` as the session, and the role its claims map to under the mappings
//! in force. No role ends the session (`console_step_up_no_role`); otherwise the session takes
//! the new claims, so a role lowered at the provider is in force from then on, with its
//! `auth_time` raised. It makes no new session. Which routes are on the list is held complete
//! by a test: every route the console mounts with a method other than `GET`, and every entry of
//! [`crate::operators::ROUTE_ROLES`] above `viewer`, is in [`STEP_UP_ROUTES`] or in
//! [`STEP_UP_EXEMPT`] with its reason. An admin bearer is not a console session: no step-up
//! applies to it, on the console or on the admin API.
//!
//! # Revocation
//!
//! `POST /admin/console/sessions/revoke` ([`revoke_sessions`], role `admin`, a platform
//! route) deletes every sign-in in progress (none names its account before its callback, so
//! every one must start again) and every session of one account, or of every account with
//! `{"all": true}`, from the store, where every node reads them, in one transaction, and writes
//! an `admin.console.sessions.revoke` record.
//! On an encrypted platform the end of one account's sessions can fail after it ended some of
//! them; it then writes the record with the reason `admin_action_unfinished`, and answers an
//! error.
//! A callback that took its sign-in before the revocation finds it gone when it comes to make
//! its session, so no session of the account is left behind. For a console session it is a
//! step-up route itself.
//!
//! # Where the cookies are read
//!
//! Only here, and only on the console listener: [`console_auth`] (the console's admin routes,
//! in place of [`crate::routes::admin::require_admin`]), [`callback`] (the login cookie) and
//! [`logout`]. The main and admin listeners never read a cookie.
//!
//! # A request with the session cookie ([`console_auth`])
//!
//! A bearer wins over the cookie: with `allow_token_login = false` it is refused
//! (`console_token_login_disabled`), otherwise it is checked as on the admin API. Without a
//! bearer the session cookie is looked up (idle and absolute timeouts, by the server clock).
//! Then, for a request that is not `GET` or `HEAD`: `Origin` must be the console's origin
//! (from `redirect_uri`) and `Content-Type` JSON. Every request the cookie authenticates must
//! carry `X-Attenuo-CSRF` equal to the session's CSRF token, but `GET /admin/whoami`, which
//! answers the token. The CSRF token is derived from the session id
//! ([`csrf_token_of`]), so the store keeps only its SHA-256 and `whoami` can still answer it.
//!
//! # The role of a session
//!
//! Worked out again on every request from the claims kept with the session and the role
//! mappings in force ([`ConsoleOidc::roles`]), which `POST /admin/operators/reload` re-reads
//! from the config file. A session whose claims map to no role any more is deleted and
//! answered `401 console_session_invalid`: a removed mapping takes effect at once. The kept
//! claims are the first sign-in's until a step-up replaces them with its own ID token's.
//!
//! # The accounts of the provider (`[admin_ui.scim]`, ADR-0045)
//!
//! With this section, the ID token of a sign-in and of a step-up must name an account in
//! `join_claim` (`ConsoleOidc::account_of`): a token that names none is
//! refused, whatever `unknown_accounts` says, because its session could never be ended by the
//! provider. The store checks the account in the transaction that makes the session or raises
//! it ([`Sessions`]): an account that is switched off gets none, one the provider never sent
//! gets what `unknown_accounts` says, and one that changed since the sign-in began starts
//! again. An account never gives a role: the code that works out a role reads claims and
//! mappings only ([`roles`]).

pub(crate) mod reload;
pub mod roles;
pub mod sessions;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::{CheckedOidc, Config, ConsoleOidcSection, ConsoleRoleMapping, IdpConfig};
use crate::console_scim::{ConsoleScim, ScimTokens};
use crate::error::ApiError;
use crate::idp::jwks;
use crate::idp::{IdpRegistry, IntakeError};
use crate::metrics::Metrics;
use crate::operators::{AdminIdentity, AdminRole, AdminScope, SsoOperator, MAX_OPERATOR_NAME};
use crate::routes::admin::{authenticate_bearer, check_role, check_scope, constant_time_eq};
use crate::routes::extract::Query;
use crate::state::AppState;
use attenuo_audit::{
    ConsoleLimits, ConsoleLogin, ConsoleSession, ConsoleSessionStore, JoinSettings, StepUp,
};
pub use roles::{role_of, SessionRoles};
pub use sessions::{SessionStoreError, Sessions};

/// The cookie that binds the browser that started a sign-in to it.
pub const LOGIN_COOKIE: &str = "__Host-attenuo-login";
/// The session cookie.
pub const SESSION_COOKIE: &str = "__Host-attenuo-session";
/// The header a cookie-authenticated request carries its CSRF token in.
pub const CSRF_HEADER: &str = "x-attenuo-csrf";
/// How long a sign-in may take, from `GET /admin/ui/login` to the callback: 10 minutes.
pub const LOGIN_TTL_SECONDS: i64 = 600;
/// Most sign-ins in progress at once.
pub const MAX_PENDING_LOGINS: usize = 1024;
/// Most sign-ins in progress started from one client address (the TCP peer's IPv4 address, or
/// its IPv6 /64): one more makes that address's oldest give way.
pub const MAX_PENDING_LOGINS_PER_ADDRESS: usize = 8;
/// A session last seen, or a sign-in made, more than this many seconds after the server's
/// clock reads now was stamped by a clock ahead of it (the clock went back, or another node's
/// clock is ahead): the session ends and the sign-in cannot be completed.
pub const CLOCK_STEP_SECONDS: i64 = 60;
/// Most live console sessions.
pub const MAX_SESSIONS: usize = 4096;
/// Most live console sessions of one account; one more ends its least recently used one.
pub const MAX_SESSIONS_PER_SUBJECT: usize = 8;
/// `last_seen` is written at most this often.
pub const TOUCH_EVERY_SECONDS: i64 = 60;

/// Timeout of each request to the provider (discovery, token, keys).
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the discovery document is kept.
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Largest token endpoint answer read.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
/// Most values of one list claim kept with a session.
const MAX_CLAIM_VALUES: usize = 1024;
/// The routes of this module; `GET /admin/whoami` is the console's own.
pub const LOGIN_PATH: &str = "/admin/ui/login";
/// See [`LOGIN_PATH`].
pub const CALLBACK_ROUTE: &str = crate::config::CALLBACK_PATH;
/// See [`LOGIN_PATH`].
pub const LOGOUT_PATH: &str = "/admin/ui/logout";
/// The tool of the audit record of a logout.
const LOGOUT_TOOL: &str = crate::metrics::UNAUDITED_FOR_A_KEY[0];
/// The tool of the audit record of a revocation of console sessions.
const REVOKE_TOOL: &str = crate::metrics::UNAUDITED_FOR_A_KEY[1];
/// See [`LOGIN_PATH`]: where the page starts a step-up.
pub const STEP_UP_PATH: &str = "/admin/ui/step-up";
/// The admin route that ends every session of an account.
pub const REVOKE_PATH: &str = "/admin/console/sessions/revoke";
/// The query the callback of a step-up sends the browser back to the page with.
pub const STEP_UP_DONE_QUERY: &str = "step_up=done";
/// Longest `sub` and `issuer` of a revocation.
pub const MAX_REVOKE_FIELD: usize = 1024;
/// Most revocations of console sessions one operator (the caller's subject) may make in a
/// minute. Each cancels every sign-in in progress, so a caller that sent them without pause
/// would keep anyone from signing in; past this the route answers `429 rate_limited`.
pub const REVOCATIONS_PER_MINUTE: u64 = 6;
/// Most callers [`REVOCATIONS_PER_MINUTE`] keeps a count for at once.
const REVOCATION_CALLERS: usize = 1024;

/// The routes a console session may use only after a recent sign-in at the provider (see the
/// module docs), by method and route template: the reloads of policy, the platform guard,
/// operators, agents, keys, TLS and tenants; a platform admin's access to a tenant; a tenant
/// name's retire; budget
/// refunds; the audit prune;
/// revocation of leases by selector (not its `?preview=true` dry run); the dev root mint; and
/// the revocation of console sessions. Revoking one lease and declining an approval are not
/// here: they are routine and defensive (ADR-0039 section 9). Granting an approval needs a
/// recent sign-in, but its route is in [`STEP_UP_EXEMPT`]: the gate runs before the body is
/// read, so the handler applies the rule to a grant ([`require_recent_for`]). Some of these are not mounted on
/// the console listener today (tenants reload, guard reload, a platform admin's access, a
/// tenant name's retire, the
/// tenants' admin routes, the audit prune, the root mint); they are
/// listed so that the rule holds if the console mounts them later. A route under the tenant
/// prefix `/t/{tenant}` is matched without the prefix.
pub const STEP_UP_ROUTES: &[(&str, &str)] = &[
    ("POST", "/admin/policies/reload"),
    ("POST", "/admin/operators/reload"),
    ("POST", "/admin/agents/reload"),
    ("POST", "/admin/keys/reload"),
    ("POST", "/admin/tls/reload"),
    ("POST", "/admin/tenants/reload"),
    ("POST", "/admin/guard/reload"),
    ("POST", "/admin/platform/keys/reload"),
    ("POST", "/admin/tenants/{tenant}/access"),
    ("POST", "/admin/tenants/{tenant}/retire"),
    ("POST", "/admin/budgets/refund"),
    ("POST", "/admin/audit/prune"),
    ("POST", "/admin/encryption/rewrap"),
    ("POST", "/admin/leases/revoke"),
    ("POST", "/admin/root-token"),
    ("POST", REVOKE_PATH),
];

/// The routes a console session uses without a recent sign-in although they are not plain
/// reads, or need more than `viewer`, each with the reason. A test holds the two lists
/// complete: every route the console mounts with a method other than `GET`, and every entry of
/// [`crate::operators::ROUTE_ROLES`] above `viewer`, is in [`STEP_UP_ROUTES`] or here. So a new
/// admin route is neither on the list nor off it by default: it fails that test until someone
/// puts it on one of them.
pub const STEP_UP_EXEMPT: &[(&str, &str, &str)] = &[
    (
        "POST",
        "/admin/policies/evaluate",
        "a dry run: it changes nothing and writes no record",
    ),
    (
        "POST",
        "/admin/leases/{lease_id}/revoke",
        "routine and defensive: one lease, and it only takes access away (ADR-0039 section 9)",
    ),
    (
        "POST",
        "/admin/approvals/{id}",
        "a decline is routine and defensive; a grant, an override of a held action, needs a \
         recent sign-in all the same, checked in the handler once the body is read \
         (require_recent_for, ADR-0039 section 9)",
    ),
    ("GET", "/admin/cluster", "a read"),
    ("GET", "/admin/tenants", "a read"),
    ("GET", "/admin/console/accounts", "a read"),
    ("GET", "/admin/console/groups", "a read"),
    (
        "GET",
        "/admin/audit/prune/plan",
        "a read: the plan changes nothing",
    ),
    ("GET", "/admin/audit/anchors", "a read"),
    (
        "POST",
        LOGOUT_PATH,
        "a sign-in route outside the gate: it only ends the caller's own session",
    ),
    (
        "POST",
        STEP_UP_PATH,
        "a sign-in route outside the gate: it is how a session gets a recent sign-in",
    ),
];
const WHOAMI: &str = "/admin/whoami";

/// The endpoints of the provider's discovery document that sign-in uses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    end_session_endpoint: Option<String>,
}

/// Console sign-in, as built from `[admin_ui.oidc]`.
pub struct ConsoleOidc {
    section: ConsoleOidcSection,
    checked: CheckedOidc,
    client_secret: Zeroizing<String>,
    http: reqwest::Client,
    /// The `[[idps]]` verifier with the provider as its only entry: the ID token checks.
    verifier: IdpRegistry,
    discovery: Mutex<Option<(Arc<Discovery>, Instant)>>,
    sessions: Sessions,
    /// `[[admin_ui.oidc.roles]]` in force: from the config at start, swapped by
    /// `POST /admin/operators/reload`.
    roles: std::sync::RwLock<Arc<Vec<ConsoleRoleMapping>>>,
    /// [`REVOCATIONS_PER_MINUTE`] per caller.
    revocations: crate::limits::RateLimiter,
    /// `[admin_ui] allow_write`, as read at start: part of the cluster's `console_roles`
    /// digest ([`Self::digest_settings`]).
    allow_write: bool,
    /// `[admin_ui.scim]`, when it is set: every sign-in and step-up is checked against the
    /// accounts the provider sent.
    scim: Option<ConsoleScim>,
}

/// The bounds of the sign-ins and sessions kept, for sessions that end after `idle_seconds`
/// unused.
fn limits_of(idle_seconds: i64) -> ConsoleLimits {
    ConsoleLimits {
        idle_seconds,
        touch_every_seconds: TOUCH_EVERY_SECONDS,
        clock_step_seconds: CLOCK_STEP_SECONDS,
        max_sessions: MAX_SESSIONS,
        max_sessions_per_subject: MAX_SESSIONS_PER_SUBJECT,
        max_pending_logins: MAX_PENDING_LOGINS,
        max_pending_logins_per_client: MAX_PENDING_LOGINS_PER_ADDRESS,
    }
}

/// The bounds of a server without `[admin_ui.oidc]`, which makes no session: they only say
/// which sessions of an earlier server count as live. The longest idle time a server can have,
/// so that none is left out of the count.
pub(crate) fn limits_without_sign_in() -> ConsoleLimits {
    limits_of(i64::try_from(crate::config::MAX_IDLE_MINUTES * 60).unwrap_or(i64::MAX))
}

impl ConsoleOidc {
    /// Console sign-in from `config`'s `[admin_ui.oidc]`, with its sign-ins and sessions in
    /// `store`, or `None` without the section. Reads the client secret file and logs that the
    /// section is experimental.
    ///
    /// # Errors
    ///
    /// A rule of [`ConsoleOidcSection::check`]; the console listener is off; the secret file
    /// cannot be used (missing, open to group or others, empty, not printable ASCII).
    pub fn from_config(
        config: &Config,
        metrics: Arc<Metrics>,
        store: Arc<dyn ConsoleSessionStore>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(section) = &config.admin_ui.oidc else {
            return Ok(None);
        };
        if !config.admin_ui.enabled {
            anyhow::bail!("[admin_ui.oidc] needs the console listener: set [admin_ui] enabled");
        }
        let checked = section.check(config.admin_ui.listen, config.admin_ui.tls.is_some())?;
        let client_secret = read_client_secret(section)?;
        let idp: IdpConfig = serde_json::from_value(json!({ "issuer": section.issuer }))?;
        let verifier = IdpRegistry::from_config(std::slice::from_ref(&idp), "")?;
        let http = jwks::fetch_client(FETCH_TIMEOUT, &[])?;
        let idle = i64::try_from(section.session_idle_minutes * 60)?;
        let scim = ConsoleScim::from_config(config)?;
        let sessions = Sessions::new(store, limits_of(idle))
            .with_accounts(scim.as_ref().map(|s| s.section().unknown_accounts.into()));
        metrics.console_sso_on();
        tracing::warn!(
            issuer = %section.issuer,
            "[admin_ui.oidc] console sign-in is experimental: it has been tried against test \
             providers, Keycloak and authentik, not against a commercial identity provider; keep \
             an admin token for break-glass"
        );
        Ok(Some(Self {
            roles: std::sync::RwLock::new(Arc::new(section.roles.clone())),
            section: section.clone(),
            checked,
            client_secret,
            http,
            verifier,
            discovery: Mutex::new(None),
            sessions,
            revocations: crate::limits::RateLimiter::new(
                REVOCATIONS_PER_MINUTE,
                Duration::from_secs(60),
                REVOCATION_CALLERS,
            ),
            allow_write: config.admin_ui.allow_write,
            scim,
        }))
    }

    /// `[admin_ui.scim]`, when it is set.
    pub fn scim(&self) -> Option<&ConsoleScim> {
        self.scim.as_ref()
    }

    /// The settings that decide which account a sign-in belongs to, as the store keeps them;
    /// `None` when no account is looked up.
    pub(crate) fn join_settings(&self) -> Option<JoinSettings> {
        let scim = self.scim.as_ref()?.section();
        Some(JoinSettings {
            issuer: self.section.issuer.clone(),
            client_id: self.section.client_id.clone(),
            join_claim: scim.join_claim.clone(),
            unknown_accounts: scim.unknown_accounts.into(),
        })
    }

    /// The account of an ID token: its value of `[admin_ui.scim] join_claim`, `None` without
    /// the section. A value that cannot name an account is refused, whatever
    /// `unknown_accounts` says ([`join_value`]), and a warning names the claim and the reason,
    /// never the value: every sign-in fails like this until the provider is fixed.
    fn account_of(&self, claims: &Map<String, Value>) -> Result<Option<String>, Refusal> {
        let Some(scim) = &self.scim else {
            return Ok(None);
        };
        let claim = &scim.section().join_claim;
        match join_value(claims, claim) {
            Ok(v) => Ok(Some(v.to_owned())),
            Err(reason) => {
                warn_unusable_join_claim(
                    &REFUSED_ID_TOKEN_LOG,
                    &self.section.issuer,
                    claim,
                    reason,
                );
                Err(Refusal::IdTokenInvalid(reason))
            }
        }
    }

    /// The store of sign-ins and sessions.
    pub fn sessions(&self) -> &Sessions {
        &self.sessions
    }

    /// `[[admin_ui.oidc.roles]]` in force.
    pub fn roles(&self) -> Arc<Vec<ConsoleRoleMapping>> {
        self.roles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Put `roles` in force (`POST /admin/operators/reload`): from the next request on, every
    /// session's role is worked out from its kept claims with them. Whether they differ from
    /// the mappings in force.
    pub fn set_roles(&self, roles: Vec<ConsoleRoleMapping>) -> bool {
        let mut slot = self
            .roles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = **slot != roles;
        *slot = Arc::new(roles);
        changed
    }

    /// `tenant_claims`, as read at start (a reload does not change it).
    pub fn tenant_claims(&self) -> &[String] {
        &self.section.tenant_claims
    }

    /// The settings read at start that the cluster's `console_roles` digest covers besides the
    /// mappings (`cluster_status::console_settings`).
    pub fn digest_settings(&self) -> serde_json::Value {
        let mut settings = crate::cluster_status::console_settings(&self.section, self.allow_write);
        // Only when on, so that nodes without the section agree with those of an older release.
        if let Some(scim) = &self.scim {
            settings["scim"] = crate::cluster_status::scim_settings(scim.section());
        }
        settings
    }

    /// The cluster's `console_roles` digest with the role mappings `roles` and, with
    /// `[admin_ui.scim]`, the provider's tokens `tokens`: both are what a reload of the
    /// operators reads again, so each is given, from memory or from the file.
    pub(crate) fn console_digest(
        &self,
        roles: &[ConsoleRoleMapping],
        tokens: Option<&ScimTokens>,
    ) -> String {
        let mut settings = self.digest_settings();
        if let Some(tokens) = tokens {
            settings["scim_tokens"] = json!(tokens.as_set());
        }
        crate::cluster_status::console_roles_digest(roles, &settings)
    }

    /// `allow_unverified_email`: a role mapping on `email` may match an address the provider
    /// did not say it verified ([`roles::email_verified`]).
    pub fn allow_unverified_email(&self) -> bool {
        self.section.allow_unverified_email
    }

    /// `allow_token_login`.
    pub fn allow_token_login(&self) -> bool {
        self.section.allow_token_login
    }

    /// The console's origin, from `redirect_uri`.
    pub fn origin(&self) -> &str {
        &self.checked.origin
    }

    /// The provider's issuer.
    pub fn issuer(&self) -> &str {
        &self.section.issuer
    }

    /// Why a session with `auth_time` and `acr` is not recent enough at `now` for a step-up
    /// route, or `None` when it is: the fixed reason sent in the `step_up` member.
    pub fn step_up_reason(
        &self,
        auth_time: Option<i64>,
        acr: Option<&str>,
        now: i64,
    ) -> Option<&'static str> {
        let max_age = i64::try_from(self.section.step_up_max_age_seconds).unwrap_or(i64::MAX);
        let Some(t) = auth_time else {
            return Some("auth_time_missing");
        };
        if t > now.saturating_add(CLOCK_STEP_SECONDS) || now.saturating_sub(t) > max_age {
            return Some("auth_time_too_old");
        }
        if let Some(want) = &self.section.step_up_acr {
            if acr != Some(want.as_str()) {
                return Some("acr_mismatch");
            }
        }
        None
    }

    async fn discovery(&self) -> Result<Arc<Discovery>, Refusal> {
        if let Some((d, at)) = self
            .discovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            if at.elapsed() < DISCOVERY_TTL {
                return Ok(d.clone());
            }
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.section.issuer.trim_end_matches('/')
        );
        let doc = jwks::fetch_json(&self.http, &url, jwks::MAX_JWKS_BYTES)
            .await
            .map_err(|e| {
                idp_warn(
                    "discovery",
                    &self.section.issuer,
                    &e,
                    "console sign-in: the provider's discovery failed",
                );
                Refusal::IdpUnavailable
            })?;
        let d = Arc::new(self.read_discovery(&doc).map_err(|e| {
            idp_warn(
                "discovery_refused",
                &self.section.issuer,
                &e,
                "console sign-in: the discovery document is refused",
            );
            Refusal::IdpUnavailable
        })?);
        *self.discovery.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((d.clone(), Instant::now()));
        Ok(d)
    }

    /// The discovery document's endpoints, if it names the configured issuer exactly and
    /// every endpoint is `https` (or plain `http` on loopback when the issuer itself is).
    fn read_discovery(&self, doc: &Value) -> Result<Discovery, String> {
        if doc.get("issuer").and_then(Value::as_str) != Some(self.section.issuer.as_str()) {
            return Err("the discovery document names a different issuer".into());
        }
        let issuer_http = self.section.issuer.starts_with("http://");
        let endpoint = |key: &str| -> Result<Option<String>, String> {
            let Some(v) = doc.get(key) else {
                return Ok(None);
            };
            let url = v.as_str().ok_or_else(|| format!("{key} is not a string"))?;
            jwks::check_fetch_url(url).map_err(|e| format!("{key}: {e}"))?;
            if url.starts_with("http://") && !issuer_http {
                return Err(format!("{key} is http:// while the issuer is https://"));
            }
            Ok(Some(url.to_owned()))
        };
        Ok(Discovery {
            authorization_endpoint: endpoint("authorization_endpoint")?
                .ok_or("no authorization_endpoint")?,
            token_endpoint: endpoint("token_endpoint")?.ok_or("no token_endpoint")?,
            end_session_endpoint: endpoint("end_session_endpoint")?,
        })
    }

    /// Redeem `code` at the token endpoint with `client_secret_basic` (RFC 6749 section
    /// 2.3.1: the id and the secret are form-encoded first) and the PKCE verifier; the ID
    /// token of the answer.
    async fn redeem(&self, d: &Discovery, code: &str, verifier: &str) -> Result<String, Refusal> {
        let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let secret = Zeroizing::new(enc(&self.client_secret));
        let sent = self
            .http
            .post(&d.token_endpoint)
            .basic_auth(enc(&self.section.client_id), Some(secret.as_str()))
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.section.redirect_uri.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await;
        let unavailable = |detail: String| {
            idp_warn(
                "token_endpoint",
                &self.section.issuer,
                &detail,
                "console sign-in: the token endpoint failed",
            );
            Refusal::IdpUnavailable
        };
        let mut resp = sent.map_err(|e| unavailable(jwks::error_chain(&e.without_url())))?;
        if resp.status().is_redirection() {
            return Err(unavailable(format!(
                "answered with a redirect (HTTP {}); redirects are not followed",
                resp.status()
            )));
        }
        let ok = resp.status().is_success();
        let status = resp.status();
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| unavailable(jwks::error_chain(&e.without_url())))?
        {
            if body.len() + chunk.len() > MAX_TOKEN_RESPONSE_BYTES {
                return Err(unavailable("the answer is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        let doc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if !ok {
            // The provider's `error` only, cut short and Debug-formatted; never the body.
            let error: String = doc
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(64)
                .collect();
            tracing::info!(%status, error = ?error, "console sign-in: the token endpoint refused the code");
            return Err(Refusal::CodeRefused);
        }
        doc.get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                tracing::info!("console sign-in: the token endpoint answered no id_token");
                Refusal::CodeRefused
            })
    }
}

/// Read `client_secret_file` under the rule of every secret file (a regular file of at most
/// 4 KiB, not open to group or others), one trailing newline dropped; printable ASCII only.
fn read_client_secret(section: &ConsoleOidcSection) -> anyhow::Result<Zeroizing<String>> {
    let path = section
        .client_secret_file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("[admin_ui.oidc] client_secret_file is required"))?;
    let at = format!("[admin_ui.oidc] client_secret_file {}", path.display());
    let max = u64::try_from(attenuo_proxy::credential::MAX_SECRET_BYTES + 2).unwrap_or(u64::MAX);
    let bytes = Zeroizing::new(
        crate::tls::read_file(path, max, true).map_err(|why| anyhow::anyhow!("{at}: {why}"))?,
    );
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow::anyhow!("{at}: the file is not UTF-8 text"))?;
    let secret = crate::upstream_credentials::strip_one_newline(text);
    if secret.is_empty() {
        anyhow::bail!("{at}: the file is empty");
    }
    if secret.len() > attenuo_proxy::credential::MAX_SECRET_BYTES
        || !secret.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        anyhow::bail!("{at}: the secret must be printable ASCII of at most 4096 bytes");
    }
    Ok(Zeroizing::new(secret.to_owned()))
}

// ---------------------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------------------

/// Why a sign-in or a cookie request was refused. The codes are fixed; nothing a request or the
/// provider sent is ever part of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// No `state`, an unknown, expired or used one, or no login cookie matching it.
    StateInvalid,
    /// The provider answered the authorization request with `error`.
    IdpError,
    /// The token endpoint refused the code (used, expired, wrong verifier) or sent no ID token.
    CodeRefused,
    /// The ID token failed a check; the fixed sub-code.
    IdTokenInvalid(&'static str),
    /// The ID token maps to no role.
    NoRole,
    /// [`MAX_SESSIONS`] sessions are live.
    SessionsFull,
    /// The sign-in's roles all come from tenant files, and such sessions hold their share of
    /// [`MAX_SESSIONS`] ([`sessions::tenant_share`]).
    TenantSessionsFull,
    /// [`MAX_PENDING_LOGINS`] sign-ins are in progress and every one is a callback redeeming
    /// its code: none gives way to a new one.
    SignInsFull,
    /// The provider cannot be reached, or its discovery document is refused.
    IdpUnavailable,
    /// The keys of the stored sessions cannot be used for now
    /// ([`SessionStoreError::KeysUnavailable`]).
    KeysUnavailable,
    /// The session store failed.
    Store,
    /// A step-up's ID token has no `auth_time`, or one that is not a number.
    StepUpAuthTimeMissing,
    /// A step-up's ID token has an `auth_time` from before the step-up started, or ahead of
    /// the server's clock.
    StepUpNotFresh,
    /// A step-up's ID token has another `acr` than `step_up_acr`.
    StepUpAcrMismatch,
    /// A step-up's ID token is another account's than the session's.
    StepUpSubjectMismatch,
    /// A step-up's ID token maps to no role under the mappings in force: the session ended.
    StepUpNoRole,
    /// The session a step-up was for has ended.
    StepUpSessionGone,
    /// With `[admin_ui.scim]`: the provider switched the account off. A step-up's session
    /// ended.
    AccountInactive,
    /// With `[admin_ui.scim]` and `unknown_accounts = "refuse"`: the provider never sent the
    /// account. A step-up's session ended.
    AccountUnknown,
    /// With `[admin_ui.scim]`: the account or one of its groups changed after the sign-in
    /// began.
    SignInAgain,
}

/// The `detail` of the `503` sent while the keys of the stored sessions cannot be used: fixed.
/// It does not say that nothing was changed: a callback has used up its sign-in.
const KEYS_UNAVAILABLE_DETAIL: &str = "the keys of the stored console sessions cannot be used \
     right now, so the request was not completed; a sign-in has to be started again, and a \
     session it ended stays ended; retry later";

/// The `detail` of a revocation of console sessions that failed after it ended some, or may
/// have, whatever the failure but a withdrawn key: fixed.
const ENDED_IN_PART_DETAIL: &str = "the revocation did not finish: some of the account's console \
     sessions, and every sign-in in progress, may have been ended, and other sessions of the \
     account may still be live; what was ended stays ended; send the same call again";

/// [`ENDED_IN_PART_DETAIL`] when a key was withdrawn, where the same call fails until it is given
/// back: fixed.
const ENDED_WITHOUT_KEY_DETAIL: &str = "the revocation did not finish: a key of the stored \
     console sessions was withdrawn, so it cannot be told whose they are; some of the account's \
     sessions, and every sign-in in progress, may have been ended; those that are left cannot be \
     used while the key is withdrawn; once it can be used, send the same call again";

impl Refusal {
    fn code(self) -> &'static str {
        match self {
            Refusal::StateInvalid => "console_login_state_invalid",
            Refusal::IdpError => "console_login_idp_error",
            Refusal::CodeRefused => "console_login_code_refused",
            Refusal::IdTokenInvalid(_) => "console_login_id_token_invalid",
            Refusal::NoRole => "console_login_no_role",
            Refusal::SessionsFull | Refusal::TenantSessionsFull => "console_sessions_full",
            Refusal::SignInsFull => "console_sign_ins_full",
            Refusal::IdpUnavailable => "console_idp_unavailable",
            Refusal::KeysUnavailable => crate::error::ENCRYPTION_KEY_UNAVAILABLE,
            Refusal::Store => "server_error",
            Refusal::StepUpAuthTimeMissing => "console_step_up_auth_time_missing",
            Refusal::StepUpNotFresh => "console_step_up_not_fresh",
            Refusal::StepUpAcrMismatch => "console_step_up_acr_mismatch",
            Refusal::StepUpSubjectMismatch => "console_step_up_subject_mismatch",
            Refusal::StepUpNoRole => "console_step_up_no_role",
            Refusal::StepUpSessionGone => "console_session_invalid",
            Refusal::AccountInactive => "console_account_inactive",
            Refusal::AccountUnknown => "console_account_unknown",
            Refusal::SignInAgain => "console_sign_in_again",
        }
    }

    fn into_api(self) -> ApiError {
        match self {
            Refusal::StateInvalid => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_login_state_invalid",
                "the sign-in is unknown, expired or already used, or was started in another \
                 browser; sign in again",
            ),
            Refusal::IdpError => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_login_idp_error",
                "the identity provider did not sign you in; sign in again",
            ),
            Refusal::CodeRefused => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_login_code_refused",
                "the identity provider refused to complete the sign-in; sign in again",
            ),
            Refusal::IdTokenInvalid(sub) => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_login_id_token_invalid",
                sub,
            ),
            Refusal::NoRole => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_login_no_role",
                "your account is signed in at the identity provider but maps to no console \
                 role ([[admin_ui.oidc.roles]])",
            ),
            Refusal::SessionsFull => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "console_sessions_full",
                "too many console sessions are live; try again later",
            ),
            Refusal::TenantSessionsFull => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "console_sessions_full",
                "too many console sessions of tenant roles are live (the rest of the session \
                 table is kept for the platform's own roles); try again later",
            ),
            Refusal::SignInsFull => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "console_sign_ins_full",
                "too many console sign-ins are being completed at once; try again later",
            ),
            Refusal::IdpUnavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "console_idp_unavailable",
                "the identity provider cannot be reached; try again later, or log in with an \
                 admin token",
            ),
            Refusal::KeysUnavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                KEYS_UNAVAILABLE_DETAIL,
            )
            // The literal, as [`crate::error::ENCRYPTION_KEY_UNAVAILABLE`], for the error-code
            // scan of the sources.
            .with_code("encryption_key_unavailable")
            .with_retry_after(crate::error::KEY_RETRY_AFTER_SECONDS),
            Refusal::Store => ApiError::internal("the console session store failed"),
            Refusal::StepUpAuthTimeMissing => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_step_up_auth_time_missing",
                "the identity provider sent no auth_time that is a number, so the console \
                 cannot tell how recent the sign-in is; this action is not available to console sessions with \
                 this provider: use the CLI with an admin token",
            ),
            Refusal::StepUpNotFresh => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_step_up_not_fresh",
                "the identity provider did not sign you in again (its auth_time is older than \
                 the step-up); try again",
            ),
            Refusal::StepUpAcrMismatch => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_step_up_acr_mismatch",
                "the identity provider signed you in, but not with the strength this console \
                 asks for ([admin_ui.oidc] step_up_acr)",
            ),
            Refusal::StepUpSubjectMismatch => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_step_up_subject_mismatch",
                "the identity provider signed in another account than the session's; the \
                 session was left as it was",
            ),
            Refusal::StepUpNoRole => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_step_up_no_role",
                "the identity provider signed you in again, but your account maps to no console \
                 role any more ([[admin_ui.oidc.roles]]); the session was ended",
            ),
            Refusal::StepUpSessionGone => ApiError::new(
                StatusCode::UNAUTHORIZED,
                "console_session_invalid",
                "the session this step-up was for has ended; sign in again",
            ),
            Refusal::AccountInactive => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_account_inactive",
                "your account is switched off for this console at the identity provider; only \
                 the identity provider can switch it on again, and no attenuo admin can",
            ),
            Refusal::AccountUnknown => ApiError::new(
                StatusCode::FORBIDDEN,
                "console_account_unknown",
                "the identity provider signed you in but has not sent your account to this \
                 console; your account must be assigned to the console's app at the identity \
                 provider, and no attenuo admin can add it",
            ),
            Refusal::SignInAgain => ApiError::new(
                StatusCode::UNAUTHORIZED,
                "console_sign_in_again",
                "accounts or groups changed at the identity provider while you were signing in, and \
                 this may concern you; sign in again",
            ),
        }
    }
}

impl From<SessionStoreError> for Refusal {
    fn from(e: SessionStoreError) -> Self {
        match e {
            SessionStoreError::SessionsFull => Refusal::SessionsFull,
            SessionStoreError::TenantShareFull => Refusal::TenantSessionsFull,
            SessionStoreError::SignInsFull => Refusal::SignInsFull,
            // A revocation cancelled the sign-in in progress: it must start again.
            SessionStoreError::SignInGone => Refusal::StateInvalid,
            SessionStoreError::AccountUnknown => Refusal::AccountUnknown,
            SessionStoreError::AccountInactive => Refusal::AccountInactive,
            SessionStoreError::SignInAgain => Refusal::SignInAgain,
            SessionStoreError::KeysUnavailable(m) => {
                tracing::error!(detail = ?m, "the keys of the console sessions cannot be used");
                Refusal::KeysUnavailable
            }
            SessionStoreError::KeysWithdrawn(m)
            | SessionStoreError::Unreadable(m)
            | SessionStoreError::Store(m) => {
                tracing::error!(detail = ?m, "console session store failed");
                Refusal::Store
            }
            SessionStoreError::EndedInPart { error, .. } => Refusal::from(*error),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cookies and tokens
// ---------------------------------------------------------------------------------------------

/// 32 bytes from the operating system's generator.
fn random32() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system's random generator failed");
    b
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The `nonce` and the PKCE `code_verifier` of a sign-in, derived from its login secret (the
/// login cookie's value): each the SHA-256 of a fixed label and the secret, base64url (43
/// characters, as RFC 7636 asks of a verifier). One way, and each under its own label, so the
/// `nonce` the provider sees and the challenge it gets give neither the secret nor the
/// verifier. Neither is stored: the store keeps only the SHA-256 of the secret, so the
/// database alone cannot redeem a code for a sign-in in progress.
pub fn derived(login_secret: &str) -> (String, Zeroizing<String>) {
    let of = |label: &[u8]| {
        let mut h = Sha256::new();
        h.update(label);
        h.update(login_secret.as_bytes());
        b64(&h.finalize())
    };
    (
        of(b"attenuo console nonce v1\0"),
        Zeroizing::new(of(b"attenuo console pkce verifier v1\0")),
    )
}

/// The session's CSRF token: the SHA-256 of a fixed label and the session id, base64url.
/// One way, so the token does not give the session id; the store keeps only its SHA-256.
pub fn csrf_token_of(session_id: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"attenuo console csrf v1\0");
    h.update(session_id);
    b64(&h.finalize())
}

/// `Set-Cookie` of [`LOGIN_COOKIE`]: `HttpOnly; Secure; SameSite=Lax; Path=/`. Lax, so the
/// provider's top-level redirect back to the callback carries it.
fn login_cookie(value: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/"
    ))
    .expect("base64url is a valid header value")
}

fn clear_login_cookie() -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    ))
    .expect("static text")
}

/// `Set-Cookie` of [`SESSION_COOKIE`]: `HttpOnly; Secure; SameSite=Strict; Path=/`, with no
/// expiry (the server ends the session).
fn session_cookie(value: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; HttpOnly; Secure; SameSite=Strict; Path=/"
    ))
    .expect("base64url is a valid header value")
}

fn clear_session_cookie() -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    ))
    .expect("static text")
}

/// The value of the cookie `name` in the `Cookie` headers, when it is there exactly once.
/// Twice (a planted copy) reads as absent.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else { continue };
        for pair in text.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k == name {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
    }
    found
}

/// The 32 bytes of a random cookie value, if it is exactly that in base64url.
fn cookie_bytes(value: &str) -> Option<[u8; 32]> {
    let v = URL_SAFE_NO_PAD.decode(value).ok()?;
    v.try_into().ok()
}

// ---------------------------------------------------------------------------------------------
// Claims and identity
// ---------------------------------------------------------------------------------------------

/// The claims of `claims` named in `read` (the claims the mappings in force read,
/// [`roles::claims_read`]): strings, and lists of strings (at most [`MAX_CLAIM_VALUES`] kept).
/// Kept with the session so that new mappings can be applied. When `email` is read and the
/// provider says it verified the address ([`roles::email_verified`]), `email_verified: true`
/// is kept too, so that every request applies the rule of a mapping on `email`.
fn mapped_claims(read: &[String], claims: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for claim in read {
        if out.contains_key(claim) {
            continue;
        }
        let kept = match claims.get(claim) {
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(Value::Array(l)) => Value::Array(
                l.iter()
                    .filter(|v| v.is_string())
                    .take(MAX_CLAIM_VALUES)
                    .cloned()
                    .collect(),
            ),
            _ => continue,
        };
        out.insert(claim.clone(), kept);
    }
    if read.iter().any(|c| c == roles::EMAIL_CLAIM)
        && roles::email_verified(claims)
        && !out.contains_key(roles::EMAIL_VERIFIED_CLAIM)
    {
        out.insert(roles::EMAIL_VERIFIED_CLAIM.into(), Value::Bool(true));
    }
    out
}

/// The log of ID tokens refused for a reason the provider, not the browser, has to fix: at most
/// one line per issuer and reason a minute.
static REFUSED_ID_TOKEN_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Log, within `limit`, a sign-in or step-up refused because the provider's ID token has a
/// `sub` this server cannot use, or a header with `crit`: every sign-in through that provider
/// fails the same way until it is fixed there. Names the reason and the console's `issuer`,
/// never the token or its `sub`. Returns whether a line was written.
fn warn_unusable_id_token(
    limit: &attenuo_core::log_limit::LogLimit,
    issuer: &str,
    e: &IntakeError,
) -> bool {
    let (reason, rule) = match e {
        IntakeError::SubjectInvalid(rule) => (e.description(), *rule),
        IntakeError::CritHeader(why) => ("crit_header", *why),
        _ => return false,
    };
    let Some(suppressed) = limit.allow(&format!("{issuer}\u{0}{reason}")) else {
        return false;
    };
    tracing::warn!(
        issuer = %issuer,
        reason,
        rule,
        suppressed,
        "console sign-in refused: the provider's ID token cannot be used; fix it at the provider"
    );
    true
}

/// The value of `claim`, the claim that names the account ([`crate::config::ConsoleScimSection`]
/// `join_claim`), or the fixed reason why it names none: the claim is missing, is not a string
/// (a list with one entry is a list), is empty, or cannot be stored. The provider's calls name
/// accounts by this value, so a session with a value no account can have could never be ended
/// by one. Nothing is trimmed, folded or converted.
fn join_value<'a>(claims: &'a Map<String, Value>, claim: &str) -> Result<&'a str, &'static str> {
    use attenuo_audit::{console_accounts::name_key, MAX_ACCOUNT_TEXT_BYTES};
    let value = claims.get(claim).ok_or("join_claim_missing")?;
    let text = value.as_str().ok_or("join_claim_not_a_string")?;
    if text.is_empty() {
        return Err("join_claim_empty");
    }
    if text.contains('\0') {
        return Err("join_claim_nul");
    }
    // As the store measures it: in lower case too, which can be longer.
    if text.len() > MAX_ACCOUNT_TEXT_BYTES || name_key(text).len() > MAX_ACCOUNT_TEXT_BYTES {
        return Err("join_claim_too_long");
    }
    Ok(text)
}

/// Log, within `limit`, a sign-in or step-up refused because the ID token's `claim` names no
/// account ([`join_value`]). Names the claim and the reason, never the value. Returns whether a
/// line was written.
fn warn_unusable_join_claim(
    limit: &attenuo_core::log_limit::LogLimit,
    issuer: &str,
    claim: &str,
    reason: &'static str,
) -> bool {
    let Some(suppressed) = limit.allow(&format!("{issuer}\u{0}{reason}")) else {
        return false;
    };
    tracing::warn!(
        issuer = %issuer,
        claim = ?claim,
        reason,
        suppressed,
        "console sign-in refused: the ID token's value of [admin_ui.scim] join_claim cannot \
         name an account; fix the claim at the provider, or name another one"
    );
    true
}

/// Log once, at a sign-in or a step-up, that mappings on `email` were not applied because the
/// provider did not say it verified the address. The address is not logged.
fn warn_unverified_email(
    state: &AppState,
    mappings: &[ConsoleRoleMapping],
    kept: &Map<String, Value>,
    issuer: &str,
    subject: &str,
) {
    let held = roles::unverified_email_mappings(state, mappings, kept);
    if held > 0 {
        tracing::warn!(
            issuer = %issuer,
            sub = ?subject,
            mappings = held,
            "console sign-in: a role mapping on `email` was not applied: the ID token does \
             not say the provider verified the address (`email_verified`); see \
             [admin_ui.oidc] allow_unverified_email"
        );
    }
}

/// A name to show: `name`, `preferred_username` or `email`, else `sub`; control characters
/// removed, at most [`MAX_OPERATOR_NAME`] characters.
fn display_of(claims: &Map<String, Value>, sub: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .take(MAX_OPERATOR_NAME)
            .collect::<String>()
            .trim()
            .to_owned()
    };
    ["name", "preferred_username", "email"]
        .iter()
        .filter_map(|k| claims.get(*k).and_then(Value::as_str))
        .map(clean)
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| clean(sub))
}

/// The identity of a console session in its audit records (sign-in, step-up, logout): the
/// provider's account and `role`, with no scope. A request's identity is made by
/// [`roles::identity_for`], for the route and the tenant of its path.
fn identity_of(s: &ConsoleSession, role: AdminRole) -> AdminIdentity {
    AdminIdentity {
        name: if s.display.is_empty() {
            "oidc".into()
        } else {
            s.display.clone()
        },
        role,
        scope: AdminScope::Unscoped,
        expires_at: time::OffsetDateTime::from_unix_timestamp(s.expires_at).ok(),
        sso: Some(Arc::new(SsoOperator {
            issuer: s.issuer.clone(),
            sub: s.subject.clone(),
            display: s.display.clone(),
        })),
        credential: None,
    }
}

/// Write an admin record of a sign-in event (tool `tool`) for `actor` in the platform's chain
/// (the platform chain once the store is enabled for tenancy, the default chain with tenancy
/// off): a console sign-in is the platform's, its tenant roles worked out per request. A
/// failure is logged, the event stands. The record's id, when written.
async fn audit_event(
    state: &Arc<AppState>,
    actor: AdminIdentity,
    tool: &'static str,
    decision: attenuo_core::Decision,
    reason: &'static str,
    arguments: Value,
) -> Option<uuid::Uuid> {
    match audit_record(state, actor, tool, decision, reason, arguments).await {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::error!(tool, error = ?e.detail, "console sign-in event was not audited");
            None
        }
    }
}

/// [`audit_event`] for an event that must not stand without its record (a sign-in's session,
/// a step-up's raise): the error of the append, for [`crate::routes::not_audited`].
async fn audit_record(
    state: &Arc<AppState>,
    actor: AdminIdentity,
    tool: &'static str,
    decision: attenuo_core::Decision,
    reason: &'static str,
    arguments: Value,
) -> Result<uuid::Uuid, ApiError> {
    let state = state.clone();
    let now = state.now();
    let carry = crate::telemetry::Carry::capture();
    tokio::task::spawn_blocking(move || {
        crate::state::on_blocking_thread(|| {
            carry.run(|| {
                crate::routes::audit_platform(
                    &state,
                    &actor,
                    tool,
                    decision,
                    reason,
                    Vec::new(),
                    arguments,
                    now,
                )
            })
        })
    })
    .await
    .unwrap_or_else(|e| {
        Err(ApiError::internal(format!(
            "the audit append did not finish: {e}"
        )))
    })
}

/// [`audit_event`] for an operator's action that stands, whose record is also of use when it
/// cannot be written. An `unfinished` action did a part of its work and then failed: its record
/// says so with its reason. When a key of the audit log fails the record (ADR-0040), and at any
/// failure for an `unfinished` action, the record it would have had goes to the log whole and the
/// action is counted ([`crate::routes::log_unaudited`]). Every other failure is logged as
/// [`audit_event`] does.
async fn audit_standing(
    state: &Arc<AppState>,
    actor: AdminIdentity,
    tool: &'static str,
    arguments: Value,
    unfinished: bool,
) -> Option<uuid::Uuid> {
    let state = state.clone();
    let now = state.now();
    let carry = crate::telemetry::Carry::capture();
    tokio::task::spawn_blocking(move || {
        crate::state::on_blocking_thread(|| {
            carry.run(|| append_standing(&state, &actor, tool, arguments, unfinished, now))
        })
    })
    .await
    .unwrap_or_else(|e| {
        let detail = format!("the audit append did not finish: {e}");
        tracing::error!(tool, error = ?detail, "console sign-in event was not audited");
        None
    })
}

/// The append of [`audit_standing`], in the platform's chain.
fn append_standing(
    state: &AppState,
    actor: &AdminIdentity,
    tool: &'static str,
    arguments: Value,
    unfinished: bool,
    now: time::OffsetDateTime,
) -> Option<uuid::Uuid> {
    use attenuo_audit::AuditError;
    let record = crate::routes::admin_record(
        actor,
        tool,
        attenuo_core::Decision::Allow,
        if unfinished {
            crate::routes::REASON_ADMIN_ACTION_UNFINISHED
        } else {
            crate::routes::REASON_ADMIN_ACTION
        },
        Vec::new(),
        arguments.clone(),
        now,
    );
    let id = record.id;
    let logged = serde_json::to_string(&record).unwrap_or_default();
    let chain = crate::routes::platform_audit(state).and_then(|audit| {
        crate::routes::refuse_platform_tool_elsewhere(state, &audit, tool)?;
        Ok(audit)
    });
    let appended = match chain {
        // A request's record, so no takeover holds it back (`crate::cluster_status::hold`).
        Ok(audit) => state
            .metrics
            .time_audit_append(|| attenuo_audit::AuditSink::append(audit.as_ref(), record)),
        Err(e) if unfinished => Err(AuditError::Storage(e.detail)),
        Err(e) => {
            tracing::error!(tool, error = ?e.detail, "console sign-in event was not audited");
            return None;
        }
    };
    match appended {
        Ok(_) => return Some(id),
        Err(e) if unfinished || matches!(e, AuditError::Sealing { .. }) => {
            crate::routes::log_unaudited(&state.metrics, actor, tool, &arguments, &logged, &e);
        }
        Err(e) => {
            let e = ApiError::from(e);
            tracing::error!(tool, error = ?e.detail, "console sign-in event was not audited");
        }
    }
    None
}

/// Run `work`, what a route writes to the session store and then records, to its end: it is a
/// task of its own, under the scope and the span of the request, so it goes on when the
/// request's handler is dropped (the client went away). A panic of it is the caller's.
async fn to_the_end<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    let scope = crate::cluster::Scope::current();
    let work = tracing::Instrument::in_current_span(crate::cluster::scoped(scope, work));
    match tokio::spawn(work).await {
        Ok(done) => done,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Nothing cancels the task but the end of the runtime, which ends this one too.
            Err(_) => std::future::pending().await,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// What the sign-in routes share.
#[derive(Clone)]
pub struct Ctx {
    /// The server.
    pub state: Arc<AppState>,
    /// Console sign-in.
    pub oidc: Arc<ConsoleOidc>,
}

/// The sign-in routes of the console listener: login, callback, logout and step-up.
pub fn routes(ctx: Ctx) -> Router {
    Router::new()
        // Literal paths: the route scans of `cluster` and `forwarded` read them.
        .route("/admin/ui/login", get(login))
        .route("/admin/ui/callback", get(callback))
        .route("/admin/ui/logout", post(logout))
        .route("/admin/ui/step-up", post(step_up))
        .with_state(ctx)
}

/// `GET /admin/ui/login`. See the module docs.
pub async fn login(State(ctx): State<Ctx>, req: Request) -> Response {
    // The TCP peer the listener accepted, as the other per-address limits read it; never a
    // header (`X-Forwarded-For` and the like play no part). Behind a proxy every sign-in has
    // the proxy's address.
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0);
    match start_login(&ctx, crate::limits::peer_key(peer)).await {
        Ok(resp) => resp,
        Err(r) => r.into_api().into_response(),
    }
}

async fn start_login(ctx: &Ctx, client: String) -> Result<Response, Refusal> {
    let (url, binding) = begin_sign_in(ctx, client, None).await?;
    let location = HeaderValue::from_str(&url).map_err(|_| Refusal::IdpUnavailable)?;
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, location);
    resp.headers_mut()
        .append(header::SET_COOKIE, login_cookie(&binding));
    Ok(resp)
}

/// Keep a sign-in in progress and build the provider's authorization URL. `step_up` names the
/// session (the SHA-256 of its id) a step-up is for: the login cookie's value is then the
/// login secret, a `.` and that digest in base64url, and the store keeps the SHA-256 of the
/// whole value, so the session cannot be changed after the start; the request asks the
/// provider for a new sign-in (`prompt=login`, `max_age=0`) and `step_up_acr`. The URL and
/// the login cookie's value.
async fn begin_sign_in(
    ctx: &Ctx,
    client: String,
    step_up: Option<[u8; 32]>,
) -> Result<(String, String), Refusal> {
    let d = ctx.oidc.discovery().await?;
    let state = b64(&random32());
    let binding = match step_up {
        None => b64(&random32()),
        Some(session) => format!("{}.{}", b64(&random32()), b64(&session)),
    };
    let (nonce, verifier) = derived(&binding);
    let now = ctx.state.now().unix_timestamp();
    let displaced = ctx
        .oidc
        .sessions
        .put_login(
            ConsoleLogin {
                state_sha256: sha256(state.as_bytes()),
                binding_sha256: sha256(binding.as_bytes()),
                client,
                created_at: now,
                expires_at: now + LOGIN_TTL_SECONDS,
            },
            now,
        )
        .await?;
    if displaced > 0 {
        tracing::info!(
            displaced,
            "console sign-in: older sign-ins in progress gave way (the per-address or the total \
             bound)"
        );
    }
    let challenge = b64(&sha256(verifier.as_bytes()));
    let mut url =
        reqwest::Url::parse(&d.authorization_endpoint).map_err(|_| Refusal::IdpUnavailable)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &ctx.oidc.section.client_id)
            .append_pair("redirect_uri", &ctx.oidc.section.redirect_uri)
            .append_pair("scope", &ctx.oidc.section.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if step_up.is_some() {
            q.append_pair("prompt", "login").append_pair("max_age", "0");
            if let Some(acr) = &ctx.oidc.section.step_up_acr {
                q.append_pair("acr_values", acr);
            }
        }
    }
    Ok((url.to_string(), binding))
}

/// `POST /admin/ui/step-up`: with the session cookie and the CSRF rules of [`console_auth`],
/// start a step-up of that session (see the module docs). Answers
/// `{"authorization_url": <url>}` and sets the login cookie; the page navigates to the URL.
pub async fn step_up(State(ctx): State<Ctx>, req: Request) -> Response {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0);
    let now = ctx.state.now().unix_timestamp();
    let (_, session, _) =
        match session_of(&ctx.state, &ctx.oidc, request_parts(&req), now, false).await {
            Ok(s) => s,
            Err(refused) => return refused.answer,
        };
    match begin_sign_in(&ctx, crate::limits::peer_key(peer), Some(session.id_sha256)).await {
        Ok((url, binding)) => {
            let mut resp = Json(json!({ "authorization_url": url })).into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, login_cookie(&binding));
            resp
        }
        Err(r) => r.into_api().into_response(),
    }
}

/// The query of the provider's redirect to the callback.
#[derive(Debug, Default, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    /// RFC 9207: when present, the issuer that answered.
    iss: Option<String>,
}

/// `GET /admin/ui/callback`. See the module docs. Every answer clears the login cookie.
pub async fn callback(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let mut resp = match finish_login(&ctx, &headers, q).await {
        Ok(resp) => resp,
        Err(r) => {
            tracing::info!(reason = r.code(), "console sign-in refused");
            r.into_api().into_response()
        }
    };
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_login_cookie());
    resp
}

async fn finish_login(
    ctx: &Ctx,
    headers: &HeaderMap,
    q: CallbackQuery,
) -> Result<Response, Refusal> {
    let oidc = &ctx.oidc;
    let now = ctx.state.now();
    // `state` first, so that an `error` answer also uses up its sign-in.
    let pending = match q.state.as_deref() {
        Some(s) if !s.is_empty() => {
            oidc.sessions
                .take_login(sha256(s.as_bytes()), now.unix_timestamp())
                .await?
        }
        _ => None,
    };
    // The provider's `error` is never shown or logged: only that there was one.
    if q.error.is_some() {
        return Err(Refusal::IdpError);
    }
    let pending = pending.ok_or(Refusal::StateInvalid)?;
    let secret = cookie(headers, LOGIN_COOKIE)
        .filter(|v| constant_time_eq(&sha256(v.as_bytes()), &pending.binding_sha256))
        .ok_or(Refusal::StateInvalid)?;
    // A step-up's cookie names its session after a `.`; the digest just checked covers it.
    let step_up = match secret.split_once('.') {
        None => None,
        Some((_, session)) => Some(cookie_bytes(session).ok_or(Refusal::StateInvalid)?),
    };
    let (nonce, verifier) = derived(secret);
    if q.iss
        .as_deref()
        .is_some_and(|iss| iss != oidc.section.issuer)
    {
        return Err(Refusal::IdpError);
    }
    let code = q
        .code
        .filter(|c| !c.is_empty())
        .ok_or(Refusal::StateInvalid)?;
    let d = oidc.discovery().await?;
    let id_token = oidc.redeem(&d, &code, &verifier).await?;
    let verified = oidc
        .verifier
        .verify_approval(&id_token, Some(&oidc.section.client_id), "", now)
        .await
        .map_err(|e| match e {
            IntakeError::JwksUnavailable { detail: m, .. } => {
                idp_warn(
                    "keys",
                    &oidc.section.issuer,
                    &m,
                    "console sign-in: the provider's keys are unavailable",
                );
                Refusal::IdpUnavailable
            }
            e => {
                warn_unusable_id_token(&REFUSED_ID_TOKEN_LOG, &oidc.section.issuer, &e);
                Refusal::IdTokenInvalid(e.description())
            }
        })?;
    let ctx = ctx.clone();
    to_the_end(
        async move { finish_verified(&ctx, &pending, step_up, &verified, &nonce, now).await },
    )
    .await
}

/// The rest of a callback, once the ID token verified: what it writes and records. No call to
/// the provider is made from here on.
async fn finish_verified(
    ctx: &Ctx,
    pending: &ConsoleLogin,
    step_up: Option<[u8; 32]>,
    verified: &crate::idp::VerifiedAssertion,
    nonce: &str,
    now: time::OffsetDateTime,
) -> Result<Response, Refusal> {
    let oidc = &ctx.oidc;
    let claims = &verified.claims;
    let nonce_ok = claims
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| constant_time_eq(n.as_bytes(), nonce.as_bytes()));
    let display = display_of(claims, &verified.subject);
    let operator = AdminIdentity {
        name: display.clone(),
        role: AdminRole::Viewer,
        scope: AdminScope::Unscoped,
        expires_at: None,
        sso: Some(Arc::new(SsoOperator {
            issuer: verified.issuer.clone(),
            sub: verified.subject.clone(),
            display: display.clone(),
        })),
        credential: None,
    };
    // A refusal after the provider's signature verified is audited; earlier ones, which
    // anyone can cause, are only logged.
    let refuse = |r: Refusal| {
        let args = json!({ "issuer": verified.issuer, "sub": verified.subject });
        let operator = operator.clone();
        async move {
            audit_event(
                &ctx.state,
                operator,
                "admin.console.login",
                attenuo_core::Decision::Deny,
                r.code(),
                args,
            )
            .await;
            r
        }
    };
    if !nonce_ok {
        return Err(refuse(Refusal::IdTokenInvalid("nonce_mismatch")).await);
    }
    if let Some(session) = step_up {
        return finish_step_up(ctx, session, pending, verified, operator.clone()).await;
    }
    // Absent, the session has none and no step-up action; present, it must be a number.
    let auth_time = match crate::idp::optional_numeric_date(claims, "auth_time") {
        Ok(t) => t,
        Err(crate::idp::NotANumericDate) => {
            return Err(refuse(Refusal::IdTokenInvalid("auth_time_invalid")).await);
        }
    };
    let now_s = now.unix_timestamp();
    // Not ahead of the clock by more than the leeway, as at a step-up: the step-up gate would
    // otherwise read a sign-in from a clock ahead as recent for longer.
    if auth_time.is_some_and(|t| auth_time_ahead(t, now_s)) {
        return Err(refuse(Refusal::IdTokenInvalid("auth_time_in_the_future")).await);
    }
    let external_id = match oidc.account_of(claims) {
        Ok(id) => id,
        Err(r) => return Err(refuse(r).await),
    };
    let roles = oidc.roles();
    let kept = mapped_claims(&roles::claims_read(&ctx.state, &roles), claims);
    warn_unverified_email(
        &ctx.state,
        &roles,
        &kept,
        &verified.issuer,
        &verified.subject,
    );
    let mapped = roles::session_roles(&ctx.state, &roles, &kept);
    let Some(role) = mapped.highest() else {
        return Err(refuse(Refusal::NoRole).await);
    };
    // Roles from tenant files only: such sessions stop short of the cap (see `tenant_share`).
    let tenant_only = ctx.state.tenancy().is_some() && !mapped.from_platform_config();
    let id = random32();
    let csrf = csrf_token_of(&id);
    let id_sha256 = sha256(&id);
    let session = ConsoleSession {
        id_sha256,
        issuer: verified.issuer.clone(),
        subject: verified.subject.clone(),
        display,
        claims: kept,
        role: role.as_str().to_owned(),
        csrf_sha256: sha256(csrf.as_bytes()),
        auth_time,
        acr: claims.get("acr").and_then(Value::as_str).map(str::to_owned),
        created_at: now_s,
        last_seen: now_s,
        expires_at: now_s
            + i64::try_from(oidc.section.session_max_hours * 3600).unwrap_or(i64::MAX / 2),
        external_id,
        client_id: Some(oidc.section.client_id.clone()),
    };
    let who = identity_of(&session, role);
    // With the taken sign-in, in one transaction: a revocation since the take cancelled it.
    let ended = match oidc
        .sessions
        .finish(pending.state_sha256, session, now_s, tenant_only)
        .await
    {
        Ok(ended) => ended,
        Err(
            SessionStoreError::Store(detail)
            | SessionStoreError::Unreadable(detail)
            | SessionStoreError::KeysWithdrawn(detail),
        ) => {
            // The commit may have happened all the same (an error at the commit, on Postgres):
            // look, and record what is true. Unknown and not removable: no record at all.
            tracing::error!(detail = ?detail, "console sign-in: the session store failed");
            match oidc.sessions.touch(id_sha256, now_s).await {
                Ok(Some(_)) => 0,
                Ok(None) => return Err(refuse(Refusal::Store).await),
                Err(_) => {
                    if oidc.sessions.delete(id_sha256).await.is_err() {
                        tracing::error!(
                            "console sign-in: whether the session was made is unknown and it \
                             could not be removed; no record is written (its cookie was never \
                             sent, so no browser holds it)"
                        );
                        return Err(Refusal::Store);
                    }
                    return Err(refuse(Refusal::Store).await);
                }
            }
        }
        Err(e) => {
            if e == SessionStoreError::TenantShareFull {
                ctx.state.metrics.console_tenant_share_refused();
            }
            return Err(refuse(Refusal::from(e)).await);
        }
    };
    if ended > 0 {
        tracing::info!(
            ended,
            "console sign-in: the account's least recently used sessions ended (at most {} \
             per account)",
            MAX_SESSIONS_PER_SUBJECT
        );
    }
    // The session stands only with its record: when the record cannot be written, the session
    // is deleted (its cookie was never sent) and the answer is `admin_action_not_audited`.
    if let Err(e) = audit_record(
        &ctx.state,
        who.clone(),
        "admin.console.login",
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        json!({ "issuer": verified.issuer, "sub": verified.subject, "role": role }),
    )
    .await
    {
        if let Err(d) = oidc.sessions.delete(id_sha256).await {
            tracing::error!(
                error = %d,
                "console sign-in: the session without its record could not be deleted (its \
                 cookie was never sent, so no browser holds it; the maintenance pass ends it)"
            );
        }
        return Ok(crate::routes::not_audited("admin.console.login", &e).into_response());
    }
    tracing::info!(
        issuer = %verified.issuer,
        sub = ?verified.subject,
        display = ?who.name,
        role = %role,
        subject = %who.subject(),
        "console sign-in"
    );
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::LOCATION,
        HeaderValue::from_str(&oidc.checked.ui_path).map_err(|_| Refusal::Store)?,
    );
    h.append(header::SET_COOKIE, session_cookie(&b64(&id)));
    Ok(resp)
}

/// The bound on the lines of [`idp_warn`].
static IDP_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Log that the console's identity provider `issuer` failed (`what`, a fixed key) with
/// `detail`. Each sign-in that reaches the provider while it fails would write one, at the
/// pace of whoever opens the sign-in page: a warn line a minute per kind and issuer, with the
/// count left out, and the rest at debug ([`idp_warn_at`]).
fn idp_warn(what: &'static str, issuer: &str, detail: &dyn std::fmt::Debug, message: &'static str) {
    idp_warn_at(&IDP_LOG, Instant::now(), what, issuer, detail, message);
}

/// [`idp_warn`] with `limit` at `now`. The key is `what` and the issuer of the configuration,
/// so one provider's outage does not hide another's, and the keys are few.
fn idp_warn_at(
    limit: &attenuo_core::log_limit::LogLimit,
    now: Instant,
    what: &'static str,
    issuer: &str,
    detail: &dyn std::fmt::Debug,
    message: &'static str,
) {
    match limit.allow_at(&format!("{what}\0{issuer}"), now) {
        Some(suppressed) => {
            tracing::warn!(issuer = ?issuer, detail = ?detail, suppressed, "{message}");
        }
        None => tracing::debug!(issuer = ?issuer, detail = ?detail, "{message}"),
    }
}

/// Is an ID token's `auth_time` ahead of the server's clock (`now`, in seconds) by more than
/// [`CLOCK_STEP_SECONDS`]? Such a sign-in is refused: the step-up gate would read a sign-in
/// from a clock ahead as recent for longer.
fn auth_time_ahead(auth_time: i64, now: i64) -> bool {
    auth_time > now.saturating_add(CLOCK_STEP_SECONDS)
}

/// Is the `auth_time` of a step-up's ID token fresh: no older than the step-up's start
/// (`started`) and not ahead of `now`, each with [`CLOCK_STEP_SECONDS`] of leeway?
fn step_up_fresh(auth_time: i64, started: i64, now: i64) -> bool {
    auth_time >= started.saturating_sub(CLOCK_STEP_SECONDS) && !auth_time_ahead(auth_time, now)
}

/// The rest of a step-up's callback, after the ID token and its `nonce` verified: the ID token
/// must have an `auth_time` no older than the step-up's start (`pending.created_at`, with
/// [`CLOCK_STEP_SECONDS`] of leeway) and not ahead of the server's clock by more, the `acr` of
/// `step_up_acr` when it is set, and the issuer and `sub` of `session`. Its claims are mapped to
/// a role with the mappings in force: none ends the session ([`Refusal::StepUpNoRole`]);
/// otherwise the session takes the new claims, role, `auth_time` and `acr` in the transaction
/// that uses up the taken sign-in, so a lowered role is in force from the next request. Makes
/// no new session and sets no session cookie: the browser keeps its own. Every refusal is
/// audited (the provider's signature verified), a store fault included.
async fn finish_step_up(
    ctx: &Ctx,
    session: [u8; 32],
    pending: &ConsoleLogin,
    verified: &crate::idp::VerifiedAssertion,
    operator: AdminIdentity,
) -> Result<Response, Refusal> {
    let started = pending.created_at;
    let refuse = |r: Refusal| {
        let args = json!({ "issuer": verified.issuer, "sub": verified.subject });
        let operator = operator.clone();
        async move {
            audit_event(
                &ctx.state,
                operator,
                "admin.console.step_up",
                attenuo_core::Decision::Deny,
                r.code(),
                args,
            )
            .await;
            r
        }
    };
    let oidc = &ctx.oidc;
    let now = ctx.state.now().unix_timestamp();
    let claims = &verified.claims;
    let Some(auth_time) = crate::idp::numeric_date(claims, "auth_time") else {
        return Err(refuse(Refusal::StepUpAuthTimeMissing).await);
    };
    if !step_up_fresh(auth_time, started, now) {
        return Err(refuse(Refusal::StepUpNotFresh).await);
    }
    let acr = claims.get("acr").and_then(Value::as_str);
    if let Some(want) = &oidc.section.step_up_acr {
        if acr != Some(want.as_str()) {
            return Err(refuse(Refusal::StepUpAcrMismatch).await);
        }
    }
    let external_id = match oidc.account_of(claims) {
        Ok(id) => id,
        Err(r) => return Err(refuse(r).await),
    };
    // The role from the step-up's own claims and the mappings in force, not the claims kept
    // at the first sign-in: someone removed from a group at the provider since is not raised.
    let roles = oidc.roles();
    let kept = mapped_claims(&roles::claims_read(&ctx.state, &roles), claims);
    warn_unverified_email(
        &ctx.state,
        &roles,
        &kept,
        &verified.issuer,
        &verified.subject,
    );
    let role = roles::session_roles(&ctx.state, &roles, &kept).highest();
    let grant = role.map(|r| (kept.clone(), r.as_str().to_owned()));
    let acr = acr.map(str::to_owned);
    let raised = oidc
        .sessions
        .step_up(
            session,
            pending.state_sha256,
            verified.issuer.clone(),
            verified.subject.clone(),
            auth_time,
            acr.clone(),
            grant.clone(),
            external_id.clone(),
            now,
        )
        .await;
    let allow_args = json!({
        "issuer": verified.issuer,
        "sub": verified.subject,
        "auth_time": auth_time,
        "acr": acr,
        "role": role,
    });
    // The raise stands only with its record: raised first, then recorded, and undone when the
    // record cannot be written (the session store and the audit log are separate stores).
    let record_raise = || {
        audit_record(
            &ctx.state,
            operator.clone(),
            "admin.console.step_up",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            allow_args.clone(),
        )
    };
    let undo = match raised {
        Ok(StepUp::Raised { undo }) => Some(undo),
        Ok(StepUp::OtherAccount) => return Err(refuse(Refusal::StepUpSubjectMismatch).await),
        Ok(StepUp::Gone) => return Err(refuse(Refusal::StepUpSessionGone).await),
        // The store ended the session with either answer: the page's next request finds none
        // and shows the sign-in, as after `NoRole`.
        Ok(StepUp::AccountUnknown) => return Err(refuse(Refusal::AccountUnknown).await),
        Ok(StepUp::AccountInactive) => return Err(refuse(Refusal::AccountInactive).await),
        Ok(StepUp::NoRole) => {
            tracing::info!(
                issuer = %verified.issuer,
                sub = ?verified.subject,
                "console session ended at a step-up: the new ID token maps to no role"
            );
            return Err(refuse(Refusal::StepUpNoRole).await);
        }
        Ok(StepUp::SignInGone) => return Err(refuse(Refusal::StateInvalid).await),
        Err(
            SessionStoreError::Store(detail)
            | SessionStoreError::Unreadable(detail)
            | SessionStoreError::KeysWithdrawn(detail),
        ) => {
            // The commit may have happened all the same (an error at the commit, on Postgres):
            // never a deny for a raise that may stand. Look at the session: one that holds
            // this raise is recorded, and any other ends, whatever it holds. Another step-up
            // may have written over this raise and put it back when it is undone itself, and
            // a commit still under way is not seen yet, so what is there now cannot say that
            // this raise will not stand. What cannot be ended has no record.
            tracing::error!(detail = ?detail, "console step-up: the session store failed");
            let ours = |s: &ConsoleSession| {
                s.issuer == verified.issuer
                    && s.subject == verified.subject
                    && (external_id.is_none() || s.external_id == external_id)
                    && s.auth_time.is_some_and(|t| t >= auth_time)
                    && s.acr == acr
                    && grant
                        .as_ref()
                        .is_some_and(|(c, r)| s.claims == *c && s.role == *r)
            };
            match oidc.sessions.touch(session, now).await {
                Ok(Some(s)) if ours(&s) => None,
                Ok(None) => return Err(refuse(Refusal::Store).await),
                Ok(Some(_)) | Err(_) => {
                    if oidc.sessions.delete(session).await.is_err() {
                        tracing::error!(
                            "console step-up: whether the session was raised is unknown and it \
                             could not be ended; no record is written"
                        );
                        return Err(Refusal::Store);
                    }
                    return Err(refuse(Refusal::Store).await);
                }
            }
        }
        Err(e) => return Err(refuse(Refusal::from(e)).await),
    };
    if let Err(e) = record_raise().await {
        match (undo, grant) {
            (Some(undo), Some(grant)) => {
                match oidc
                    .sessions
                    .undo_step_up(session, auth_time, acr.clone(), grant, undo)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        // Gone, or another step-up wrote over this raise, and would put it
                        // back when it is undone itself: the session is not kept.
                        tracing::warn!(
                            "console step-up without its record: the session ended or changed \
                             since, so it cannot be put back; ending the session"
                        );
                        end_unrecorded(oidc, session).await;
                    }
                    Err(u) => {
                        tracing::error!(error = %u, "console step-up without its record: the undo failed; ending the session");
                        end_unrecorded(oidc, session).await;
                    }
                }
            }
            // Raised as the session store's second look found it: nothing to put back from,
            // so the session ends.
            _ => end_unrecorded(oidc, session).await,
        }
        return Ok(crate::routes::not_audited("admin.console.step_up", &e).into_response());
    }
    tracing::info!(
        issuer = %verified.issuer,
        sub = ?verified.subject,
        auth_time,
        "console step-up"
    );
    let back = format!("{}?{STEP_UP_DONE_QUERY}", oidc.checked.ui_path);
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&back).map_err(|_| Refusal::Store)?,
    );
    Ok(resp)
}

/// End the session keyed by `session` whose raise has no record and cannot be undone; a
/// failure is logged.
async fn end_unrecorded(oidc: &ConsoleOidc, session: [u8; 32]) {
    if let Err(e) = oidc.sessions.delete(session).await {
        tracing::error!(
            error = %e,
            "console step-up without its record: the session could not be ended"
        );
    }
}

/// `POST /admin/ui/logout`: the CSRF rules of [`console_auth`], then the session is deleted
/// and the cookie cleared. A session that cannot be opened on an encrypted platform is deleted
/// too, by the digest of its id, with no key: its record then names no account
/// ([`AdminIdentity::subject`]). Answers `{"end_session_url": <url> | null}`: the
/// provider's `end_session_endpoint` with `client_id` and `post_logout_redirect_uri` (the
/// console's page), when the provider advertises one.
pub async fn logout(State(ctx): State<Ctx>, req: Request) -> Response {
    let now = ctx.state.now().unix_timestamp();
    let parts = request_parts(&req);
    let headers = parts.0.clone();
    let (id, who, account) = match session_of(&ctx.state, &ctx.oidc, parts, now, false).await {
        Ok((id, session, roles)) => (
            id,
            identity_of(&session, roles.highest().unwrap_or(AdminRole::Viewer)),
            json!({ "issuer": session.issuer, "sub": session.subject }),
        ),
        Err(refused) => {
            let Some(id) = refused.unopened else {
                return refused.answer;
            };
            // The token is derived from the session id, so the check needs nothing stored.
            let csrf = sha256(csrf_token_of(&id).as_bytes());
            if let Err(resp) = check_csrf(&headers, false, &csrf) {
                return *resp;
            }
            tracing::warn!(
                "console logout: the session is ended though it cannot be opened, so the record \
                 of its logout names no account"
            );
            (
                id,
                AdminIdentity::unknown_sso(),
                json!({ "issuer": null, "sub": null }),
            )
        }
    };
    let writing = ctx.clone();
    let ended = to_the_end(async move {
        writing.oidc.sessions.delete(sha256(&id)).await?;
        // The logout stands, with its record or without.
        audit_standing(&writing.state, who, LOGOUT_TOOL, account, false).await;
        Ok::<_, SessionStoreError>(())
    })
    .await;
    if let Err(e) = ended {
        return Refusal::from(e).into_api().into_response();
    }
    let end = match ctx.oidc.discovery().await {
        Ok(d) => d.end_session_endpoint.as_deref().and_then(|e| {
            let mut url = reqwest::Url::parse(e).ok()?;
            url.query_pairs_mut()
                .append_pair("client_id", &ctx.oidc.section.client_id)
                .append_pair(
                    "post_logout_redirect_uri",
                    &format!("{}{}", ctx.oidc.checked.origin, ctx.oidc.checked.ui_path),
                );
            Some(url.to_string())
        }),
        Err(_) => None,
    };
    let mut resp = Json(json!({ "end_session_url": end })).into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_session_cookie());
    resp
}

/// What [`session_of`] reads of a request: its headers, whether it is a read (`GET` or
/// `HEAD`), and whether it is `GET /admin/whoami`. Taken first, so that no reference to the
/// request (which is not `Sync`) is held across the store's await.
fn request_parts(req: &Request) -> (HeaderMap, bool, bool) {
    let read = req.method() == Method::GET || req.method() == Method::HEAD;
    let whoami = read
        && req
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|p| p.as_str() == WHOAMI);
    (req.headers().clone(), read, whoami)
}

/// The refusal of [`session_of`].
struct Refused {
    /// What the request is answered.
    answer: Response,
    /// The session id (the cookie's 32 bytes) when there is such a session and only its sealed
    /// values stand in the way: they cannot be opened, for now or at all. The `Origin` and JSON
    /// rules have passed then and the CSRF token was not checked. Every use of the session is
    /// answered with `answer`; [`logout`] needs nothing that is sealed.
    unopened: Option<[u8; 32]>,
}

impl From<Response> for Box<Refused> {
    fn from(answer: Response) -> Self {
        Box::new(Refused {
            answer,
            unopened: None,
        })
    }
}

/// The session the request's cookie names, with the session id (the cookie's 32 bytes) and its
/// roles under the mappings in force ([`roles::session_roles`]), after the Origin and JSON
/// rules for its method and, unless `csrf_later`, the CSRF rule ([`check_csrf`]); or the
/// refusal (boxed: a `Response` is large).
async fn session_of(
    state: &AppState,
    oidc: &ConsoleOidc,
    (headers, read, whoami): (HeaderMap, bool, bool),
    now: i64,
    csrf_later: bool,
) -> Result<([u8; 32], ConsoleSession, SessionRoles), Box<Refused>> {
    let headers = &headers;
    let refuse = |e: ApiError| Box::<Refused>::from(e.into_response());
    if !read {
        // Before the store is asked: a request from another origin learns nothing.
        let origin_ok = headers
            .get(header::ORIGIN)
            .is_some_and(|o| o.as_bytes() == oidc.checked.origin.as_bytes());
        if !origin_ok {
            return Err(refuse(ApiError::new(
                StatusCode::FORBIDDEN,
                "console_origin_mismatch",
                "a request with the console session must come from the console's own origin",
            )));
        }
        if !crate::admin_ui::is_json(headers) {
            return Err(refuse(crate::admin_ui::not_json()));
        }
    }
    let id = cookie(headers, SESSION_COOKIE).and_then(cookie_bytes);
    let found = match id {
        Some(id) => match oidc.sessions.touch(sha256(&id), now).await {
            Ok(s) => s.map(|s| (id, s)),
            Err(e) => {
                let sealed = matches!(
                    e,
                    SessionStoreError::KeysUnavailable(_)
                        | SessionStoreError::KeysWithdrawn(_)
                        | SessionStoreError::Unreadable(_)
                );
                return Err(Box::new(Refused {
                    answer: Refusal::from(e).into_api().into_response(),
                    unopened: sealed.then_some(id),
                }));
            }
        },
        None => None,
    };
    // The roles from the kept claims and the mappings in force: none anywhere ends the session.
    let found = match found {
        Some((id, session)) => match roles::session_roles(state, &oidc.roles(), &session.claims) {
            roles if roles.highest().is_some() => Some((id, session, roles)),
            _ => {
                tracing::info!(
                    issuer = %session.issuer,
                    sub = ?session.subject,
                    "console session ended: its claims map to no role under the mappings in \
                     force"
                );
                if let Err(e) = oidc.sessions.delete(session.id_sha256).await {
                    return Err(refuse(Refusal::from(e).into_api()));
                }
                None
            }
        },
        None => None,
    };
    let Some((id, session, role)) = found else {
        let mut resp = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "console_session_invalid",
            "no live console session; sign in again",
        )
        .into_response();
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_session_cookie());
        return Err(resp.into());
    };
    if !csrf_later {
        check_csrf(headers, whoami, &session.csrf_sha256)
            .map_err(|resp| Box::<Refused>::from(*resp))?;
    }
    Ok((id, session, role))
}

/// 403 `console_csrf_mismatch` unless the request carries in `X-Attenuo-CSRF` the session's CSRF
/// token, whose SHA-256 is `csrf_sha256`; `GET /admin/whoami`, which answers the token, needs none.
fn check_csrf(
    headers: &HeaderMap,
    whoami: bool,
    csrf_sha256: &[u8; 32],
) -> Result<(), Box<Response>> {
    if whoami {
        return Ok(());
    }
    let csrf_ok = headers
        .get(CSRF_HEADER)
        .is_some_and(|v| constant_time_eq(&sha256(v.as_bytes()), csrf_sha256));
    if csrf_ok {
        return Ok(());
    }
    Err(Box::new(
        ApiError::new(
            StatusCode::FORBIDDEN,
            "console_csrf_mismatch",
            "a request with the console session must carry its CSRF token in \
             X-Attenuo-CSRF (GET /admin/whoami answers it)",
        )
        .into_response(),
    ))
}

/// How a console request authenticated, in its extensions when sign-in is on.
#[derive(Debug, Clone)]
pub enum ConsoleAuth {
    /// An admin bearer (break-glass while sign-in is on).
    Token,
    /// The session cookie, with the session's CSRF token for `GET /admin/whoami`.
    Session {
        /// The CSRF token.
        csrf: String,
        /// `auth_time` of the sign-in.
        auth_time: Option<i64>,
        /// `acr` of the sign-in.
        acr: Option<String>,
    },
}

/// Middleware on the console's admin routes when sign-in is on, in place of
/// [`crate::routes::admin::require_admin`]. See the module docs.
pub async fn console_auth(State(ctx): State<Ctx>, mut req: Request, next: Next) -> Response {
    if req.headers().contains_key(header::AUTHORIZATION) {
        if !ctx.oidc.allow_token_login() {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "console_token_login_disabled",
                "token login is off on the console ([admin_ui.oidc] allow_token_login = \
                 false); sign in, or use the admin API with the CLI",
            )
            .into_response();
        }
        // As the admin API: under `/t/{tenant}/admin/` the platform's credentials and that
        // tenant's operators are tried, and a token that is none of them answers as an
        // unknown tenant; without a prefix, the platform's alone.
        let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
        let routed = prefixed.then_some(&tenant);
        let identity =
            match authenticate_bearer(&ctx.state, req.headers(), req.extensions(), routed) {
                Ok(i) => i,
                Err(resp) => return *resp,
            };
        if let Err(resp) = check_scope(&ctx.state, &identity, &req) {
            return *resp;
        }
        if let Err(resp) = check_role(&identity, &req) {
            return *resp;
        }
        let login = req.method() == Method::GET
            && req
                .extensions()
                .get::<MatchedPath>()
                .is_some_and(|p| p.as_str() == WHOAMI);
        if login {
            ctx.state.metrics.console_token_login();
            tracing::warn!(
                operator = %identity.name,
                "console login with an admin token while console sign-in is on (break-glass)"
            );
        }
        req.extensions_mut().insert(identity);
        req.extensions_mut().insert(ConsoleAuth::Token);
        return next.run(req).await;
    }
    if cookie(req.headers(), SESSION_COOKIE).is_none() {
        // As the admin API answers a request with no credential.
        return match authenticate_bearer(&ctx.state, req.headers(), req.extensions(), None) {
            Err(resp) => *resp,
            Ok(_) => ApiError::internal("a request without a bearer authenticated").into_response(),
        };
    }
    let now = ctx.state.now().unix_timestamp();
    // Under another tenant's prefix, whether the session reaches that tenant is decided first,
    // from a read that writes nothing: a cookie of no live session, or a session with no role
    // there, answers as a tenant that does not exist, whatever else is wrong with the request
    // (`Origin`, content type, CSRF token). Only a session that reaches the tenant gets those
    // rules' answers, and only then is the session touched. No handler runs before every
    // check below has passed.
    if let Some(cookie_id) = other_tenant_cookie(&req) {
        let found = match cookie_id {
            Some(id) => ctx.oidc.sessions.peek(sha256(&id), now).await,
            None => Ok(None),
        };
        if !reaches_routed_tenant(&ctx, &req, found) {
            return crate::tenancy::routes::tenant_unknown().into_response();
        }
    }
    let parts = request_parts(&req);
    let whoami = parts.2;
    // The CSRF token is checked after the scope: a session that does not reach the tenant of
    // the path answers as a tenant that does not exist, with or without the token. Nothing
    // runs for the request before both checks pass.
    let (id, session, roles) = match session_of(&ctx.state, &ctx.oidc, parts, now, true).await {
        Ok(s) => s,
        Err(refused) => return refused.answer,
    };
    // The identity for this route and the tenant of its path (the default without a prefix),
    // which the gate then checks as it checks a bearer's.
    let kind = crate::operators::route_scope(
        req.method(),
        req.extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    let term = ctx.state.leadership.serving();
    let at = ctx.state.now();
    let identity = roles::identity_for(
        &session,
        &roles,
        kind,
        &tenant,
        prefixed,
        ctx.state.tenancy().is_some(),
        |who, t| ctx.state.admin_access.live(who, t, at, term),
    );
    if let Err(resp) = check_scope(&ctx.state, &identity, &req) {
        return *resp;
    }
    if let Err(resp) = check_csrf(req.headers(), whoami, &session.csrf_sha256) {
        return *resp;
    }
    if let Err(resp) = check_role(&identity, &req) {
        return *resp;
    }
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    if is_step_up_route(req.method(), route.as_deref(), req.uri().query()) {
        if let Err(e) = require_recent(&ctx.oidc, session.auth_time, session.acr.as_deref(), now) {
            return e.into_response();
        }
    }
    req.extensions_mut().insert(identity);
    req.extensions_mut().insert(Arc::new(roles));
    req.extensions_mut().insert(ConsoleAuth::Session {
        csrf: csrf_token_of(&id),
        auth_time: session.auth_time,
        acr: session.acr,
    });
    next.run(req).await
}

/// Under the prefix of a tenant other than the default: `Some` with the session id the cookie
/// names (`None` when it is not a well-formed one). `None` without a prefix or under the
/// default tenant's, which the rest of [`console_auth`] answers as before.
fn other_tenant_cookie(req: &Request) -> Option<Option<[u8; 32]>> {
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    if !prefixed || tenant.is_default() {
        return None;
    }
    Some(cookie(req.headers(), SESSION_COOKIE).and_then(cookie_bytes))
}

/// Whether `found`, the session of `req`'s cookie read without a write
/// ([`sessions::Sessions::peek`]), reaches the tenant of `req`'s path. False for no live
/// session, a session whose claims map to no role, a session whose identity for this route
/// the scope check refuses, and a store fault (fail closed: the tenant answers as unknown, and
/// nothing was written).
fn reaches_routed_tenant(
    ctx: &Ctx,
    req: &Request,
    found: Result<Option<ConsoleSession>, SessionStoreError>,
) -> bool {
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    let session = match found {
        Ok(Some(s)) => s,
        Ok(None) => return false,
        Err(e) => {
            tracing::error!(error = %e, "console: the session store failed on a tenant route");
            return false;
        }
    };
    let roles = roles::session_roles(&ctx.state, &ctx.oidc.roles(), &session.claims);
    if roles.highest().is_none() {
        return false;
    }
    let kind = crate::operators::route_scope(
        req.method(),
        req.extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let term = ctx.state.leadership.serving();
    let at = ctx.state.now();
    let identity =
        roles::identity_for(&session, &roles, kind, &tenant, prefixed, true, |who, t| {
            ctx.state.admin_access.live(who, t, at, term)
        });
    check_scope(&ctx.state, &identity, req).is_ok()
}

/// Whether a request with `method` to the route template `route` and the query `query` needs
/// a recent sign-in: a route of [`STEP_UP_ROUTES`], or any route with a method other than `GET`
/// or `HEAD` that is not in [`STEP_UP_EXEMPT`] (fail closed: a new write is a step-up route
/// until someone exempts it). A route under the tenant prefix (`/t/<tenant>`) is matched
/// without it. `POST /admin/leases/revoke?preview=true`, the dry run, is not one: its query is
/// read with the parser of the handler, so the two agree, and a query that parser refuses
/// counts as no dry run. A request with no route template counts as one ([`console_auth`] runs
/// as a route layer, which axum calls only for a matched route, so that does not happen
/// there). A test holds the two lists complete, so that no route depends on this default.
pub fn is_step_up_route(method: &Method, route: Option<&str>, query: Option<&str>) -> bool {
    let Some(route) = route else {
        return true;
    };
    let route = route
        .strip_prefix("/t/")
        .and_then(|r| r.find('/').map(|i| &r[i..]))
        .unwrap_or(route);
    if STEP_UP_ROUTES
        .iter()
        .any(|(m, p)| *m == method.as_str() && *p == route)
    {
        if route == "/admin/leases/revoke" {
            let preview = Query::<crate::routes::admin::SelectorRevokeQuery>::parse(
                query.unwrap_or_default(),
            )
            .is_ok_and(|q| q.preview);
            return !preview;
        }
        return true;
    }
    if method == Method::GET || method == Method::HEAD {
        return false;
    }
    !STEP_UP_EXEMPT
        .iter()
        .any(|(m, p, _)| *m == method.as_str() && *p == route)
}

/// The step-up rule for a console session with `auth_time` and `acr` at `now`: `Ok` when its
/// sign-in is recent enough ([`ConsoleOidc::step_up_reason`]), else `401 step_up_required`.
/// The one place the rule is applied: the gate ([`console_auth`]) for the step-up routes, and
/// [`require_recent_for`] in a handler that needs it for some requests only.
///
/// # Errors
///
/// `401 step_up_required`, with the `step_up` member the page starts a step-up from.
pub fn require_recent(
    oidc: &ConsoleOidc,
    auth_time: Option<i64>,
    acr: Option<&str>,
    now: i64,
) -> Result<(), ApiError> {
    match oidc.step_up_reason(auth_time, acr, now) {
        None => Ok(()),
        Some(reason) => Err(step_up_required(oidc, reason)),
    }
}

/// [`require_recent`] for a handler that needs a recent sign-in for some requests only, whose
/// body the gate has not read: `POST /admin/approvals/{id}` with `decision: grant` (an
/// operator override of a held action; a decline needs none). `auth` is the request's
/// [`ConsoleAuth`]: a console session must have a recent sign-in; an admin bearer (on the
/// console or the admin API, where there is no `ConsoleAuth`) passes, as at the gate.
///
/// # Errors
///
/// `401 step_up_required`; 500 when a console session reached a server without sign-in.
pub fn require_recent_for(state: &AppState, auth: Option<&ConsoleAuth>) -> Result<(), ApiError> {
    let Some(ConsoleAuth::Session { auth_time, acr, .. }) = auth else {
        return Ok(());
    };
    let Some(oidc) = state.console_oidc() else {
        return Err(ApiError::internal(
            "a console session on a server without console sign-in",
        ));
    };
    require_recent(
        oidc,
        *auth_time,
        acr.as_deref(),
        state.now().unix_timestamp(),
    )
}

/// `401 step_up_required`, with what the page needs to start a step-up: `step_up: {"start":
/// "/admin/ui/step-up", "method": "POST", "max_age_seconds": N, "acr": <step_up_acr> | null,
/// "reason": "auth_time_missing" | "auth_time_too_old" | "acr_mismatch"}`.
fn step_up_required(oidc: &ConsoleOidc, reason: &'static str) -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "step_up_required",
        "this action needs a recent sign-in at the identity provider; sign in again (the \
         console does it for you) and retry",
    )
    .with_member(
        "step_up",
        json!({
            "start": STEP_UP_PATH,
            "method": "POST",
            "max_age_seconds": oidc.section.step_up_max_age_seconds,
            "acr": oidc.section.step_up_acr,
            "reason": reason,
        }),
    )
}

/// The body of `POST /admin/console/sessions/revoke`: one account (`sub`), or everyone
/// (`all`), never both (`RevokeBody::target`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBody {
    /// The account's `sub`.
    #[serde(default, deserialize_with = "not_null")]
    sub: Option<String>,
    /// The account's issuer; default the provider's, for a `null` too.
    #[serde(default, deserialize_with = "not_null")]
    issuer: Option<Option<String>>,
    /// `true`: every account.
    #[serde(default, deserialize_with = "not_null")]
    all: Option<bool>,
}

/// A member that is there, as `T` reads it, so a `null` is not a member left out: a body made
/// with an empty `sub` must not be read as one for everyone.
fn not_null<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Whose sessions a revocation ends.
enum RevokeTarget {
    /// The account `sub` of `issuer`.
    Account {
        /// Its issuer.
        issuer: String,
        /// Its `sub`.
        sub: String,
    },
    /// Everyone's.
    Everyone,
}

impl RevokeBody {
    /// Whose sessions the body names: exactly one of `sub` and `all: true`, and `issuer` only
    /// with `sub`. A body that names both, or neither, is refused rather than read as one of
    /// them.
    fn target(self, default_issuer: &str) -> Result<RevokeTarget, ApiError> {
        let invalid = |why: String| Err(ApiError::bad_request("invalid_request", why));
        match (self.sub, self.issuer, self.all) {
            (None, None, Some(true)) => Ok(RevokeTarget::Everyone),
            (Some(sub), issuer, None) => {
                let issuer = issuer
                    .flatten()
                    .unwrap_or_else(|| default_issuer.to_owned());
                for (name, v) in [("sub", &sub), ("issuer", &issuer)] {
                    if v.is_empty() || v.len() > MAX_REVOKE_FIELD || v.chars().any(char::is_control)
                    {
                        return invalid(format!(
                            "`{name}` must be 1 to {MAX_REVOKE_FIELD} bytes with no control \
                             character"
                        ));
                    }
                }
                Ok(RevokeTarget::Account { issuer, sub })
            }
            _ => invalid(
                "the body must be {\"sub\": \"...\"}, with an optional `issuer`, for one account, \
                 or {\"all\": true} for every account"
                    .into(),
            ),
        }
    }
}

/// `POST /admin/console/sessions/revoke` (role `admin`): body `{"sub": "...", "issuer": "..."}`
/// (`issuer` optional, the provider's by default) for one account, or `{"all": true}` for every
/// account. Deletes every sign-in in progress (a sign-in
/// does not name its account until its callback, so every one must start again) and every
/// console session of that account, or every one, from the store, in one transaction, so every
/// node refuses
/// the sessions from the next request on and a callback held back from before the revocation
/// makes no session. Writes an `admin.console.sessions.revoke` record on the platform's
/// chain. The revocation stands even when the record cannot be written (undoing it would be the
/// unsafe direction): the answer's `audit_id` is then `null`. One that fails after it ended some
/// of the sessions, which only an encrypted platform does, gets its record too, with the
/// reason `admin_action_unfinished`; when that one cannot be written it is in the server's log
/// whole, and is counted. Answers `{"issuer", "sub",
/// "revoked": <live sessions ended>, "sign_ins_cancelled": <sign-ins in progress deleted>,
/// "audit_id"}`, with `"all": true` in place of `issuer` and `sub` for every account. Without
/// console sign-in: 404 `not_found`. For a console session this is a
/// step-up route ([`STEP_UP_ROUTES`]). One caller (its subject, a bearer or a console session
/// alike) makes at most [`REVOCATIONS_PER_MINUTE`] revocations a minute: each cancels every
/// sign-in in progress, so this keeps the route from being used to stop everyone signing in.
///
/// # Errors
///
/// 404 `not_found` without console sign-in; 400 `invalid_request` for a body that is neither
/// `{"sub", "issuer"?}` with values of 1 to [`MAX_REVOKE_FIELD`] bytes and no control
/// character, nor `{"all": true}`; 429 `rate_limited` (with `Retry-After`) past [`REVOCATIONS_PER_MINUTE`]; 503
/// `encryption_key_unavailable` (with `Retry-After`) while it cannot be told, for a key that
/// cannot be had, that all the sessions are ended; 500 on a store fault, or for a key that was
/// withdrawn. The detail says when some of the sessions may have been ended, and that the call
/// has to be sent again.
pub async fn revoke_sessions(
    State(state): State<Arc<AppState>>,
    axum::Extension(who): axum::Extension<AdminIdentity>,
    crate::routes::extract::Body(body): crate::routes::extract::Body,
) -> Result<Json<Value>, ApiError> {
    let Some(oidc) = state.console_oidc().cloned() else {
        return Err(ApiError::not_found(
            "console sign-in is not configured ([admin_ui.oidc])",
        ));
    };
    let body: RevokeBody = crate::routes::parse_json(&body)?;
    let target = body.target(oidc.issuer())?;
    let caller = who.subject();
    if let Some(retry) = crate::limits::refused_after(
        oidc.revocations
            .admit(&caller, attenuo_core::Clock::now(state.clock.as_ref())),
    ) {
        tracing::warn!(
            operator = %who.name,
            retry_after_seconds = retry,
            "console sessions revocation refused: at most {REVOCATIONS_PER_MINUTE} a minute per \
             caller"
        );
        return Err(crate::limits::rate_limited(
            "too many revocations of console sessions from this caller; retry later",
            retry,
        ));
    }
    to_the_end(async move {
        let now = state.now().unix_timestamp();
        let ended = match &target {
            RevokeTarget::Account { issuer, sub } => {
                oidc.sessions
                    .revoke_subject(issuer.clone(), sub.clone(), now)
                    .await
            }
            RevokeTarget::Everyone => oidc.sessions.revoke_all(now).await,
        };
        let (done, failed) = match ended {
            Ok(done) => (done, None),
            Err(SessionStoreError::EndedInPart { ended, error }) => (ended, Some(*error)),
            Err(e) => return Err(Refusal::from(e).into_api()),
        };
        let what = if failed.is_none() {
            "console sessions revoked"
        } else {
            "console sessions revoked in part: the revocation did not finish"
        };
        // Whose, for the record and the answer.
        let mut whose = match target {
            RevokeTarget::Account { issuer, sub } => {
                tracing::warn!(
                    operator = %who.name,
                    issuer = %issuer,
                    sub = ?sub,
                    revoked = done.sessions,
                    sign_ins_cancelled = done.sign_ins,
                    "{what}"
                );
                json!({ "issuer": issuer, "sub": sub })
            }
            RevokeTarget::Everyone => {
                tracing::warn!(
                    operator = %who.name,
                    everyone = true,
                    revoked = done.sessions,
                    sign_ins_cancelled = done.sign_ins,
                    "{what}"
                );
                json!({ "all": true })
            }
        };
        whose["revoked"] = json!(done.sessions);
        whose["sign_ins_cancelled"] = json!(done.sign_ins);
        let mut arguments = whose.clone();
        if failed.is_some() {
            arguments["finished"] = false.into();
        }
        let audit_id = audit_standing(&state, who, REVOKE_TOOL, arguments, failed.is_some()).await;
        if let Some(e) = failed {
            let detail = match e {
                SessionStoreError::KeysWithdrawn(_) => ENDED_WITHOUT_KEY_DETAIL,
                _ => ENDED_IN_PART_DETAIL,
            };
            let mut answer = Refusal::from(e).into_api();
            answer.detail = detail.into();
            return Err(answer);
        }
        whose["audit_id"] = json!(audit_id);
        Ok(Json(whose))
    })
    .await
}

#[cfg(test)]
mod flow_tests;

#[cfg(test)]
mod idp_log_tests {
    use super::*;

    /// The lines of a failing console identity provider are bounded per kind and issuer: a
    /// second provider failing in the same minute writes its own line, and the next line of a
    /// kind and issuer says how many were left out.
    #[test]
    fn idp_lines_are_bounded_per_kind_and_issuer() {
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
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let limit = attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let (a, b) = ("https://a.example", "https://b.example");
        tracing::subscriber::with_default(sub, || {
            idp_warn_at(&limit, at(0), "discovery", a, &"down", "discovery failed");
            idp_warn_at(&limit, at(1), "discovery", a, &"down", "discovery failed");
            idp_warn_at(&limit, at(2), "discovery", b, &"down", "discovery failed");
            idp_warn_at(
                &limit,
                at(3),
                "token_endpoint",
                a,
                &"down",
                "token endpoint failed",
            );
            idp_warn_at(&limit, at(60), "discovery", a, &"down", "discovery failed");
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let warned: Vec<&str> = text.lines().filter(|l| l.contains("WARN")).collect();
        assert_eq!(warned.len(), 4, "{text}");
        assert!(warned[0].contains("a.example") && warned[0].contains("discovery failed"));
        assert!(warned[1].contains("b.example"), "{}", warned[1]);
        assert!(warned[2].contains("token endpoint failed"), "{}", warned[2]);
        assert!(
            warned[3].contains("a.example") && warned[3].contains("suppressed=1"),
            "{}",
            warned[3]
        );
    }
}

#[cfg(test)]
mod leeway_tests {
    use super::*;

    /// A fixed clock, a minute after the step-up started.
    const STARTED: i64 = 1_800_000_000;
    const NOW: i64 = STARTED + 60;

    /// The leeway is exactly [`CLOCK_STEP_SECONDS`] (60) on each side: an `auth_time` 60
    /// seconds ahead of the clock passes and 61 does not, at a first sign-in and at a step-up;
    /// at a step-up one 60 seconds before its start passes and 61 does not.
    #[test]
    fn the_auth_time_leeway_is_sixty_seconds_each_way() {
        assert_eq!(CLOCK_STEP_SECONDS, 60);
        assert!(!auth_time_ahead(NOW + 60, NOW));
        assert!(auth_time_ahead(NOW + 61, NOW));
        assert!(!auth_time_ahead(i64::MIN, NOW));
        assert!(!auth_time_ahead(i64::MAX, i64::MAX));
        assert!(step_up_fresh(NOW + 60, STARTED, NOW));
        assert!(!step_up_fresh(NOW + 61, STARTED, NOW));
        assert!(step_up_fresh(STARTED - 60, STARTED, NOW));
        assert!(!step_up_fresh(STARTED - 61, STARTED, NOW));
        assert!(step_up_fresh(NOW, STARTED, NOW));
        assert!(!step_up_fresh(i64::MIN, STARTED, NOW));
        assert!(!step_up_fresh(i64::MAX, STARTED, NOW));
    }
}
