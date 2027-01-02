//! Console sign-in through an OpenID Connect provider (`[admin_ui.oidc]`, ADR-0039 section 9,
//! PR 14 of the multi-tenancy plan): the authorization code flow with PKCE, a server-side
//! session in a `__Host-` cookie, and the CSRF rules for requests that the cookie
//! authenticates.
//!
//! **Experimental.** The section is accepted at start with a warning in the log; it has been
//! tried against the test providers of this repository, Keycloak 26.8.2 and authentik
//! 2026.11.1, not against a commercial one.
//! A sign-in in progress is kept in the browser that started it, sealed (`sign_in_cookie`,
//! ADR-0050), and a session in the server's store ([`sessions`]), so both survive a restart and,
//! on Postgres, a failover. Only the leader serves the console's admin routes and these routes,
//! and only the leader's store reads or changes a session.
//!
//! # Routes (console listener only)
//!
//! - `GET /admin/ui/login` ([`login`]): writes nothing to the store. It makes 32 random bytes
//!   and seals when the sign-in started and the store's counters then into [`LOGIN_COOKIE`],
//!   derives `state`, `nonce` and the PKCE verifier from its key and the random bytes, and
//!   redirects to the provider's `authorization_endpoint`. However many sign-ins are started,
//!   none takes anything from another.
//! - `GET /admin/ui/callback` ([`callback`]): opens the login cookie and checks, with no store
//!   and no provider, that the sign-in started at most [`LOGIN_TTL_SECONDS`] ago and that `state`
//!   is its own. Then it needs a place (`places`): so many callbacks ask the provider at once
//!   and in a second, the others wait in turns by client address, and one that gets none in time
//!   is refused (`console_sign_ins_full`) and keeps its cookie. A step-up, and a browser that
//!   shows [`BROWSER_COOKIE`], have [`KEPT_PLACES`] of their own, with turns by account; that
//!   cookie gives nothing else. With a place it redeems the code with the verifier and the
//!   client secret, checks the ID token with the `[[idps]]` verifier (`IdpRegistry`: JWKS
//!   signature and algorithm allow-list, `iss`, `aud`, `azp`, `exp`, `iat`), gives the place
//!   back, compares `nonce` in constant time, maps the claims to a role, makes a session and
//!   sets [`SESSION_COOKIE`] and a new [`BROWSER_COOKIE`]. The transaction that makes the session
//!   marks the sign-in as used, by the SHA-256 of `state`, and compares the store's cancel
//!   counter with the one the sign-in started at: a second callback of the sign-in and one after
//!   a revocation make no session (`console_login_state_invalid`). From the place on it is one
//!   task, which goes on when the client goes away.
//! - `POST /admin/ui/logout` ([`logout`]): the CSRF rules, then deletes the session, clears the
//!   cookie and answers the provider's `end_session_endpoint` when it has one. It needs no key
//!   on an encrypted platform, so it also ends a session that cannot be opened.
//! - `POST /admin/ui/step-up` ([`step_up`]): the CSRF rules, then a sign-in as `login` makes
//!   one, with `prompt=login`, `max_age=0` and `acr_values` (`step_up_acr`, when set). The
//!   sealed part of its login cookie names the session (the SHA-256 of its id), so the session a
//!   step-up raises is fixed when it starts and cannot be changed in the browser, and such a
//!   cookie signs nobody in. Answers `{"authorization_url": ...}` for the page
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
//! route) cancels every sign-in in progress (none names its account before its callback, so
//! every one must start again) and deletes every session of one account, or of every account with
//! `{"all": true}`, from the store, where every node reads them, in one transaction, and writes
//! an `admin.console.sessions.revoke` record. To cancel is to add one to the store's cancel
//! counter.
//! On an encrypted platform the end of one account's sessions can fail after it ended some of
//! them; it then writes the record with the reason `admin_action_unfinished`, and answers an
//! error.
//! A callback that is under way then finds another counter when it comes to make its session, so
//! no session of the account is left behind. For a console session it is a
//! step-up route itself.
//!
//! # Where the cookies are read
//!
//! Only here, and only on the console listener, the session cookie in one function
//! (`sent_session`): [`console_auth`] (the console's admin routes,
//! in place of [`crate::routes::admin::require_admin`]), `admin_turn` (in front of a tenant's
//! admin routes), [`callback`] (the login cookie and
//! [`BROWSER_COOKIE`]) and [`logout`]. The main and admin listeners never read a cookie.
//!
//! A session cookie carries an HMAC (`sign_in_cookie`). One that no server with this issuer key
//! and these settings made, or whose time has passed, is answered as one of no session, without
//! the store. The look-up of another takes a turn first (`lookups`); a request that gets none
//! is `503 overloaded`.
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
//! answered `401 console_session_invalid`: a removed mapping takes effect at once. So is a
//! session made with another `issuer` or `client_id` than the configured one. (Under the path of
//! a tenant other than the default both are answered `404 tenant_unknown`.) The kept claims are
//! the first sign-in's until a step-up replaces them with its own ID token's.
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

pub(crate) mod lookups;
pub(crate) mod reload;
pub mod roles;
pub mod sessions;
mod sign_in_cookie;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::{CheckedOidc, Config, ConsoleOidcSection, ConsoleRoleMapping, IdpConfig};
use crate::console_scim::{ConsoleScim, ScimTokens};
use crate::error::ApiError;
use crate::idp::jwks;
use crate::idp::{IdpRegistry, IntakeError};
use crate::metrics::{ConsoleLookup, Metrics};
use crate::oidc_client::places::{
    self, Group, Held, Lane, LaneLimits, NoPlace, Place, RefusedCodes, UnderWay,
};
use crate::oidc_client::{
    b64, clear_cookie, cookie, idp_warn_at, random32, set_cookie, sha256, Flow, OidcClient,
    ProviderFault, Registration,
};
use crate::operators::{AdminIdentity, AdminRole, AdminScope, SsoOperator, MAX_OPERATOR_NAME};
use crate::routes::admin::{authenticate_bearer, check_role, check_scope, constant_time_eq};
use crate::routes::extract::Query;
use crate::state::AppState;

use attenuo_audit::{
    ConsoleLimits, ConsoleSession, ConsoleSessionStore, ConsoleSignIn, JoinSettings, StepUp,
};
use attenuo_core::display_text::is_invisible;
pub use roles::{role_of, SessionRoles};
pub use sessions::{SessionStoreError, Sessions};
pub use sign_in_cookie::SignInKey;
use sign_in_cookie::{Account, SessionCookie, SignInCookies, SignInStart, SignInValues, StepUpOf};

/// The cookie that keeps a sign-in in progress in the browser that started it.
pub const LOGIN_COOKIE: &str = "__Host-attenuo-login";
/// The session cookie.
pub const SESSION_COOKIE: &str = "__Host-attenuo-session";
/// The cookie of a browser that signed in here before. It gives no access: at a callback it gives
/// one of the [`KEPT_PLACES`], and nothing else reads it.
pub const BROWSER_COOKIE: &str = "__Host-attenuo-browser";
/// How long [`BROWSER_COOKIE`] is good for, in days: a new sign-in makes a new one.
pub const BROWSER_COOKIE_DAYS: i64 = 30;
/// The header a cookie-authenticated request carries its CSRF token in.
pub const CSRF_HEADER: &str = "x-attenuo-csrf";
/// How long a sign-in may take, from `GET /admin/ui/login` to the callback: 10 minutes.
pub const LOGIN_TTL_SECONDS: i64 = 600;
/// Most callbacks that ask the provider at once, beside the [`KEPT_PLACES`].
pub const CALLBACK_PLACES: usize = 32;
/// Most callbacks that may start to ask the provider at once after a quiet time; then
/// `[admin_ui.oidc] sign_in_calls_per_second` of them start in a second.
pub const CALLBACK_BURST: u32 = 32;
/// Most callbacks that wait for a place, of all client addresses together.
pub const MAX_WAITING_CALLBACKS: usize = 256;
/// Places kept for the callbacks of known browsers ([`BROWSER_COOKIE`]) and of step-ups.
pub const KEPT_PLACES: usize = 16;
/// Most of [`KEPT_PLACES`] that one account has at once.
pub const KEPT_PLACES_PER_ACCOUNT: usize = 2;
/// Most of [`KEPT_PLACES`] that accounts whose roles all come from tenants have together.
pub const KEPT_PLACES_OF_TENANTS: usize = 8;
/// Most callbacks that may start at once from [`KEPT_PLACES`] after a quiet time; then one starts
/// in a second.
pub const KEPT_BURST: u32 = 16;
/// Most callbacks that wait for one of [`KEPT_PLACES`].
pub const MAX_WAITING_KNOWN: usize = 64;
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

/// Timeout of each request to the provider (discovery, token, keys). Longer in the tests of this
/// crate, which hold the provider's answers for as long as a slow machine needs.
const FETCH_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 60 } else { 10 });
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
/// name's retire; budget refunds; the audit prune; revocation of leases by selector (not its
/// `?preview=true` dry run); the delete of all connections of a user; the dev root mint; and
/// the revocation of console sessions. Revoking one lease and declining an approval are not
/// here: they are routine and defensive (ADR-0039 section 9). Granting an approval needs a
/// recent sign-in, but its route is in [`STEP_UP_EXEMPT`]: the gate runs before the body is
/// read, so the handler applies the rule to a grant ([`require_recent_for`]). Some of these are not mounted on
/// the console listener today (tenants reload, guard reload, a platform admin's access, a
/// tenant name's retire, the tenants' admin routes, the audit prune, the delete of a user's
/// connections, the root mint); they are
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
    ("POST", "/admin/connections/delete"),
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

/// Console sign-in, as built from `[admin_ui.oidc]`.
pub struct ConsoleOidc {
    section: ConsoleOidcSection,
    checked: CheckedOidc,
    /// The console as a client of the provider.
    client: Arc<OidcClient>,
    /// The `[[idps]]` verifier with the provider as its only entry: the ID token checks.
    verifier: IdpRegistry,
    sessions: Sessions,
    /// `[[admin_ui.oidc.roles]]` in force: from the config at start, swapped by
    /// `POST /admin/operators/reload`.
    roles: std::sync::RwLock<Arc<Vec<ConsoleRoleMapping>>>,
    /// Makes and opens the cookies of sign-ins, browsers and sessions.
    sign_ins: SignInCookies,
    /// The places of the callbacks that ask the provider, in turns by client address.
    places: Arc<Lane>,
    /// The places kept for known browsers and step-ups, in turns by account.
    kept: Arc<Lane>,
    /// The accounts whose codes the provider refused.
    refused_codes: RefusedCodes,
    /// The sign-ins a callback is completing.
    under_way: UnderWay,
    /// [`REVOCATIONS_PER_MINUTE`] per caller.
    revocations: crate::limits::RateLimiter,
    /// `[admin_ui] allow_write`, as read at start: part of the cluster's `console_roles`
    /// digest ([`Self::digest_settings`]).
    allow_write: bool,
    /// `[admin_ui.scim]`, when it is set: every sign-in and step-up is checked against the
    /// accounts the provider sent.
    scim: Option<ConsoleScim>,
}

/// The bounds of the sessions kept, for sessions that end after `idle_seconds`
/// unused.
fn limits_of(idle_seconds: i64) -> ConsoleLimits {
    ConsoleLimits {
        idle_seconds,
        touch_every_seconds: TOUCH_EVERY_SECONDS,
        clock_step_seconds: CLOCK_STEP_SECONDS,
        max_sessions: MAX_SESSIONS,
        max_sessions_per_subject: MAX_SESSIONS_PER_SUBJECT,
    }
}

/// The bounds of a server without `[admin_ui.oidc]`, which makes no session: they only say
/// which sessions of an earlier server count as live. The longest idle time a server can have,
/// so that none is left out of the count.
pub(crate) fn limits_without_sign_in() -> ConsoleLimits {
    limits_of(i64::try_from(crate::config::MAX_IDLE_MINUTES * 60).unwrap_or(i64::MAX))
}

impl ConsoleOidc {
    /// Console sign-in from `config`'s `[admin_ui.oidc]`, with its sessions in `store` and its
    /// sign-ins in progress sealed under `key`, or `None` without the section. Reads the client
    /// secret file and logs that the section is experimental.
    ///
    /// # Errors
    ///
    /// A rule of [`ConsoleOidcSection::check`]; the console listener is off; the secret file
    /// cannot be used (missing, open to group or others, empty, not printable ASCII).
    pub fn from_config(
        config: &Config,
        metrics: Arc<Metrics>,
        store: Arc<dyn ConsoleSessionStore>,
        key: SignInKey,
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
            .with_lookups(lookups::at_once(config))
            .with_accounts(scim.as_ref().map(|s| s.section().unknown_accounts.into()));
        metrics.console_sso_on();
        let places = Lane::new(
            LaneLimits {
                places: CALLBACK_PLACES,
                per_second: Some(section.sign_in_calls_per_second),
                burst: CALLBACK_BURST,
                room: MAX_WAITING_CALLBACKS,
                wait: places::WAIT,
                per_key: CALLBACK_PLACES,
                tenants: CALLBACK_PLACES,
            },
            Some(metrics.sign_in_callbacks(false).clone()),
        );
        let kept = Lane::new(
            LaneLimits {
                places: KEPT_PLACES,
                per_second: Some(1),
                burst: KEPT_BURST,
                room: MAX_WAITING_KNOWN,
                wait: places::WAIT,
                per_key: KEPT_PLACES_PER_ACCOUNT,
                tenants: KEPT_PLACES_OF_TENANTS,
            },
            Some(metrics.sign_in_callbacks(true).clone()),
        );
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
            client: Arc::new(OidcClient::new(
                Flow::Console,
                &IDP_LOG,
                Registration {
                    issuer: section.issuer.clone(),
                    client_id: section.client_id.clone(),
                    redirect_uri: section.redirect_uri.clone(),
                    scopes: section.scopes.clone(),
                },
                client_secret,
                http,
            )),
            verifier,
            sessions,
            sign_ins: SignInCookies::new(
                key,
                &section.issuer,
                &section.client_id,
                &section.redirect_uri,
            ),
            places,
            kept,
            refused_codes: RefusedCodes::default(),
            under_way: UnderWay::default(),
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

    /// Whether `session` was made with the provider and the client id now in force. One from
    /// before schema version 22 has no client id, and is judged by its issuer alone.
    fn made_as_configured(&self, session: &ConsoleSession) -> bool {
        session.issuer == self.section.issuer
            && session
                .client_id
                .as_ref()
                .is_none_or(|id| *id == self.section.client_id)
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

    /// The store of the sessions.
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
    /// No login cookie, one that does not open, that is too old or whose `state` is another one,
    /// or a sign-in that was used or cancelled.
    StateInvalid,
    /// Another callback of the sign-in is completing it.
    BeingCompleted,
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
    /// No place to ask the provider from in time ([`places`]).
    NoPlace(NoPlace),
    /// The provider cannot be reached, or its discovery document is refused.
    IdpUnavailable,
    /// The keys of the stored sessions cannot be used for now
    /// ([`SessionStoreError::KeysUnavailable`]).
    KeysUnavailable,
    /// Too many look-ups of sessions run and wait ([`SessionStoreError::Overloaded`]).
    Overloaded,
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
/// It does not say that nothing was changed: at a callback the provider has used up its code.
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
            Refusal::StateInvalid | Refusal::BeingCompleted => "console_login_state_invalid",
            Refusal::IdpError => "console_login_idp_error",
            Refusal::CodeRefused => "console_login_code_refused",
            Refusal::IdTokenInvalid(_) => "console_login_id_token_invalid",
            Refusal::NoRole => "console_login_no_role",
            Refusal::SessionsFull | Refusal::TenantSessionsFull => "console_sessions_full",
            Refusal::NoPlace(_) => "console_sign_ins_full",
            Refusal::IdpUnavailable => "console_idp_unavailable",
            Refusal::KeysUnavailable => crate::error::ENCRYPTION_KEY_UNAVAILABLE,
            Refusal::Overloaded => crate::limits::OVERLOADED,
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
            Refusal::BeingCompleted => ApiError::new(
                StatusCode::BAD_REQUEST,
                "console_login_state_invalid",
                "this sign-in is being completed by another request; if the console does not \
                 open, sign in again",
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
            Refusal::NoPlace(NoPlace { retry_after }) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "console_sign_ins_full",
                "too many console sign-ins are being completed at once; reload this page in some \
                 seconds to go on with this one",
            )
            .with_retry_after(retry_after),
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
            Refusal::Overloaded => crate::error::overloaded(),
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
            SessionStoreError::SignInCancelled | SessionStoreError::SignInUsed => {
                Refusal::StateInvalid
            }
            SessionStoreError::AccountUnknown => Refusal::AccountUnknown,
            SessionStoreError::AccountInactive => Refusal::AccountInactive,
            SessionStoreError::SignInAgain => Refusal::SignInAgain,
            SessionStoreError::Overloaded => Refusal::Overloaded,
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

impl From<ProviderFault> for Refusal {
    fn from(e: ProviderFault) -> Self {
        match e {
            // The console's client refuses nobody who waits for the discovery document.
            ProviderFault::Unavailable
            | ProviderFault::TooManyWaiting
            | ProviderFault::AskLess(_) => Refusal::IdpUnavailable,
            ProviderFault::CodeRefused | ProviderFault::ClientRefused => Refusal::CodeRefused,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cookies and tokens
// ---------------------------------------------------------------------------------------------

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
    set_cookie(LOGIN_COOKIE, value, "Lax")
}

/// `Set-Cookie` of [`BROWSER_COOKIE`]: as [`login_cookie`], for [`BROWSER_COOKIE_DAYS`].
fn browser_cookie(value: &str) -> HeaderValue {
    let max_age = BROWSER_COOKIE_DAYS * 24 * 60 * 60;
    let cookie = format!(
        "{BROWSER_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={max_age}"
    );
    HeaderValue::from_str(&cookie).expect("base64url and digits")
}

fn clear_login_cookie() -> HeaderValue {
    clear_cookie(LOGIN_COOKIE, "Lax")
}

/// `Set-Cookie` of [`SESSION_COOKIE`]: `HttpOnly; Secure; SameSite=Strict; Path=/`, with no
/// expiry (the server ends the session).
fn session_cookie(value: &str) -> HeaderValue {
    set_cookie(SESSION_COOKIE, value, "Strict")
}

fn clear_session_cookie() -> HeaderValue {
    clear_cookie(SESSION_COOKIE, "Strict")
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

/// A name to show: `name`, `preferred_username` or `email`, else `sub`; control characters and
/// characters that do not show ([`is_invisible`]) removed, at most [`MAX_OPERATOR_NAME`]
/// characters.
pub(crate) fn display_of(claims: &Map<String, Value>, sub: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|&c| !c.is_control() && !is_invisible(c))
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

/// Run `work`, a callback or what another route writes to the session store and then records, to
/// its end: it is a task of its own, under the scope and the span of the request and with its
/// place ([`crate::place`]), so it goes on when the request's handler is dropped (the client went
/// away). A panic of it is the caller's.
pub(crate) async fn to_the_end<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    let scope = crate::cluster::Scope::current();
    let work = tracing::Instrument::in_current_span(crate::cluster::scoped(scope, work));
    let work = crate::place::along(work);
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
pub async fn login(State(ctx): State<Ctx>) -> Response {
    match start_login(&ctx).await {
        Ok(resp) => resp,
        Err(r) => r.into_api().into_response(),
    }
}

async fn start_login(ctx: &Ctx) -> Result<Response, Refusal> {
    let (url, sealed) = begin_sign_in(ctx, None).await?;
    let location = HeaderValue::from_str(&url).map_err(|_| Refusal::IdpUnavailable)?;
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, location);
    resp.headers_mut()
        .append(header::SET_COOKIE, login_cookie(&sealed));
    Ok(resp)
}

/// Start a sign-in and build the provider's authorization URL; nothing is stored. `step_up`
/// names the session a step-up is for, and whose it is: the request then asks the
/// provider for a new sign-in (`prompt=login`, `max_age=0`) and `step_up_acr`. The URL and the
/// login cookie's value.
async fn begin_sign_in(ctx: &Ctx, step_up: Option<StepUpOf>) -> Result<(String, String), Refusal> {
    let d = ctx.oidc.client.discovery().await?;
    let counters = ctx.oidc.sessions.sign_in_counters().await?;
    let (sealed, values) = ctx.oidc.sign_ins.start(&SignInStart {
        started_at: ctx.state.now().unix_timestamp(),
        counters,
        step_up,
    });
    let mut more = Vec::new();
    if step_up.is_some() {
        more.extend([("prompt", "login"), ("max_age", "0")]);
        if let Some(acr) = &ctx.oidc.section.step_up_acr {
            more.push(("acr_values", acr.as_str()));
        }
    }
    let SignInValues {
        state,
        nonce,
        verifier,
    } = &values;
    let url = ctx
        .oidc
        .client
        .authorization_url(&d, state, nonce, verifier, &more)?;
    Ok((url, sealed))
}

/// `POST /admin/ui/step-up`: with the session cookie and the CSRF rules of [`console_auth`],
/// start a step-up of that session (see the module docs). Answers
/// `{"authorization_url": <url>}` and sets the login cookie; the page navigates to the URL.
pub async fn step_up(State(ctx): State<Ctx>, req: Request) -> Response {
    let now = ctx.state.now().unix_timestamp();
    let (_, session, roles) =
        match session_of(&ctx.state, &ctx.oidc, request_parts(&req), now, false, None).await {
            Ok(s) => s,
            Err(refused) => return refused.answer,
        };
    let of = StepUpOf {
        session: session.id_sha256,
        account: ctx.oidc.sign_ins.account(
            &session.issuer,
            &session.subject,
            of_tenants_only(&ctx.state, &roles),
        ),
    };
    match begin_sign_in(&ctx, Some(of)).await {
        Ok((url, sealed)) => {
            let mut resp = Json(json!({ "authorization_url": url })).into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, login_cookie(&sealed));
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

/// `GET /admin/ui/callback`. See the module docs. Every answer clears the login cookie but two,
/// which leave the sign-in as it was: no place in time, and another callback of it under way.
/// While it waits for a place, a client that goes away gives its turn back; from the place on, the
/// work runs to its end.
pub async fn callback(State(ctx): State<Ctx>, req: Request) -> Response {
    // The TCP peer the listener accepted, as the other per-address limits read it; never a
    // header (`X-Forwarded-For` and the like play no part). Behind a proxy every callback has
    // the proxy's address.
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0);
    let done = match Query::<CallbackQuery>::parse(req.uri().query().unwrap_or_default()) {
        Ok(Query(q)) => finish_login(&ctx, req.headers(), q, &crate::limits::peer_key(peer)).await,
        Err(e) => return e.into_response(),
    };
    let mut keep = false;
    let mut resp = match done {
        Ok(resp) => resp,
        Err(r) => {
            tracing::info!(reason = r.code(), "console sign-in refused");
            keep = matches!(r, Refusal::NoPlace(_) | Refusal::BeingCompleted);
            r.into_api().into_response()
        }
    };
    if !keep {
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_login_cookie());
    }
    resp
}

/// What a callback holds until it ends.
struct InHand {
    /// The sign-in, which no other callback completes meanwhile.
    _sign_in: Held,
    /// The right to ask the provider, until it answered.
    place: Place,
    /// Whose kept place it is.
    known: Option<Account>,
}

async fn finish_login(
    ctx: &Ctx,
    headers: &HeaderMap,
    q: CallbackQuery,
    client: &str,
) -> Result<Response, Refusal> {
    let oidc = &ctx.oidc;
    let opened = open_sign_in(oidc, headers, q.state.as_deref(), ctx.state.now());
    // The provider's `error` is never shown or logged: only that there was one.
    if q.error.is_some() {
        return Err(Refusal::IdpError);
    }
    let (start, values) = opened.ok_or(Refusal::StateInvalid)?;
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
    let sign_in = ConsoleSignIn {
        state_sha256: sha256(values.state.as_bytes()),
        started_at: start.started_at,
        counters: start.counters,
    };
    let held = oidc
        .under_way
        .hold(sign_in.state_sha256)
        .ok_or(Refusal::BeingCompleted)?;
    // A step-up is known by its session, another sign-in by the cookie of an earlier one.
    let known = start
        .step_up
        .map(|s| s.account)
        .or_else(|| known_browser(oidc, headers, ctx.state.now()))
        .filter(|account| !oidc.refused_codes.too_many(&account.tag));
    let place = match known {
        Some(account) => kept_place(oidc, &account).await,
        None => oidc.places.place(Group::Main, client).await,
    };
    let place = match place {
        Ok(place) => place,
        Err(none) => {
            ctx.state
                .metrics
                .sign_in_callbacks(known.is_some())
                .refused();
            return Err(Refusal::NoPlace(none));
        }
    };
    let hand = InHand {
        _sign_in: held,
        place,
        known,
    };
    let ctx = ctx.clone();
    to_the_end(
        async move { ask_and_finish(&ctx, &sign_in, start.step_up, &values, &code, hand).await },
    )
    .await
}

/// The sign-in of the login cookie in `headers`, when it opens, started at most
/// [`LOGIN_TTL_SECONDS`] before `now` and not more than [`CLOCK_STEP_SECONDS`] after it, and
/// `state` is its own.
fn open_sign_in(
    oidc: &ConsoleOidc,
    headers: &HeaderMap,
    state: Option<&str>,
    now: time::OffsetDateTime,
) -> Option<(SignInStart, SignInValues)> {
    let (start, values) = oidc.sign_ins.open(cookie(headers, LOGIN_COOKIE)?)?;
    let its_own = constant_time_eq(state?.as_bytes(), values.state.as_bytes());
    (in_time(start.started_at, now.unix_timestamp()) && its_own).then_some((start, values))
}

/// Whether a sign-in that started at `started_at` may be completed at `now`.
fn in_time(started_at: i64, now: i64) -> bool {
    (-CLOCK_STEP_SECONDS..LOGIN_TTL_SECONDS).contains(&now.saturating_sub(started_at))
}

/// The rest of a callback that has a place: ask the provider, give the place back, and finish.
async fn ask_and_finish(
    ctx: &Ctx,
    sign_in: &ConsoleSignIn,
    step_up: Option<StepUpOf>,
    values: &SignInValues,
    code: &str,
    hand: InHand,
) -> Result<Response, Refusal> {
    let InHand {
        _sign_in,
        place,
        known,
    } = hand;
    let now = ctx.state.now();
    let verified = ask_provider(&ctx.oidc, values, code, known, now).await;
    drop(place);
    finish_verified(ctx, sign_in, step_up, &verified?, &values.nonce, now).await
}

/// A kept place for a callback of `account`.
async fn kept_place(oidc: &ConsoleOidc, account: &Account) -> Result<Place, NoPlace> {
    let group = if account.tenants_only {
        Group::Tenants
    } else {
        Group::Main
    };
    let place = oidc.kept.place(group, &kept_name(account)).await?;
    // The account became unknown while this one went into the room, or just after it was given
    // the place: it comes back.
    if oidc.refused_codes.too_many(&account.tag) {
        return Err(NoPlace::now());
    }
    Ok(place)
}

/// The name of an account at the kept places.
fn kept_name(account: &Account) -> String {
    hex::encode(account.tag)
}

/// The provider refused a code that came with the kept place of `known`. With the last one that
/// an account may have, those of the account that wait for a kept place are sent away.
fn code_refused(oidc: &ConsoleOidc, known: Option<Account>) {
    let Some(account) = known else { return };
    if oidc.refused_codes.refused(&account.tag) {
        // Those of the account that wait would get a place only to be refused.
        oidc.kept.send_away(&kept_name(&account));
        tracing::warn!(
            account = %hex::encode(account.tag),
            "console sign-in: the provider refused {} codes in a row from browsers or sessions \
             of one account, so its sign-ins have no place of their own for {} minutes; the log \
             line of each finished sign-in names the account beside the same value",
            places::REFUSED_CODES_IN_A_ROW,
            places::UNKNOWN_FOR.as_secs() / 60
        );
    }
}

/// The account of [`BROWSER_COOKIE`], when this server made it at most [`BROWSER_COOKIE_DAYS`]
/// ago.
fn known_browser(
    oidc: &ConsoleOidc,
    headers: &HeaderMap,
    now: time::OffsetDateTime,
) -> Option<Account> {
    let (account, made_on) = oidc.sign_ins.known(cookie(headers, BROWSER_COOKIE)?)?;
    // A day ahead: the clock of the node that made it may be past midnight already.
    let age = day_of(now.unix_timestamp()).saturating_sub(made_on);
    (-1..=BROWSER_COOKIE_DAYS).contains(&age).then_some(account)
}

/// The day of the Unix time `at`, in days since 1970.
fn day_of(at: i64) -> i64 {
    at.div_euclid(24 * 60 * 60)
}

/// Whether an account with these roles has all of them from tenants' files. Its sessions stop
/// short of the cap ([`sessions::tenant_share`]), and its callbacks of [`KEPT_PLACES`].
fn of_tenants_only(state: &AppState, roles: &SessionRoles) -> bool {
    state.tenancy().is_some() && !roles.from_platform_config()
}

/// Redeem `code` and check the ID token: every call a callback makes to the provider.
async fn ask_provider(
    oidc: &ConsoleOidc,
    values: &SignInValues,
    code: &str,
    known: Option<Account>,
    now: time::OffsetDateTime,
) -> Result<crate::idp::VerifiedAssertion, Refusal> {
    let d = oidc.client.discovery().await?;
    let id_token = oidc
        .client
        .redeem(&d, code, &values.verifier)
        .await
        .inspect_err(|e| match e {
            // The kept places go on: their few calls are what the provider should get then.
            ProviderFault::AskLess(pause) => oidc.places.pause(*pause),
            ProviderFault::CodeRefused => code_refused(oidc, known),
            ProviderFault::ClientRefused
            | ProviderFault::Unavailable
            | ProviderFault::TooManyWaiting => {}
        })?;
    if let Some(account) = known {
        oidc.refused_codes.taken(&account.tag);
    }
    oidc.verifier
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
        })
}

/// The rest of a callback, once the ID token verified: what it writes and records. No call to
/// the provider is made from here on.
async fn finish_verified(
    ctx: &Ctx,
    sign_in: &ConsoleSignIn,
    step_up: Option<StepUpOf>,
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
    if let Some(of) = step_up {
        return finish_step_up(ctx, of.session, sign_in, verified, operator.clone()).await;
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
    let tenant_only = of_tenants_only(&ctx.state, &mapped);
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
    let cookie = oidc.sign_ins.session(&SessionCookie {
        id,
        ends_at: session.expires_at,
        account: oidc
            .sign_ins
            .session_account(&session.issuer, &session.subject),
        waits_with_tenants: tenant_only,
    });
    // With the mark of the sign-in, in one transaction: a second callback, or a revocation since
    // the start, makes no session.
    let ended = match oidc
        .sessions
        .finish(*sign_in, session, now_s, tenant_only)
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
            match oidc.sessions.touch_written(id_sha256, now_s).await {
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
    let account = oidc
        .sign_ins
        .account(&verified.issuer, &verified.subject, tenant_only);
    let in_session = oidc
        .sign_ins
        .session_account(&verified.issuer, &verified.subject);
    tracing::info!(
        account = %hex::encode(account.tag),
        session_account = %hex::encode(in_session),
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
    h.append(header::SET_COOKIE, session_cookie(&cookie));
    h.append(
        header::SET_COOKIE,
        browser_cookie(&oidc.sign_ins.browser(account, day_of(now_s))),
    );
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
    idp_warn_at(
        &Flow::Console,
        &IDP_LOG,
        Instant::now(),
        what,
        issuer,
        detail,
        message,
    );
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
/// must have an `auth_time` no older than the step-up's start (`sign_in.started_at`, with
/// [`CLOCK_STEP_SECONDS`] of leeway) and not ahead of the server's clock by more, the `acr` of
/// `step_up_acr` when it is set, and the issuer and `sub` of `session`. Its claims are mapped to
/// a role with the mappings in force: none ends the session ([`Refusal::StepUpNoRole`]);
/// otherwise the session takes the new claims, role, `auth_time` and `acr` in the transaction
/// that marks the sign-in as used, so a lowered role is in force from the next request. Makes
/// no new session and sets no session cookie: the browser keeps its own. Every refusal is
/// audited (the provider's signature verified), a store fault included.
async fn finish_step_up(
    ctx: &Ctx,
    session: [u8; 32],
    sign_in: &ConsoleSignIn,
    verified: &crate::idp::VerifiedAssertion,
    operator: AdminIdentity,
) -> Result<Response, Refusal> {
    let started = sign_in.started_at;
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
    // The store compares the issuer and the subject. The client id needs no look here: a code the
    // provider gave to another client is refused at its token endpoint, and a session of another
    // client id ends at its next request, raised or not ([`roles_now`]).
    let raised = oidc
        .sessions
        .step_up(
            session,
            *sign_in,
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
        Ok(StepUp::SignInCancelled | StepUp::SignInUsed) => {
            return Err(refuse(Refusal::StateInvalid).await)
        }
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
            match oidc.sessions.touch_written(session, now).await {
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
    let (id, who, account) = match session_of(&ctx.state, &ctx.oidc, parts, now, false, None).await
    {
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
    let end = match ctx.oidc.client.discovery().await {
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
    /// The session id (32 bytes of the cookie) when there is such a session and only its sealed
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

/// The roles of a live session under the settings in force, or why it has none and ends: it was
/// made with another provider or client id ([`ConsoleOidc::made_as_configured`]), or its claims
/// map to no role ([`roles::session_roles`]).
fn roles_now(
    state: &AppState,
    oidc: &ConsoleOidc,
    session: &ConsoleSession,
) -> Result<SessionRoles, &'static str> {
    if !oidc.made_as_configured(session) {
        return Err("it was made with another issuer or client id than the configured one");
    }
    let roles = roles::session_roles(state, &oidc.roles(), &session.claims);
    if roles.highest().is_none() {
        return Err("its claims map to no role under the mappings in force");
    }
    Ok(roles)
}

/// The session the request's cookie names, with the session id (32 bytes of the cookie) and its
/// roles under the settings in force ([`roles_now`]), after the Origin and JSON
/// rules for its method and, unless `csrf_later`, the CSRF rule ([`check_csrf`]); or the
/// refusal (boxed: a `Response` is large).
async fn session_of(
    state: &AppState,
    oidc: &ConsoleOidc,
    (headers, read, whoami): (HeaderMap, bool, bool),
    now: i64,
    csrf_later: bool,
    found: Option<([u8; 32], ConsoleSession)>,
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
    // One found just now need not be looked up again, unless its use is to be written down.
    let limits = oidc.sessions.limits();
    let found =
        found.filter(|(_, s)| !limits.session_ended(s, now) && !limits.touch_due(s.last_seen, now));
    let found = match found {
        Some(found) => Ok(Some(found)),
        None => {
            let sent = sent_session(oidc, headers);
            look_up(state, oidc, &sent, LookUp::Touch, now).await
        }
    };
    let found = match found {
        Ok(found) => found,
        Err((id, e)) => {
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
    };
    // A session of another provider or client id ends. So does one with no role anywhere, from
    // the kept claims and the mappings in force.
    let found = match found {
        Some((id, session)) => match roles_now(state, oidc, &session) {
            Ok(roles) => Some((id, session, roles)),
            Err(why) => {
                tracing::info!(
                    issuer = %session.issuer,
                    sub = ?session.subject,
                    "console session ended: {why}"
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
    let sent = sent_session(&ctx.oidc, req.headers());
    if matches!(sent, SentSession::Nothing) {
        // As the admin API answers a request with no credential.
        return match authenticate_bearer(&ctx.state, req.headers(), req.extensions(), None) {
            Err(resp) => *resp,
            Ok(_) => ApiError::internal("a request without a bearer authenticated").into_response(),
        };
    }
    let now = ctx.state.now().unix_timestamp();
    // Under another tenant's prefix, whether the session reaches that tenant is decided first,
    // from a read that writes nothing: a cookie of no live session, a session of another provider
    // or client id, or one with no role there, answers as a tenant that does not exist, whatever
    // else is wrong with the request (`Origin`, content type, CSRF token). Only a session that
    // reaches the tenant gets those rules' answers, and only then is the session touched. No
    // handler runs before every check below has passed.
    // [`admin_turn`] has done it already for a request that took a turn there.
    let before = req.extensions_mut().remove::<FoundSession>();
    let mut found = None;
    if before.is_none() && under_other_tenant(&req) {
        let (tenant, _) = crate::tenant::RoutedTenant::of_request(req.extensions());
        let route = req.extensions().get::<MatchedPath>();
        let kind = crate::operators::route_scope(req.method(), route.map(MatchedPath::as_str));
        found = match reaching(&ctx, &sent, &tenant, kind, now).await {
            Ok(session) => Some(session),
            Err(refused) => return *refused,
        };
    }
    // A look-up may have waited for its turn, so the clock is read again after each.
    let now = ctx.state.now().unix_timestamp();
    let parts = request_parts(&req);
    let whoami = parts.2;
    // The CSRF token is checked after the scope: a session that does not reach the tenant of
    // the path answers as a tenant that does not exist, with or without the token. Nothing
    // runs for the request before both checks pass.
    let (id, session, roles) = match before {
        Some(FoundSession(found)) => Arc::unwrap_or_clone(found),
        None => match session_of(&ctx.state, &ctx.oidc, parts, now, true, found).await {
            Ok(s) => s,
            Err(refused) => return refused.answer,
        },
    };
    let now = ctx.state.now().unix_timestamp();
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

/// Whether the request is under the prefix of a tenant other than the default. The rest of
/// [`console_auth`] answers one without a prefix or under the default tenant's.
fn under_other_tenant(req: &Request) -> bool {
    let (tenant, prefixed) = crate::tenant::RoutedTenant::of_request(req.extensions());
    prefixed && !tenant.is_default()
}

/// In the extensions of a request that took a turn at a tenant's admin share: its session, with
/// the session's id and roles, found before the turn and the place ([`admin_turn`]).
#[derive(Clone)]
struct FoundSession(Arc<([u8; 32], ConsoleSession, SessionRoles)>);

/// What was found before this request waited for the state of its tenant counts no more:
/// [`console_auth`] looks the session up again.
pub(crate) fn look_up_again(req: &mut Request) {
    req.extensions_mut().remove::<FoundSession>();
}

/// Middleware of the tenants' admin routes on the console, in front of
/// [`crate::limits::admin_place`]. For a request with a session cookie that this server made it
/// first looks up whether the session reaches the tenant of the path: one that does not is
/// answered here and takes nothing of the tenant. Then the request waits for its account's turn
/// at the tenant's admin share, so one account does not fill it. Then it takes the place, with
/// its session in its extensions for [`console_auth`]. Any other request, and a revoke, which
/// takes its place later, pass at once. This layer is outside of that one, so who waits for a
/// look-up or a turn holds no place.
///
/// A session may be revoked, or lose its role, while its request waits. So it is looked up again
/// after a wait for the turn, before the place is taken, and after a wait for the tenant's state
/// ([`look_up_again`]). One more look-up writes its use down when that is due.
///
/// The turn is held as the place is, until the handler and its blocking work are over. Which
/// kind of account it is plays no part here: the cookie's mark is for the look-ups alone.
pub(crate) async fn admin_turn(State(ctx): State<Ctx>, mut req: Request, next: Next) -> Response {
    let limits = &ctx.state.limits;
    let sent = if req.headers().contains_key(header::AUTHORIZATION)
        || crate::limits::is_tenant_revoke(&req)
    {
        SentSession::Nothing
    } else {
        sent_session(&ctx.oidc, req.headers())
    };
    let SentSession::Session(SessionCookie { account, .. }) = sent else {
        return next.run(req).await;
    };
    let turns = crate::tenancy::routes::split(req.uri().path()).and_then(|(segment, _)| {
        let new = |places| ctx.oidc.sessions.lookups().at_admin_share(places);
        Some((segment.to_owned(), limits.console_turns(segment, new)?))
    });
    let Some((tenant, turns)) = turns else {
        return next.run(req).await;
    };
    let Ok(id) = attenuo_core::TenantId::parse(&tenant) else {
        return next.run(req).await;
    };
    // The template without the tenant's prefix, as the tenant's own router has it.
    let route = req.extensions().get::<MatchedPath>();
    let route = route.and_then(|r| r.as_str().strip_prefix("/t/{tenant}"));
    let kind = crate::operators::route_scope(req.method(), route);
    let now = ctx.state.now().unix_timestamp();
    let found = match reaching(&ctx, &sent, &id, kind, now).await {
        Ok(session) => session,
        Err(refused) => return *refused,
    };
    let asks = lookups::Asks {
        account,
        of_tenants: false,
    };
    let (turn, waited) = crate::place::waited(turns.turn(asks)).await;
    let Ok(turn) = turn else {
        return limits.refuse_of(&tenant, "no turn at the tenant's admin share came", &req);
    };
    crate::place::holding(turn, async {
        let mut found = found;
        if waited {
            let now = ctx.state.now().unix_timestamp();
            found = match reaching(&ctx, &sent, &id, kind, now).await {
                Ok(session) => session,
                Err(refused) => return *refused,
            };
        }
        let now = ctx.state.now().unix_timestamp();
        let parts = request_parts(&req);
        match session_of(&ctx.state, &ctx.oidc, parts, now, true, Some(found)).await {
            Ok(found) => {
                req.extensions_mut().insert(FoundSession(Arc::new(found)));
            }
            Err(refused) => return refused.answer,
        }
        next.run(req).await
    })
    .await
}

/// The session cookie of a request ([`sent_session`]).
enum SentSession {
    /// The request has none.
    Nothing,
    /// It is none that a server with this key and these settings made.
    Foreign,
    /// What it says.
    Session(SessionCookie),
}

/// The session cookie of a request with these headers. The one place that reads it.
fn sent_session(oidc: &ConsoleOidc, headers: &HeaderMap) -> SentSession {
    match cookie(headers, SESSION_COOKIE) {
        None => SentSession::Nothing,
        Some(value) => match oidc.sign_ins.open_session(value) {
            Some(session) => SentSession::Session(session),
            None => SentSession::Foreign,
        },
    }
}

/// How [`look_up`] asks the store.
#[derive(Clone, Copy)]
enum LookUp {
    /// A use of the session, which moves its idle end.
    Touch,
    /// A read that writes nothing.
    Peek,
}

/// The live session of a cookie, with its id, counted by what was found. The store is asked only
/// for a cookie that a server with this key and these settings made and whose time has not
/// passed; then the store alone says whether the session lives, and the account it has for it
/// must be the one in the cookie. An error comes with the id that was looked up.
async fn look_up(
    state: &AppState,
    oidc: &ConsoleOidc,
    sent: &SentSession,
    how: LookUp,
    now: i64,
) -> Result<Option<([u8; 32], ConsoleSession)>, ([u8; 32], SessionStoreError)> {
    let count = |found| state.metrics.console_session_lookup(found);
    let sent = match sent {
        SentSession::Session(sent) => sent,
        SentSession::Foreign => {
            count(ConsoleLookup::Foreign);
            return Ok(None);
        }
        SentSession::Nothing => return Ok(None),
    };
    if now >= sent.ends_at {
        count(ConsoleLookup::None);
        return Ok(None);
    }
    let found = match how {
        LookUp::Touch => {
            oidc.sessions
                .touch(sha256(&sent.id), sent.asks(), now)
                .await
        }
        LookUp::Peek => oidc.sessions.peek(sha256(&sent.id), sent.asks(), now).await,
    };
    let whose = |s: &ConsoleSession| oidc.sign_ins.session_account(&s.issuer, &s.subject);
    match found.map(|s| s.filter(|s| whose(s) == sent.account)) {
        Ok(Some(session)) => {
            count(ConsoleLookup::Live);
            Ok(Some((sent.id, session)))
        }
        Ok(None) => {
            count(ConsoleLookup::None);
            Ok(None)
        }
        Err(e) => {
            count(match e {
                SessionStoreError::Overloaded => ConsoleLookup::Overloaded,
                _ => ConsoleLookup::Failed,
            });
            Err((sent.id, e))
        }
    }
}

/// The session of a request whose cookie says `sent`, with its id, when it reaches `tenant` at a
/// route of `kind`: from a read that writes nothing ([`sessions::Sessions::peek`]).
///
/// # Errors
///
/// The answer to the request. No live session, one of another provider or client id or with no
/// role ([`roles_now`]), one whose identity for this route the scope check refuses, and a store
/// fault (fail closed) get the answer of a tenant that does not exist. A look-up that got no
/// turn is overloaded: said before anything is known of the session, so the same for every
/// cookie that this server made.
async fn reaching(
    ctx: &Ctx,
    sent: &SentSession,
    tenant: &attenuo_core::TenantId,
    kind: crate::operators::ScopeKind,
    now: i64,
) -> Result<([u8; 32], ConsoleSession), Box<Response>> {
    let unknown = || {
        Err(Box::new(
            crate::tenancy::routes::tenant_unknown().into_response(),
        ))
    };
    let (id, session) = match look_up(&ctx.state, &ctx.oidc, sent, LookUp::Peek, now).await {
        Ok(Some(found)) => found,
        Ok(None) => return unknown(),
        Err((_, SessionStoreError::Overloaded)) => {
            return Err(Box::new(Refusal::Overloaded.into_api().into_response()));
        }
        Err((_, e)) => {
            tracing::error!(error = %e, "console: the session store failed on a tenant route");
            return unknown();
        }
    };
    let Ok(roles) = roles_now(&ctx.state, &ctx.oidc, &session) else {
        return unknown();
    };
    let term = ctx.state.leadership.serving();
    let at = ctx.state.now();
    let granted = |who: &AdminIdentity, t: &attenuo_core::TenantId| {
        ctx.state.admin_access.live(who, t, at, term)
    };
    let who = roles::identity_for(&session, &roles, kind, tenant, true, true, granted);
    if crate::operators::reaches(&who, kind, tenant, true, true, granted) {
        Ok((id, session))
    } else {
        unknown()
    }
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
/// account. Cancels every sign-in in progress (none names its account until its callback, so
/// every one must start again) and deletes every console session of that account, or every one,
/// from the store, in one transaction, so every node refuses the sessions from the next request
/// on and a sign-in started before the revocation makes no session. Writes an `admin.console.sessions.revoke` record on the platform's
/// chain. The revocation stands even when the record cannot be written (undoing it would be the
/// unsafe direction): the answer's `audit_id` is then `null`. One that fails after it ended some
/// of the sessions, which only an encrypted platform does, gets its record too, with the
/// reason `admin_action_unfinished`; when that one cannot be written it is in the server's log
/// whole, and is counted. Answers `{"issuer", "sub",
/// "revoked": <live sessions ended>, "audit_id"}`, with `"all": true` in place of `issuer` and `sub` for every account. Without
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
                    "{what}"
                );
                json!({ "issuer": issuer, "sub": sub })
            }
            RevokeTarget::Everyone => {
                tracing::warn!(
                    operator = %who.name,
                    everyone = true,
                    revoked = done.sessions,
                    "{what}"
                );
                json!({ "all": true })
            }
        };
        whose["revoked"] = json!(done.sessions);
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
mod display_tests {
    use super::*;

    /// Nothing in the name in "revoked by" lines and records hides a character or turns the text
    /// around, and a claim with nothing else in it is passed over.
    #[test]
    fn a_display_name_holds_no_character_that_does_not_show() {
        let of = |claims: Value| display_of(claims.as_object().unwrap(), "u-1");
        for (name, shown) in [
            ("Ann Lee", "Ann Lee"),
            ("Ann\u{202e}eeL", "AnneeL"),
            ("A\u{200b}nn\u{2066} Lee\u{feff}", "Ann Lee"),
            ("Ann\nLee\u{7f}", "AnnLee"),
            ("Zoë 李", "Zoë 李"),
        ] {
            assert_eq!(of(json!({ "name": name })), shown, "{name:?}");
        }
        let hidden = json!({"name": "\u{200b}\u{202e}", "email": "ann@corp.example"});
        assert_eq!(of(hidden), "ann@corp.example");
        assert_eq!(of(json!({"name": "\u{200b}"})), "u-1");
        // The bound counts what is kept.
        let long = "\u{200b}".repeat(MAX_OPERATOR_NAME) + &"a".repeat(MAX_OPERATOR_NAME + 1);
        assert_eq!(of(json!({ "name": long })), "a".repeat(MAX_OPERATOR_NAME));
    }
}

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
            idp_warn_at(
                &Flow::Console,
                &limit,
                at(0),
                "discovery",
                a,
                &"down",
                "discovery failed",
            );
            idp_warn_at(
                &Flow::Console,
                &limit,
                at(1),
                "discovery",
                a,
                &"down",
                "discovery failed",
            );
            idp_warn_at(
                &Flow::Console,
                &limit,
                at(2),
                "discovery",
                b,
                &"down",
                "discovery failed",
            );
            idp_warn_at(
                &Flow::Console,
                &limit,
                at(3),
                "token_endpoint",
                a,
                &"down",
                "token endpoint failed",
            );
            idp_warn_at(
                &Flow::Console,
                &limit,
                at(60),
                "discovery",
                a,
                &"down",
                "discovery failed",
            );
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

    /// One more than may wait for the provider's discovery document gets the answer for a provider
    /// that cannot be reached.
    #[test]
    fn a_full_queue_is_answered_as_a_provider_that_is_away() {
        for fault in [ProviderFault::Unavailable, ProviderFault::TooManyWaiting] {
            let refusal = Refusal::from(fault);
            assert_eq!(refusal.code(), "console_idp_unavailable");
            let status = refusal.into_api().status;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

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
