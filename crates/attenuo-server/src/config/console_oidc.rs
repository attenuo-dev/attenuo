//! `[admin_ui.oidc]`: console sign-in through an OpenID Connect provider (ADR-0039 section 9,
//! PR 14 of the multi-tenancy plan).
//!
//! **Experimental.** The section is accepted at start, with a warning in the log. Sign-ins and
//! sessions are kept in the server's store (schema 12), so they survive a restart and a
//! failover. It has been tried against the test providers of this repository, Keycloak 26.8.2 and
//! authentik 2026.11.1, not against a commercial one.
//!
//! **Reload.** `POST /admin/operators/reload` re-reads `[[admin_ui.oidc.roles]]` (checked by
//! [`check_roles`]) and puts the mappings in force for every live session at once. Every other
//! key of the section, and turning the section on or off, takes a restart.
//!
//! [`ConsoleOidcSection::check`] holds every start-up rule: the issuer is a URL the key
//! fetches accept, one client credential (`client_secret_file`; `client_key_path` is refused
//! as not yet supported), `scopes` holds `openid`, the session times are in range, every role
//! mapping names a claim, a value and a role, and the transport rule: a `Secure` cookie only
//! comes back over HTTPS or to a loopback host, so the console listener must be on loopback,
//! or serve TLS (`[admin_ui.tls]`), or `redirect_uri` must be `https` (a TLS proxy in front).

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::operators::AdminRole;

/// The path every `redirect_uri` ends with: the console's callback route.
pub const CALLBACK_PATH: &str = "/admin/ui/callback";

/// Longest `session_idle_minutes`: one day.
pub const MAX_IDLE_MINUTES: u64 = 24 * 60;
/// Longest `session_max_hours`: one week.
pub const MAX_SESSION_HOURS: u64 = 7 * 24;
/// `sign_in_calls_per_second` when it is not set.
pub const DEFAULT_SIGN_IN_CALLS_PER_SECOND: u32 = 3;
/// Largest `sign_in_calls_per_second`.
pub const MAX_SIGN_IN_CALLS_PER_SECOND: u32 = 100;
/// Longest `step_up_max_age_seconds`: one day.
pub const MAX_STEP_UP_SECONDS: u64 = 24 * 60 * 60;

/// ID token claims that identify the provider or the token, not the person or the groups the
/// person is in: never in `tenant_claims`, since a tenant mapping on one would let every
/// account of the provider sign in.
pub(super) const REGISTERED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "nonce",
    "azp",
    "auth_time",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "s_hash",
    "sid",
];

/// Most entries of `tenant_claims`.
pub(super) const MAX_TENANT_CLAIMS: usize = 16;

/// Longest entry of `tenant_claims`, in bytes.
const MAX_CLAIM_NAME_BYTES: usize = 128;

/// Longest `step_up_acr`.
pub(super) const MAX_ACR_BYTES: usize = 256;

/// `[admin_ui.oidc]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleOidcSection {
    /// The provider's issuer URL, exactly as its discovery document and ID tokens name it.
    /// `https://`, or `http://` on a loopback host for local tests.
    pub issuer: String,
    /// The console's client id at the provider: the `aud` its ID tokens must carry.
    pub client_id: String,
    /// A file holding the client secret, sent to the token endpoint with
    /// `client_secret_basic`. Read once at start; the file rule of the TLS key file applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    /// A private key for `private_key_jwt`. Not supported yet: refused at start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_path: Option<PathBuf>,
    /// The console's callback URL as the browser reaches it, registered at the provider:
    /// absolute, ending in `/admin/ui/callback`. The console's origin is taken from it.
    pub redirect_uri: String,
    /// The scopes asked for. Must hold `openid`. Default `["openid", "profile"]`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// A session unused this long ends. Default 15, at most one day.
    #[serde(default = "default_idle")]
    pub session_idle_minutes: u64,
    /// A session ends this long after the sign-in, used or not. Default 8, at most a week.
    #[serde(default = "default_max_hours")]
    pub session_max_hours: u64,
    /// How recent the provider's sign-in (the ID token's `auth_time`) must be, in seconds,
    /// for a console session to use a step-up action
    /// ([`crate::console_oidc::STEP_UP_ROUTES`]). Default 300, at most one day.
    #[serde(default = "default_step_up")]
    pub step_up_max_age_seconds: u64,
    /// The `acr` a step-up must come back with: sent as `acr_values` with the step-up, and a
    /// step-up action also needs the session's `acr` to be exactly this value. Absent: `acr`
    /// is not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_acr: Option<String>,
    /// Keep the console's token form working while sign-in is on (break-glass). Default
    /// `true`. With `false` a bearer on the console listener is refused; the admin listener
    /// and the CLI are not affected.
    #[serde(default = "default_true")]
    pub allow_token_login: bool,
    /// With tenancy on: the ID token claims a tenant's `[[console_roles]]` may map. Default
    /// empty: no tenant gives a console role. A mapping lets every account whose claim matches
    /// sign in to the console and see that tenant, so the platform decides which claims
    /// tenants may use; claims that name the provider, the token or the sign-in rather than the
    /// person (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `nonce`, `azp`, `auth_time`,
    /// `acr`, `amr`, `at_hash`, `c_hash`, `s_hash`, `sid`) can never be listed. At most 16.
    #[serde(default)]
    pub tenant_claims: Vec<String>,
    /// `[[admin_ui.oidc.roles]]`: which claim values give which role. A sign-in that maps to
    /// no role is refused.
    #[serde(default)]
    pub roles: Vec<ConsoleRoleMapping>,
    /// Let a role mapping on the `email` claim (here or in a tenant's `[[console_roles]]`)
    /// match an address the provider does not say it verified. Default `false`: such a
    /// mapping matches only when the ID token's `email_verified` is `true` (or the string
    /// `"true"`). Turn it on only for a provider that never sends `email_verified` and lets no
    /// account use an address it does not own: with it on, the role goes to whatever account
    /// the provider lets show that address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_unverified_email: bool,
    /// How many callbacks of sign-ins may start to ask the provider in a second, once a burst
    /// of [`crate::console_oidc::CALLBACK_BURST`] is used up: 1 to
    /// [`MAX_SIGN_IN_CALLS_PER_SECOND`], default [`DEFAULT_SIGN_IN_CALLS_PER_SECOND`]. Each
    /// is one call to the token endpoint. Set it below what the provider allows the console's
    /// client, or higher for a provider of your own when many people sign in at once. Step-ups
    /// and known browsers start 1 more a second at places of their own.
    #[serde(default = "default_sign_in_calls")]
    pub sign_in_calls_per_second: u32,
}

/// One `[[admin_ui.oidc.roles]]` entry: an ID token whose claim `claim` is `value` (or is a
/// list holding `value`) gets `role`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleRoleMapping {
    /// The claim read from the ID token (`groups`, `roles`, `sub`, ...). A mapping on `email`
    /// matches only an address the provider says it verified (`email_verified`), unless
    /// [`ConsoleOidcSection::allow_unverified_email`] is on.
    pub claim: String,
    /// The value it must have, compared exactly.
    pub value: String,
    /// Only `"platform"` is accepted, or no key. With tenancy on (ADR-0039 section 4) it gives
    /// the role on the platform's routes; with tenancy off every mapping gives its role on
    /// every route, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Only `"default"` is accepted, or no key: with tenancy on, the role on the default
    /// tenant's routes. A mapping with neither `scope` nor `tenant` gives nothing with tenancy
    /// on, so nobody keeps a role by accident (as `[[admin.operators]]`); another tenant's
    /// roles are its own `[[console_roles]]` in its `tenant.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// The role given.
    pub role: AdminRole,
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into()]
}
fn default_idle() -> u64 {
    15
}
fn default_max_hours() -> u64 {
    8
}
fn default_step_up() -> u64 {
    300
}
fn default_sign_in_calls() -> u32 {
    DEFAULT_SIGN_IN_CALLS_PER_SECOND
}
fn default_true() -> bool {
    true
}

/// Whether `name` is a well-formed claim name: 1 to 128 bytes, no control character. The rule
/// of `tenant_claims` entries and of a tenant's `[[console_roles]]` claims.
pub fn claim_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_CLAIM_NAME_BYTES && !name.chars().any(char::is_control)
}

/// `tenant_claims`: at most [`MAX_TENANT_CLAIMS`] distinct names, none empty, none longer
/// than 128 bytes, none of [`REGISTERED_CLAIMS`].
///
/// # Errors
///
/// The first entry that breaks a rule.
pub(super) fn check_tenant_claims(claims: &[String]) -> anyhow::Result<()> {
    if claims.len() > MAX_TENANT_CLAIMS {
        anyhow::bail!(
            "[admin_ui.oidc] tenant_claims has {} entries; at most {MAX_TENANT_CLAIMS} are \
             allowed",
            claims.len()
        );
    }
    for (i, c) in claims.iter().enumerate() {
        if !claim_name_ok(c) {
            anyhow::bail!(
                "[admin_ui.oidc] tenant_claims entry {i}: a claim name of 1 to \
                 {MAX_CLAIM_NAME_BYTES} bytes with no control character"
            );
        }
        if REGISTERED_CLAIMS.contains(&c.as_str()) {
            anyhow::bail!(
                "[admin_ui.oidc] tenant_claims entry {i}: `{c}` names the provider or the \
                 token, not the person, and cannot be mapped by a tenant"
            );
        }
        if claims[..i].contains(c) {
            anyhow::bail!("[admin_ui.oidc] tenant_claims entry {i}: `{c}` is listed twice");
        }
    }
    Ok(())
}

/// The rules of `[[admin_ui.oidc.roles]]`, at start and on a reload: at least one entry, each
/// with a claim and a value, a scope that is `"platform"` or absent, a tenant that is
/// `"default"` or absent, and not both.
///
/// # Errors
///
/// The first rule broken.
pub fn check_roles(roles: &[ConsoleRoleMapping]) -> anyhow::Result<()> {
    if roles.is_empty() {
        anyhow::bail!(
            "[admin_ui.oidc] has no [[admin_ui.oidc.roles]]: nobody could sign in; map a \
             claim value to a role"
        );
    }
    for (i, m) in roles.iter().enumerate() {
        let at = format!("[[admin_ui.oidc.roles]] entry {}", i + 1);
        if m.claim.is_empty() || m.value.is_empty() {
            anyhow::bail!("{at}: claim and value must not be empty");
        }
        if let Some(scope) = &m.scope {
            if scope != "platform" {
                anyhow::bail!(
                    "{at}: scope must be \"platform\" or absent (another tenant's roles are \
                     its own [[console_roles]])"
                );
            }
        }
        if let Some(tenant) = &m.tenant {
            if tenant != crate::tenant::DEFAULT_TENANT {
                anyhow::bail!(
                    "{at}: tenant must be \"default\" or absent (another tenant's roles are \
                     its own [[console_roles]])"
                );
            }
        }
        if m.scope.is_some() && m.tenant.is_some() {
            anyhow::bail!("{at}: scope and tenant cannot both be set");
        }
    }
    Ok(())
}

/// `[[admin_ui.oidc.roles]]` as a config file's text has them, for
/// `POST /admin/operators/reload`: `Ok(None)` when the file has no `[admin_ui.oidc]`. Only the
/// role mappings are read; the other keys are not looked at (they take a restart).
///
/// # Errors
///
/// The text is not TOML, or the mappings are not well formed or break [`check_roles`].
pub fn roles_from_toml(text: &str) -> anyhow::Result<Option<Vec<ConsoleRoleMapping>>> {
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        admin_ui: Option<Ui>,
    }
    #[derive(Deserialize)]
    struct Ui {
        #[serde(default)]
        oidc: Option<Oidc>,
    }
    #[derive(Deserialize)]
    struct Oidc {
        #[serde(default)]
        roles: Vec<ConsoleRoleMapping>,
    }
    // As the operators reload reads the file: an error names the line and key and quotes no
    // value, since the line can hold a secret.
    let doc: Doc = toml::from_str(text)
        .map_err(|e| anyhow::anyhow!(crate::config::toml_error_text(text, &e)))?;
    let Some(oidc) = doc.admin_ui.and_then(|u| u.oidc) else {
        return Ok(None);
    };
    check_roles(&oidc.roles)?;
    Ok(Some(oidc.roles))
}

/// What [`ConsoleOidcSection::check`] derives from the section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedOidc {
    /// The console's origin as a browser sends it in `Origin`: scheme, host and port (the
    /// port only when it is not the scheme's default), from `redirect_uri`.
    pub origin: String,
    /// Where the browser goes after a sign-in: the path of `redirect_uri` with `callback`
    /// replaced by nothing (`/admin/ui/`).
    pub ui_path: String,
}

impl ConsoleOidcSection {
    /// Every start-up rule of the section, with the console listener's `listen` and whether it
    /// has `[admin_ui.tls]`. See the module docs.
    ///
    /// # Errors
    ///
    /// The first rule broken; the message names the key and never a secret.
    pub fn check(&self, listen: SocketAddr, console_tls: bool) -> anyhow::Result<CheckedOidc> {
        if self.issuer.is_empty() {
            anyhow::bail!("[admin_ui.oidc] issuer must not be empty");
        }
        crate::idp::jwks::check_fetch_url(&self.issuer)
            .map_err(|e| anyhow::anyhow!("[admin_ui.oidc] issuer: {e}"))?;
        let issuer = reqwest::Url::parse(&self.issuer)?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            anyhow::bail!("[admin_ui.oidc] issuer must have no query or fragment");
        }
        if self.client_id.is_empty() {
            anyhow::bail!("[admin_ui.oidc] client_id must not be empty");
        }
        if self.client_key_path.is_some() {
            anyhow::bail!(
                "[admin_ui.oidc] client_key_path (private_key_jwt) is not supported yet; use \
                 client_secret_file"
            );
        }
        match &self.client_secret_file {
            None => anyhow::bail!("[admin_ui.oidc] client_secret_file is required"),
            Some(p) if p.as_os_str().is_empty() => {
                anyhow::bail!("[admin_ui.oidc] client_secret_file must name a file")
            }
            Some(_) => {}
        }
        if !self.scopes.iter().any(|s| s == "openid") {
            anyhow::bail!("[admin_ui.oidc] scopes must include \"openid\"");
        }
        if let Some(bad) = self
            .scopes
            .iter()
            .find(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
        {
            anyhow::bail!("[admin_ui.oidc] scopes: {bad:?} is not a scope token");
        }
        if !(1..=MAX_IDLE_MINUTES).contains(&self.session_idle_minutes) {
            anyhow::bail!("[admin_ui.oidc] session_idle_minutes must be 1 to {MAX_IDLE_MINUTES}");
        }
        if !(1..=MAX_SESSION_HOURS).contains(&self.session_max_hours) {
            anyhow::bail!("[admin_ui.oidc] session_max_hours must be 1 to {MAX_SESSION_HOURS}");
        }
        if self.session_idle_minutes > self.session_max_hours * 60 {
            anyhow::bail!("[admin_ui.oidc] session_idle_minutes is longer than session_max_hours");
        }
        if !(1..=MAX_STEP_UP_SECONDS).contains(&self.step_up_max_age_seconds) {
            anyhow::bail!(
                "[admin_ui.oidc] step_up_max_age_seconds must be 1 to {MAX_STEP_UP_SECONDS}"
            );
        }
        if !(1..=MAX_SIGN_IN_CALLS_PER_SECOND).contains(&self.sign_in_calls_per_second) {
            anyhow::bail!(
                "[admin_ui.oidc] sign_in_calls_per_second must be 1 to \
                 {MAX_SIGN_IN_CALLS_PER_SECOND}"
            );
        }
        if let Some(acr) = &self.step_up_acr {
            if acr.is_empty()
                || acr.len() > MAX_ACR_BYTES
                || !acr.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
            {
                anyhow::bail!(
                    "[admin_ui.oidc] step_up_acr must be one acr value: 1 to {MAX_ACR_BYTES} \
                     printable ASCII characters with no space"
                );
            }
        }
        check_roles(&self.roles)?;
        check_tenant_claims(&self.tenant_claims)?;
        self.check_transport(listen, console_tls)
    }

    /// The `redirect_uri` and transport rules. A browser stores a `Secure` cookie only from an
    /// HTTPS origin or a loopback host, and the console listener is plain HTTP without
    /// `[admin_ui.tls]`:
    ///
    /// - `redirect_uri` is `https`: TLS ends at the listener (`[admin_ui.tls]`) or at a proxy
    ///   in front of it. Accepted.
    /// - `redirect_uri` is `http`: only with a loopback host, a console listener on loopback
    ///   (reached over a tunnel) and no `[admin_ui.tls]` (which would refuse plain HTTP).
    fn check_transport(
        &self,
        listen: SocketAddr,
        console_tls: bool,
    ) -> anyhow::Result<CheckedOidc> {
        let at = "[admin_ui.oidc] redirect_uri";
        let url = reqwest::Url::parse(&self.redirect_uri)
            .map_err(|e| anyhow::anyhow!("{at} is not an absolute URL ({e})"))?;
        if url.host_str().is_none_or(str::is_empty) {
            anyhow::bail!("{at} has no host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!("{at} must have no user or password");
        }
        if url.query().is_some() || url.fragment().is_some() {
            anyhow::bail!("{at} must have no query or fragment");
        }
        let Some(prefix) = url.path().strip_suffix(CALLBACK_PATH) else {
            anyhow::bail!("{at} must end in {CALLBACK_PATH}");
        };
        match url.scheme() {
            "https" => {}
            "http" => {
                if console_tls {
                    anyhow::bail!(
                        "{at} is http:// but the console listener serves TLS ([admin_ui.tls]); \
                         use https://"
                    );
                }
                if !listen.ip().is_loopback()
                    || !crate::config::url_host_is_loopback(&self.redirect_uri)
                {
                    anyhow::bail!(
                        "{at} is http:// and the console is not on loopback: the session \
                         cookie is Secure and needs HTTPS. Bind [admin_ui] listen to loopback \
                         and reach it over a tunnel at http://localhost, set [admin_ui.tls], or \
                         put a TLS proxy in front and name it in an https:// redirect_uri"
                    );
                }
            }
            other => anyhow::bail!("{at} must be https:// or http://, not {other}://"),
        }
        let origin = url.origin().ascii_serialization();
        Ok(CheckedOidc {
            origin,
            ui_path: format!("{prefix}/admin/ui/"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section() -> ConsoleOidcSection {
        toml::from_str(
            r#"
            issuer = "https://idp.example.com"
            client_id = "attenuo-console"
            client_secret_file = "/run/secrets/console"
            redirect_uri = "https://console.example.com/admin/ui/callback"
            [[roles]]
            claim = "groups"
            value = "admins"
            role = "admin"
            "#,
        )
        .unwrap()
    }

    fn loopback() -> SocketAddr {
        "127.0.0.1:9101".parse().unwrap()
    }

    fn public() -> SocketAddr {
        "0.0.0.0:9101".parse().unwrap()
    }

    #[test]
    fn defaults_and_the_derived_origin() {
        let s = section();
        assert_eq!(s.scopes, ["openid", "profile"]);
        assert_eq!(s.session_idle_minutes, 15);
        assert_eq!(s.session_max_hours, 8);
        assert_eq!(s.step_up_max_age_seconds, 300);
        assert_eq!(s.sign_in_calls_per_second, 3);
        assert_eq!(s.step_up_acr, None);
        assert!(s.allow_token_login);
        assert!(s.tenant_claims.is_empty());
        let c = s.check(public(), false).unwrap();
        assert_eq!(c.origin, "https://console.example.com");
        assert_eq!(c.ui_path, "/admin/ui/");
        let mut s = section();
        s.redirect_uri = "https://console.example.com:8443/attenuo/admin/ui/callback".into();
        let c = s.check(public(), true).unwrap();
        assert_eq!(c.origin, "https://console.example.com:8443");
        assert_eq!(c.ui_path, "/attenuo/admin/ui/");
    }

    /// A reload reads the role mappings only, under the start-up rules: none without the
    /// section, the other keys not looked at, a bad entry refused.
    #[test]
    fn a_reload_reads_the_role_mappings_and_their_rules() {
        assert_eq!(
            roles_from_toml("[admin]\ntoken_file = \"x\"\n").unwrap(),
            None
        );
        assert_eq!(
            roles_from_toml("[admin_ui]\nenabled = true\n").unwrap(),
            None
        );
        let text = r#"
            [admin_ui.oidc]
            issuer = "https://idp.example.com"
            some_later_key = 1
            [[admin_ui.oidc.roles]]
            claim = "groups"
            value = "admins"
            role = "operator"
        "#;
        let roles = roles_from_toml(text).unwrap().unwrap();
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].role, AdminRole::Operator);
        let none = "[admin_ui.oidc]\nissuer = \"https://idp.example.com\"\n";
        let e = roles_from_toml(none).unwrap_err().to_string();
        assert!(e.contains("nobody could sign in"), "{e}");
        let tenant = text.replace("role = \"operator\"", "role = \"operator\"\nscope = \"t1\"");
        let e = roles_from_toml(&tenant).unwrap_err().to_string();
        assert!(e.contains("scope must be"), "{e}");
        let unknown = text.replace("role = \"operator\"", "role = \"operator\"\nwho = 1");
        assert!(roles_from_toml(&unknown).is_err());
        // `tenant` names the default tenant only, and never with `scope`.
        let default = text.replace(
            "role = \"operator\"",
            "role = \"operator\"\ntenant = \"default\"",
        );
        let roles = roles_from_toml(&default).unwrap().unwrap();
        assert_eq!(roles[0].tenant.as_deref(), Some("default"));
        let other = text.replace(
            "role = \"operator\"",
            "role = \"operator\"\ntenant = \"t1\"",
        );
        let e = roles_from_toml(&other).unwrap_err().to_string();
        assert!(e.contains("tenant must be"), "{e}");
        let both = text.replace(
            "role = \"operator\"",
            "role = \"operator\"\ntenant = \"default\"\nscope = \"platform\"",
        );
        let e = roles_from_toml(&both).unwrap_err().to_string();
        assert!(e.contains("cannot both be set"), "{e}");
    }

    /// The transport rule: https redirect (TLS at the listener or a proxy), or loopback over
    /// plain http; anything else is refused.
    #[test]
    fn transport_rule_cases() {
        let with = |uri: &str, listen: SocketAddr, tls: bool| {
            let mut s = section();
            s.redirect_uri = uri.into();
            s.check(listen, tls).map_err(|e| e.to_string())
        };
        // https: a proxy in front of a public plain listener, or TLS at the listener.
        with("https://c.example/admin/ui/callback", public(), false).unwrap();
        with("https://c.example/admin/ui/callback", public(), true).unwrap();
        with("https://c.example/admin/ui/callback", loopback(), false).unwrap();
        // http on loopback, reached through a tunnel.
        let c = with("http://localhost:9101/admin/ui/callback", loopback(), false).unwrap();
        assert_eq!(c.origin, "http://localhost:9101");
        with("http://127.0.0.1:9101/admin/ui/callback", loopback(), false).unwrap();
        // http anywhere else is refused.
        for (uri, listen, tls) in [
            ("http://c.example/admin/ui/callback", public(), false),
            ("http://c.example/admin/ui/callback", loopback(), false),
            ("http://localhost:9101/admin/ui/callback", public(), false),
            ("http://localhost:9101/admin/ui/callback", loopback(), true),
        ] {
            let e = with(uri, listen, tls).unwrap_err();
            assert!(
                e.contains("redirect_uri is http://"),
                "{uri} {listen} {tls}: {e}"
            );
        }
        for (uri, want) in [
            ("/admin/ui/callback", "not an absolute URL"),
            (
                "https://c.example/admin/ui/other",
                "must end in /admin/ui/callback",
            ),
            ("https://c.example/admin/ui/callback?x=1", "no query"),
            (
                "https://c.example/admin/ui/callback#f",
                "no query or fragment",
            ),
            ("https://u:p@c.example/admin/ui/callback", "no user"),
            (
                "ftp://c.example/admin/ui/callback",
                "must be https:// or http://",
            ),
        ] {
            let e = with(uri, public(), false).unwrap_err();
            assert!(e.contains(want), "{uri}: {e}");
        }
    }

    #[test]
    fn each_rule_of_the_section() {
        let fails = |f: &dyn Fn(&mut ConsoleOidcSection), want: &str| {
            let mut s = section();
            f(&mut s);
            let e = s.check(public(), false).unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
        };
        fails(&|s| s.issuer = String::new(), "issuer must not be empty");
        fails(
            &|s| s.issuer = "http://idp.example.com".into(),
            "issuer: must be https://",
        );
        fails(
            &|s| s.issuer = "https://idp.example.com/?a=b".into(),
            "no query or fragment",
        );
        fails(
            &|s| s.issuer = "https://u:p@idp.example.com".into(),
            "issuer: carries user info",
        );
        fails(
            &|s| s.client_id = String::new(),
            "client_id must not be empty",
        );
        fails(
            &|s| s.client_secret_file = None,
            "client_secret_file is required",
        );
        fails(
            &|s| s.client_key_path = Some("/k.pem".into()),
            "client_key_path (private_key_jwt) is not supported yet",
        );
        fails(
            &|s| s.scopes = vec!["profile".into()],
            "must include \"openid\"",
        );
        fails(
            &|s| s.scopes = vec!["openid".into(), "a b".into()],
            "is not a scope token",
        );
        fails(
            &|s| s.session_idle_minutes = 0,
            "session_idle_minutes must be",
        );
        fails(&|s| s.session_max_hours = 0, "session_max_hours must be");
        fails(
            &|s| {
                s.session_max_hours = 1;
                s.session_idle_minutes = 61;
            },
            "longer than session_max_hours",
        );
        fails(
            &|s| s.step_up_max_age_seconds = 0,
            "step_up_max_age_seconds",
        );
        for n in [0, 101] {
            fails(
                &|s| s.sign_in_calls_per_second = n,
                "sign_in_calls_per_second must be 1 to 100",
            );
        }
        fails(
            &|s| s.step_up_acr = Some(String::new()),
            "step_up_acr must be",
        );
        fails(
            &|s| s.step_up_acr = Some("urn:a urn:b".into()),
            "step_up_acr must be",
        );
        fails(
            &|s| s.step_up_acr = Some("a".repeat(257)),
            "step_up_acr must be",
        );
        fails(&|s| s.roles.clear(), "nobody could sign in");
        // Spelled out, so that taking a name off the list fails here.
        for claim in [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "nonce",
            "azp",
            "auth_time",
            "acr",
            "amr",
            "at_hash",
            "c_hash",
            "s_hash",
            "sid",
        ] {
            fails(
                &|s| s.tenant_claims = vec!["groups".into(), claim.into()],
                &format!("entry 1: `{claim}` names the provider or the token"),
            );
        }
        fails(
            &|s| s.tenant_claims = vec!["groups".into(), "groups".into()],
            "entry 1: `groups` is listed twice",
        );
        fails(
            &|s| s.tenant_claims = vec![String::new()],
            "entry 0: a claim name of 1 to 128 bytes",
        );
        fails(
            &|s| s.tenant_claims = vec!["a".repeat(129)],
            "entry 0: a claim name of 1 to 128 bytes",
        );
        fails(
            &|s| s.tenant_claims = vec!["gr\noups".into()],
            "entry 0: a claim name of 1 to 128 bytes",
        );
        fails(
            &|s| s.tenant_claims = (0..17).map(|i| format!("c{i}")).collect(),
            "tenant_claims has 17 entries; at most 16",
        );
        fails(&|s| s.roles[0].value = String::new(), "claim and value");
        fails(
            &|s| s.roles[0].scope = Some("tenant-a".into()),
            "scope must be \"platform\" or absent",
        );
        let mut s = section();
        s.roles[0].scope = Some("platform".into());
        s.check(public(), false).unwrap();
        // An unknown role name does not parse.
        let e =
            toml::from_str::<ConsoleRoleMapping>("claim = \"g\"\nvalue = \"v\"\nrole = \"owner\"")
                .unwrap_err()
                .to_string();
        assert!(e.contains("unknown variant"), "{e}");
    }
}
