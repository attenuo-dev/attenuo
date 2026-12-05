//! `[admin_ui.oidc]`: console sign-in through an OpenID Connect provider (ADR-0039 section 9,
//! PR 14 of the multi-tenancy plan).
//!
//! **Not accepted at start yet.** The section is refused when the server starts
//! ([`ConsoleOidcSection::refuse_at_start`]): this release keeps console sessions in memory,
//! so they would not survive a restart or a failover. The next release stores them in the
//! database and lifts the refusal. The section is parsed and checked here so that the code and
//! the tests (through a test-only constructor) share one definition.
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
/// Longest `step_up_max_age_seconds`: one day.
pub const MAX_STEP_UP_SECONDS: u64 = 24 * 60 * 60;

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
    /// How recent a sign-in the sensitive actions will need (step-up, a later release).
    /// Parsed and checked only. Default 300.
    #[serde(default = "default_step_up")]
    pub step_up_max_age_seconds: u64,
    /// Keep the console's token form working while sign-in is on (break-glass). Default
    /// `true`. With `false` a bearer on the console listener is refused; the admin listener
    /// and the CLI are not affected.
    #[serde(default = "default_true")]
    pub allow_token_login: bool,
    /// `[[admin_ui.oidc.roles]]`: which claim values give which role. A sign-in that maps to
    /// no role is refused.
    #[serde(default)]
    pub roles: Vec<ConsoleRoleMapping>,
}

/// One `[[admin_ui.oidc.roles]]` entry: an ID token whose claim `claim` is `value` (or is a
/// list holding `value`) gets `role`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleRoleMapping {
    /// The claim read from the ID token (`groups`, `roles`, `email`, ...).
    pub claim: String,
    /// The value it must have, compared exactly.
    pub value: String,
    /// Only `"platform"` is accepted, or no key: the one scope there is without tenancy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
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
fn default_true() -> bool {
    true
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
    /// The start-up refusal: this release keeps console sessions in memory, so the section is
    /// not accepted from a config file.
    ///
    /// # Errors
    ///
    /// Always.
    pub fn refuse_at_start(&self) -> anyhow::Result<()> {
        anyhow::bail!(
            "[admin_ui.oidc] is not accepted yet: console sign-in is being built (ADR-0039) and \
             this release keeps console sessions in memory, where they would not survive a \
             restart or a failover. A later release stores them in the database and accepts \
             the section. Remove it and log in to the console with an admin token"
        )
    }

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
        if issuer.query().is_some() || issuer.fragment().is_some() || !issuer.username().is_empty()
        {
            anyhow::bail!("[admin_ui.oidc] issuer must have no user, query or fragment");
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
        if self.roles.is_empty() {
            anyhow::bail!(
                "[admin_ui.oidc] has no [[admin_ui.oidc.roles]]: nobody could sign in; map a \
                 claim value to a role"
            );
        }
        for (i, m) in self.roles.iter().enumerate() {
            let at = format!("[[admin_ui.oidc.roles]] entry {}", i + 1);
            if m.claim.is_empty() || m.value.is_empty() {
                anyhow::bail!("{at}: claim and value must not be empty");
            }
            if let Some(scope) = &m.scope {
                if scope != "platform" {
                    anyhow::bail!(
                        "{at}: scope must be \"platform\" or absent (tenant scopes come with \
                         tenancy)"
                    );
                }
            }
        }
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
        assert!(s.allow_token_login);
        let c = s.check(public(), false).unwrap();
        assert_eq!(c.origin, "https://console.example.com");
        assert_eq!(c.ui_path, "/admin/ui/");
        let mut s = section();
        s.redirect_uri = "https://console.example.com:8443/attenuo/admin/ui/callback".into();
        let c = s.check(public(), true).unwrap();
        assert_eq!(c.origin, "https://console.example.com:8443");
        assert_eq!(c.ui_path, "/attenuo/admin/ui/");
    }

    #[test]
    fn the_section_is_refused_at_start() {
        let e = section().refuse_at_start().unwrap_err().to_string();
        assert!(e.contains("[admin_ui.oidc] is not accepted yet"), "{e}");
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
            "no user, query",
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
        fails(&|s| s.roles.clear(), "nobody could sign in");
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
