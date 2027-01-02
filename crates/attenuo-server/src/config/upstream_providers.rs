//! `[[upstream_providers]]` and `[upstreams.credential] kind = "user_connection"`: a tool whose
//! users sign in once, and an upstream that is called with the login they gave (ADR-0046
//! section 8).
//!
//! **Refused at start** with the rest of the second step ([`super::connect`]). The entries and
//! their rules are here. The addresses are in the file and are never discovered: the client
//! secret and the users' logins go to them.
//!
//! No message shows a URL of an entry or the value of an extra parameter, and neither does
//! `Debug` where a secret may stand in it by mistake. The refusal of a tenant's egress rule names
//! the host alone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use attenuo_proxy::credential::url_for_debug;
use attenuo_proxy::{CredentialConfig, CredentialKind, UpstreamConfig};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::token_brokers::{
    absolute_uri, check_upstream_url, normal_form, plain, read_client_files, scope_token,
    BrokerClientAuth, OwnNames, MAX_VALUE_BYTES, PLAIN,
};
use super::Config;
use crate::idp::jwks::has_user_info;

/// Most `[[upstream_providers]]` entries of one file.
pub(crate) const MAX_PROVIDERS: usize = 32;
/// Most `extra_authorize_params` of one entry.
const MAX_EXTRA_PARAMS: usize = 16;
/// The longest name of one of them.
const MAX_PARAM_NAME: usize = 64;
/// The parameters of an authorization request that attenuo sets, or that could change what the
/// request asks for: `extra_authorize_params` has none of them, in any letter case.
const OWN_PARAMS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "client_secret",
    "user_scope",
    "resource",
    "iss",
    "request",
    "request_uri",
    "login_hint",
];
/// GitHub's own host, when an entry of kind `github` has no `base_url`.
pub(super) const GITHUB: &str = "https://github.com";
/// Where the API of GitHub's own host is.
const GITHUB_API: &str = "https://api.github.com";
/// The `iss` of GitHub's own host, by its page on the discovery endpoints. That page says that
/// the documents of other hosts may hold wrong values, so no issuer is made for them.
const GITHUB_ISSUER: &str = "https://github.com/login/oauth";
/// The domain under which GitHub gives each company with data residency a host of its own.
const GITHUB_DATA_RESIDENCY: &str = ".ghe.com";
/// Slack's token endpoint.
const SLACK_TOKEN_URL: &str = "https://slack.com/api/oauth.v2.access";

/// Which words a tool uses on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProviderKind {
    /// OAuth 2.0 as the RFCs have it.
    #[default]
    #[serde(rename = "oauth")]
    OAuth,
    /// GitHub, also with data residency, or a GitHub Enterprise Server
    /// ([`UpstreamProvider::base_url`]).
    #[serde(rename = "github")]
    GitHub,
    /// Slack.
    Slack,
}

impl UpstreamProviderKind {
    /// The kind as the configuration writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            UpstreamProviderKind::OAuth => "oauth",
            UpstreamProviderKind::GitHub => "github",
            UpstreamProviderKind::Slack => "slack",
        }
    }

    /// Whether a sign-in of this kind sends PKCE when the entry has no `pkce`.
    pub(super) fn sends_pkce(self) -> bool {
        match self {
            UpstreamProviderKind::OAuth | UpstreamProviderKind::GitHub => true,
            UpstreamProviderKind::Slack => false,
        }
    }
}

/// One `[[upstream_providers]]` entry: a tool at which attenuo is a client that was registered
/// in advance, and its users sign in. Holds no secret. `Debug` shows the URLs as that of a
/// broker does, and of the extra parameters the names only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamProvider {
    /// What `[upstreams.credential] provider` calls it: 1 to 64 letters, digits, `-` and `_`. A
    /// part of its redirect address, `/connect/callback/<name>`.
    pub name: String,
    /// `oauth` (the default), `github` or `slack`.
    #[serde(default)]
    pub kind: UpstreamProviderKind,
    /// attenuo's client id at the tool.
    pub client_id: String,
    /// The file that holds the client secret (one trailing newline is dropped). On Unix it
    /// must not be open to others, as the TLS private key file.
    pub client_secret_path: PathBuf,
    /// How attenuo authenticates at the token endpoint. For kind `oauth` only; unset is
    /// `client_secret_basic`, which RFC 6749 section 2.3.1 has every server support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<BrokerClientAuth>,
    /// The page of the tool where the user signs in. Required for kind `oauth`, and for no
    /// other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    /// The token endpoint. As [`authorize_url`](Self::authorize_url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Where a login is ended (RFC 7009). For kind `oauth` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_url: Option<String>,
    /// The host of a company with data residency (`https://<name>.ghe.com`) or the GitHub
    /// Enterprise Server: scheme, host and port. For kind `github` only; unset is
    /// `https://github.com`. Every address is built from [`github_origin`](Self::github_origin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// The `iss` of the tool's answers (RFC 9207), compared byte for byte. See
    /// [`known_issuer`](Self::known_issuer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Refuse an answer without `iss`. Needs a [`known_issuer`](Self::known_issuer).
    #[serde(default)]
    pub iss_required: bool,
    /// The `resource` to ask for (RFC 8707).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The scopes to ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// More parameters for the address where the user signs in, such as `prompt`.
    #[serde(default)]
    pub extra_authorize_params: BTreeMap<String, String>,
    /// Send a PKCE challenge (RFC 7636). `None` when the file has no value: then the kind
    /// decides ([`sends_pkce`](Self::sends_pkce)). `false` is for a tool that refuses the
    /// parameters, and a warning at start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkce: Option<bool>,
    /// PEM file of CA certificates this entry's requests trust in addition to the built-in
    /// roots, as `[[idps]] ca_pem_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// Keep a token that never ends. Default `false`: such a login is refused.
    #[serde(default)]
    pub allow_non_expiring: bool,
}

impl std::fmt::Debug for UpstreamProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = |url: &Option<String>| url.as_deref().map(url_for_debug);
        let names: Vec<&String> = self.extra_authorize_params.keys().collect();
        f.debug_struct("UpstreamProvider")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("client_id", &self.client_id)
            .field("client_secret_path", &self.client_secret_path)
            .field("client_auth", &self.client_auth)
            .field("authorize_url", &url(&self.authorize_url))
            .field("token_url", &url(&self.token_url))
            .field("revoke_url", &url(&self.revoke_url))
            .field("base_url", &url(&self.base_url))
            .field("issuer", &url(&self.issuer))
            .field("iss_required", &self.iss_required)
            .field("resource", &url(&self.resource))
            .field("scopes", &self.scopes)
            .field("extra_authorize_params", &names)
            .field("pkce", &self.pkce)
            .field("ca_pem_path", &self.ca_pem_path)
            .field("allow_non_expiring", &self.allow_non_expiring)
            .finish()
    }
}

impl UpstreamProvider {
    /// How messages name the entry.
    pub(crate) fn at(&self) -> String {
        format!(
            "[[upstream_providers]] `{}`",
            crate::clientauth::shown(&self.name)
        )
    }

    /// Is a PKCE challenge sent? As [`pkce`](Self::pkce) says, and without a value yes, but for
    /// kind `slack`: Slack knows an error for an app that has not turned PKCE on
    /// (`pkce_not_allowed`), and an app that turns it on cannot take that back by itself.
    pub fn sends_pkce(&self) -> bool {
        self.pkce.unwrap_or(self.kind.sends_pkce())
    }

    /// What an `iss` in an answer of the tool has to be: [`issuer`](Self::issuer), or without it
    /// GitHub's own at `github.com`. `None` when neither is known.
    pub fn known_issuer(&self) -> Option<&str> {
        let github = || (self.github_origin()? == GITHUB).then_some(GITHUB_ISSUER);
        self.issuer.as_deref().or_else(github)
    }

    /// Scheme, host and port of the GitHub of this entry, with no `/` at the end, as the URL
    /// parser reads [`base_url`](Self::base_url). `None` for another kind, and for a `base_url`
    /// that is not a bare origin, which the start refuses.
    pub fn github_origin(&self) -> Option<String> {
        match (self.kind, &self.base_url) {
            (UpstreamProviderKind::GitHub, Some(base)) => bare_origin(base),
            (UpstreamProviderKind::GitHub, None) => Some(GITHUB.to_owned()),
            _ => None,
        }
    }

    /// Where the REST API of the GitHub of this entry begins, with no `/` at the end:
    /// `api.github.com` for `github.com`, `api.<name>.ghe.com` for `<name>.ghe.com`, and
    /// `/api/v3` on the same host for a GitHub Enterprise Server. `None` as for
    /// [`github_origin`](Self::github_origin).
    pub fn github_api(&self) -> Option<String> {
        let origin = self.github_origin()?;
        if origin == GITHUB {
            return Some(GITHUB_API.to_owned());
        }
        let (scheme, host) = origin.split_once("://")?;
        let name = host.strip_suffix(GITHUB_DATA_RESIDENCY);
        Some(match name {
            Some(name) if !name.is_empty() && !name.contains('.') => {
                format!("{scheme}://api.{host}")
            }
            _ => format!("{origin}/api/v3"),
        })
    }

    /// The token endpoint: that of the entry, or the one of its kind. `None` only for an entry
    /// without a `token_url` or `base_url` that can be used, which the start refuses.
    fn token_endpoint(&self) -> Option<String> {
        match self.kind {
            UpstreamProviderKind::OAuth => self.token_url.clone(),
            UpstreamProviderKind::GitHub => {
                let origin = self.github_origin()?;
                Some(format!("{origin}/login/oauth/access_token"))
            }
            UpstreamProviderKind::Slack => Some(SLACK_TOKEN_URL.to_owned()),
        }
    }

    /// Every URL that requests of the server go to for this entry, with its key: what the egress
    /// rule of a tenant is asked about. Not `authorize_url`, which only the user's browser opens.
    pub(crate) fn called_urls(&self) -> Vec<(&'static str, String)> {
        let given = |key, url: &Option<String>| url.clone().map(|url| (key, url));
        match self.kind {
            UpstreamProviderKind::OAuth => [
                given("token_url", &self.token_url),
                given("revoke_url", &self.revoke_url),
            ]
            .into_iter()
            .flatten()
            .collect(),
            UpstreamProviderKind::GitHub => {
                let key = match self.base_url {
                    Some(_) => "base_url",
                    None => "kind = \"github\"",
                };
                match (self.github_origin(), self.github_api()) {
                    (Some(origin), Some(api)) => vec![(key, origin), (key, api)],
                    // Refused by the check of the entry.
                    _ => given(key, &self.base_url).into_iter().collect(),
                }
            }
            UpstreamProviderKind::Slack => {
                vec![("kind = \"slack\"", SLACK_TOKEN_URL.to_owned())]
            }
        }
    }
}

/// Scheme, host and port of `text`, with no `/` at the end, when it has nothing else than one
/// `/` behind them. That is looked for in the text itself: the parser takes `\` for `/` and
/// resolves `..`, so what it gives as the path does not show it.
fn bare_origin(text: &str) -> Option<String> {
    let (_, rest) = text.split_once("://")?;
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    if !matches!(rest.get(end..), Some("" | "/")) {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    url.origin()
        .is_tuple()
        .then(|| url.origin().ascii_serialization())
}

/// Is the upstream called with the login that its users gave at an `[[upstream_providers]]`
/// entry?
fn uses_a_connection(u: &UpstreamConfig) -> bool {
    u.credential
        .as_ref()
        .is_some_and(|c| c.kind == CredentialKind::UserConnection)
}

/// The rules of `[upstreams.credential]` for `kind = "user_connection"` that depend on nothing
/// but the entry and its URL. The keys of `user_exchange` are refused by
/// [`super::check_exchange_keys`].
///
/// # Errors
///
/// The first rule broken, naming the upstream (`at`), never a value.
pub(crate) fn check_connection_keys(
    at: &str,
    url: &str,
    c: &CredentialConfig,
) -> anyhow::Result<()> {
    if c.kind != CredentialKind::UserConnection {
        if c.provider.is_some() {
            anyhow::bail!("{at}: provider is only for kind = \"user_connection\"; remove it");
        }
        return Ok(());
    }
    for (key, set) in [
        ("secret_env", c.secret_env.is_some()),
        ("secret_path", c.secret_path.is_some()),
        ("header", c.header.is_some()),
        ("allow_insecure_http", c.allow_insecure_http),
    ] {
        if set {
            anyhow::bail!(
                "{at}: {key} is refused with kind = \"user_connection\": the token of each user \
                 comes from the tool, goes in Authorization, and is sent over https:// or to a \
                 loopback host only"
            );
        }
    }
    if c.provider.is_none() {
        anyhow::bail!(
            "{at}: kind = \"user_connection\" needs provider, the name of an \
             [[upstream_providers]] entry"
        );
    }
    check_upstream_url(at, url)
}

/// An address of an entry: `https://`, or `http://` to a loopback host, with no user info and
/// no fragment. No message shows it: it may hold a password.
///
/// # Errors
///
/// The first rule broken, naming the entry (`at`) and the key.
pub(super) fn check_address(at: &str, key: &str, url: &str) -> anyhow::Result<reqwest::Url> {
    if !plain(url) {
        anyhow::bail!("{at}: {key} must be {PLAIN}");
    }
    if reqwest::Url::parse(url).is_ok_and(|u| has_user_info(&u)) {
        anyhow::bail!("{at}: {key} carries user info; remove it");
    }
    crate::idp::jwks::check_fetch_url(url).map_err(|e| anyhow::anyhow!("{at}: {key}: {e}"))?;
    let url = reqwest::Url::parse(url)?;
    if url.fragment().is_some() {
        anyhow::bail!("{at}: {key} has a fragment; remove it");
    }
    Ok(url)
}

/// The list `scopes` of the entry `at`: each one scope, and all of them no longer than one
/// value may be.
pub(super) fn check_scopes(at: &str, scopes: &[String]) -> anyhow::Result<()> {
    let length: usize = scopes.iter().map(|s| s.len() + 1).sum();
    if length > MAX_VALUE_BYTES + 1 || !scopes.iter().all(|s| scope_token(s)) {
        anyhow::bail!(
            "{at}: scopes must be a list with one scope (RFC 6749 section 3.3) in each entry, at \
             most {MAX_VALUE_BYTES} characters in all"
        );
    }
    Ok(())
}

impl Config {
    /// The rules of `[[upstream_providers]]` and of the upstreams that use them, without the
    /// files.
    pub(super) fn check_providers(&self, own: &OwnNames) -> anyhow::Result<()> {
        if self.upstream_providers.len() > MAX_PROVIDERS {
            anyhow::bail!(crate::tenancy::bounds::refusal(
                "[[upstream_providers]]",
                self.upstream_providers.len(),
                MAX_PROVIDERS
            ));
        }
        let mut names = BTreeSet::new();
        for (i, p) in self.upstream_providers.iter().enumerate() {
            if !crate::audit_export::config::name_ok(&p.name) {
                anyhow::bail!(
                    "[[upstream_providers]] entry {i}: name must be 1 to 64 letters, digits, `-` \
                     and `_`"
                );
            }
            if !names.insert(p.name.as_str()) {
                anyhow::bail!("{}: the name is listed twice", p.at());
            }
            check_provider(p, own)?;
        }
        self.check_connected_upstreams()
    }

    /// The rules of the upstreams with `kind = "user_connection"` that need other sections.
    fn check_connected_upstreams(&self) -> anyhow::Result<()> {
        self.check_number_of_upstreams(CredentialKind::UserConnection)?;
        // The first upstream of each provider, with its origin.
        let mut origins: BTreeMap<&str, (&str, String)> = BTreeMap::new();
        for u in self.upstreams.iter().filter(|u| uses_a_connection(u)) {
            let at = format!("[[upstreams]] `{}` credential", u.name);
            if self.dev.allow_root_mint {
                anyhow::bail!(
                    "{at}: kind = \"user_connection\" is refused with [dev] allow_root_mint = \
                     true: POST /admin/root-token names any user, unchecked, so an admin could \
                     act as anyone at the upstream"
                );
            }
            if !self.connect.as_ref().is_some_and(|c| c.enabled) {
                anyhow::bail!(
                    "{at}: kind = \"user_connection\" needs [connect] with enabled = true: the \
                     users sign in on its pages"
                );
            }
            let provider = u.credential.as_ref().and_then(|c| c.provider.as_deref());
            let Some(p) = self
                .upstream_providers
                .iter()
                .find(|p| Some(p.name.as_str()) == provider)
            else {
                anyhow::bail!("{at}: provider names no [[upstream_providers]] entry");
            };
            let origin = origin_of(u);
            match origins.get(p.name.as_str()) {
                Some((other, theirs)) if *theirs != origin => anyhow::bail!(
                    "{at}: its url has another origin (scheme, host and port) than that of the \
                     upstream `{other}`, which has the same provider. Both would get the same \
                     token, and each could use it at the other. Give it an \
                     [[upstream_providers]] entry of its own"
                ),
                Some(_) => {}
                None => {
                    origins.insert(p.name.as_str(), (u.name.as_str(), origin));
                }
            }
        }
        Ok(())
    }

    /// The files of each entry.
    pub(super) fn check_provider_files(&self) -> anyhow::Result<()> {
        let mut entries = self.upstream_providers.iter();
        entries.try_for_each(|p| Self::provider_secret(p).map(drop))
    }

    /// The client secret of an entry. For a tenant other than the default it is called with the
    /// tenant's checked files in place.
    ///
    /// # Errors
    ///
    /// When it, or the entry's CA file, breaks a rule.
    pub(crate) fn provider_secret(p: &UpstreamProvider) -> anyhow::Result<Zeroizing<String>> {
        read_client_files(&p.at(), &p.client_secret_path, p.ca_pem_path.as_deref())
    }

    /// Log what is accepted in `[[upstream_providers]]` and may be a mistake, with the name of
    /// the tenant whose sections are in place.
    pub(crate) fn log_provider_warnings(&self, tenant: Option<&str>) {
        let origin = |p: &UpstreamProvider| {
            let used = self.upstreams.iter().filter(|u| uses_a_connection(u));
            let names = |u: &&UpstreamConfig| {
                let c = u.credential.as_ref();
                c.is_some_and(|c| c.provider.as_deref() == Some(&p.name))
            };
            used.into_iter().find(names).map(origin_of)
        };
        let client = |p: &UpstreamProvider| {
            let token_url = p.token_endpoint().as_deref().map(normal_form);
            (token_url, p.client_id.clone())
        };
        for (i, p) in self.upstream_providers.iter().enumerate() {
            let here = origin(p);
            if here.is_none() {
                tracing::warn!(
                    tenant,
                    provider = %p.name,
                    "[[upstream_providers]]: no upstream uses this entry, so the pages do not \
                     offer it"
                );
            }
            if p.known_issuer().is_none() {
                tracing::warn!(
                    tenant,
                    provider = %p.name,
                    "[[upstream_providers]]: this entry has no issuer: an answer with `iss` is \
                     refused, and only the redirect address of its own tells its answers from \
                     those of another tool"
                );
            }
            if p.pkce == Some(false) {
                tracing::warn!(
                    tenant,
                    provider = %p.name,
                    "[[upstream_providers]]: pkce = false: the tool cannot tell whether a code \
                     comes from the browser it was made for"
                );
            }
            for other in self.upstream_providers.iter().take(i) {
                let there = origin(other);
                let two = here.is_some() && there.is_some() && here != there;
                if two && client(p) == client(other) {
                    tracing::warn!(
                        tenant,
                        provider = %p.name,
                        other = %other.name,
                        "[[upstream_providers]]: two entries have the same token_url and \
                         client_id, and their upstreams have two origins: a token of one may be \
                         good at the other"
                    );
                }
            }
        }
    }
}

/// Scheme, host and port of an upstream whose URL was checked.
fn origin_of(u: &UpstreamConfig) -> String {
    reqwest::Url::parse(&u.url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default()
}

/// The rules of one entry, without its files.
fn check_provider(p: &UpstreamProvider, own: &OwnNames) -> anyhow::Result<()> {
    let at = p.at();
    let kind = p.kind.as_str();
    if !plain(&p.client_id) {
        anyhow::bail!("{at}: client_id must be {PLAIN}");
    }
    if let Some(key) = own.token_audience(&p.client_id) {
        anyhow::bail!(
            "{at}: client_id is {key}. A tool may take its client's id for the `aud` of a token, \
             and then attenuo's own tokens would pass for one. Use another client id"
        );
    }
    let is_oauth = p.kind == UpstreamProviderKind::OAuth;
    for (key, url, required) in [
        ("authorize_url", &p.authorize_url, true),
        ("token_url", &p.token_url, true),
        ("revoke_url", &p.revoke_url, false),
    ] {
        match url {
            Some(_) if !is_oauth => anyhow::bail!(
                "{at}: {key} is only for kind = \"oauth\": the addresses of kind = \"{kind}\" \
                 are known; remove it"
            ),
            Some(url) => {
                let url = check_address(&at, key, url)?;
                if key == "authorize_url" && url.query().is_some() {
                    anyhow::bail!(
                        "{at}: authorize_url has a query; put its parameters in \
                         extra_authorize_params"
                    );
                }
            }
            None if is_oauth && required => {
                anyhow::bail!("{at}: kind = \"oauth\" needs {key}")
            }
            None => {}
        }
    }
    if p.client_auth.is_some() && !is_oauth {
        anyhow::bail!(
            "{at}: client_auth is only for kind = \"oauth\": how to authenticate with kind = \
             \"{kind}\" is known; remove it"
        );
    }
    if let Some(base) = &p.base_url {
        if p.kind != UpstreamProviderKind::GitHub {
            anyhow::bail!("{at}: base_url is only for kind = \"github\"; remove it");
        }
        check_address(&at, "base_url", base)?;
        if bare_origin(base).is_none() {
            anyhow::bail!("{at}: base_url must be scheme, host and port, with no path and query");
        }
    }
    if let Some(issuer) = &p.issuer {
        if check_address(&at, "issuer", issuer)?.query().is_some() {
            anyhow::bail!("{at}: issuer has a query; an issuer has none (RFC 8414)");
        }
    } else if p.iss_required && p.known_issuer().is_none() {
        anyhow::bail!("{at}: iss_required = true needs issuer, the value to compare with");
    }
    if let Some(resource) = &p.resource {
        let no_user = || reqwest::Url::parse(resource).is_ok_and(|url| !has_user_info(&url));
        if !absolute_uri(resource) || !no_user() {
            anyhow::bail!(
                "{at}: resource must be an absolute URI with no user info and no fragment (RFC \
                 8707)"
            );
        }
    }
    check_scopes(&at, &p.scopes)?;
    if p.kind == UpstreamProviderKind::Slack && p.scopes.iter().any(|s| s.contains(',')) {
        anyhow::bail!("{at}: a scope has a comma, which separates two scopes at Slack");
    }
    check_extra_params(p)
}

/// The rules of `extra_authorize_params`.
fn check_extra_params(p: &UpstreamProvider) -> anyhow::Result<()> {
    let at = format!("{}: extra_authorize_params", p.at());
    if p.extra_authorize_params.len() > MAX_EXTRA_PARAMS {
        anyhow::bail!("{at}: the most is {MAX_EXTRA_PARAMS} parameters");
    }
    let mut names = BTreeSet::new();
    for (name, value) in &p.extra_authorize_params {
        // No other character: some servers read `user.scope` and `user_scope` as one name.
        let known = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        if name.is_empty() || name.len() > MAX_PARAM_NAME || !name.bytes().all(known) {
            anyhow::bail!(
                "{at}: a name must be 1 to {MAX_PARAM_NAME} letters, digits, `_` and `-`"
            );
        }
        let lower = name.to_ascii_lowercase();
        if OWN_PARAMS.contains(&lower.as_str()) {
            anyhow::bail!(
                "{at} must not set `{lower}`: attenuo sets it itself, has a key of its own for \
                 it, or never sends it"
            );
        }
        if p.kind == UpstreamProviderKind::GitHub && lower == "prompt" {
            anyhow::bail!(
                "{at} must not set `prompt` with kind = \"github\": attenuo asks GitHub to show \
                 its account picker with it"
            );
        }
        if !names.insert(lower.clone()) {
            anyhow::bail!(
                "{at}: `{lower}` is there twice, in two spellings that differ in letter case \
                 only. A tool may read both as one name"
            );
        }
        let printable = value.bytes().all(|b| (0x20..=0x7e).contains(&b));
        if value.is_empty() || value.len() > MAX_VALUE_BYTES || !printable {
            anyhow::bail!(
                "{at}: the value of `{lower}` must be 1 to {MAX_VALUE_BYTES} characters of \
                 printable ASCII"
            );
        }
    }
    Ok(())
}
