//! `[[token_brokers]]` and `[upstreams.credential] kind = "user_exchange"`: an upstream called
//! with a token of the user, which a token endpoint of the company gives for a statement
//! attenuo signs (ADR-0046 sections 1 to 3).
//!
//! **Experimental.** The entries, the credential kind and `[[idps]] user_key_claim` are parsed
//! and checked here, for the server's own file and for that of each tenant
//! ([`Config::check_token_brokers_of`]), and a server that has one logs a warning. Without them
//! nothing changes, and none of them is serialized when absent, so the section digests are as
//! before. The exchange itself is in [`crate::user_exchange`].
//!
//! **Two spellings of one URL.** A rule that says two values must differ, or must not lead to
//! the same place, compares their [`normal_form`]. A rule that says a value must be a known one
//! (`idp`) compares it byte for byte, as the token's `iss` is compared.

use crate::idp::jwks::has_user_info;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use attenuo_core::TenantId;
use attenuo_proxy::credential::{
    name_for_debug, url_for_debug, MAX_SECRET_BYTES, MIN_SECRET_BYTES,
};
use attenuo_proxy::{CredentialConfig, CredentialKind, UpstreamConfig};
use attenuo_token::{UserKeyClaim, JWT_TOKEN_TYPE_URN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Config;

/// The default `max_cache_seconds`.
pub const DEFAULT_MAX_CACHE_SECONDS: u64 = 300;
/// The shortest and longest `max_cache_seconds`: thirty seconds to one hour. A token is kept
/// from before it was asked for, which can take ten seconds, and a new one is asked for no
/// sooner than ten seconds after the last request ended. A shorter time could leave a user
/// without a token between the two.
pub const MAX_CACHE_SECONDS_RANGE: (u64, u64) = (30, 3_600);
/// The longest `client_id`, `assertion_audience`, `scope`, `resource`, `audience` or
/// `subject_token_type`, in bytes.
pub(super) const MAX_VALUE_BYTES: usize = 2_048;
/// Most `[[token_brokers]]` entries of one file: each has its own places for requests.
pub(crate) const MAX_BROKERS: usize = 32;
/// Most upstreams with `kind = "user_exchange"` in one file, and most with `kind =
/// "user_connection"`: each has metric series of its own, and a tenant's file is written by the
/// tenant.
const MAX_PER_USER_UPSTREAMS: usize = 128;

/// The OAuth grant a broker takes the statement in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerGrant {
    /// The JWT bearer grant (RFC 7523 section 2.1).
    JwtBearer,
    /// Token exchange (RFC 8693).
    TokenExchange,
}

/// How attenuo authenticates at a token endpoint, that of a `[[token_brokers]]` or of an
/// `[[upstream_providers]]` entry (RFC 6749 section 2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerClientAuth {
    /// HTTP Basic.
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form.
    ClientSecretPost,
}

/// One `[[token_brokers]]` entry: a token endpoint of the company that trusts attenuo's keys.
/// Holds no secret. An operator may write one into a URL by mistake, so `Debug` shows the URLs
/// without what could be one ([`url_for_debug`]), also those the start checks refuse.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenBroker {
    /// What `[upstreams.credential] broker` calls it: 1 to 64 letters, digits, `-` and `_`.
    pub name: String,
    /// The token endpoint: `https://`, or `http://` on a loopback host.
    pub token_url: String,
    /// The grant it takes the statement in.
    pub grant: BrokerGrant,
    /// The `aud` of the statement. No token of attenuo may have it, so it is not `[issuer]
    /// audience`, `[issuer] issuer`, `[server] public_url` or an MCP endpoint.
    pub assertion_audience: String,
    /// Whose users it knows: the `issuer` of an `[[idps]]` entry, byte for byte.
    pub idp: String,
    /// attenuo's client id there. Not `[issuer] audience`.
    pub client_id: String,
    /// How attenuo authenticates there.
    pub client_auth: BrokerClientAuth,
    /// The file that holds the client secret (one trailing newline is dropped). On Unix it
    /// must not be open to others, as the TLS private key file.
    pub client_secret_path: PathBuf,
    /// The longest a token is sent, in seconds, whatever the broker says. Default
    /// [`DEFAULT_MAX_CACHE_SECONDS`]; 30 to 3600.
    #[serde(default = "default_max_cache_seconds")]
    pub max_cache_seconds: u64,
    /// PEM file of CA certificates this entry's requests trust in addition to the built-in
    /// roots, as `[[idps]] ca_pem_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// The `subject_token_type` of the exchange, a URI. Only with `grant = "token_exchange"`.
    /// Default [`JWT_TOKEN_TYPE_URN`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_token_type: Option<String>,
}

fn default_max_cache_seconds() -> u64 {
    DEFAULT_MAX_CACHE_SECONDS
}

impl std::fmt::Debug for TokenBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBroker")
            .field("name", &self.name)
            .field("token_url", &url_for_debug(&self.token_url))
            .field("grant", &self.grant)
            .field(
                "assertion_audience",
                &name_for_debug(&self.assertion_audience),
            )
            .field("idp", &url_for_debug(&self.idp))
            .field("client_id", &self.client_id)
            .field("client_auth", &self.client_auth)
            .field("client_secret_path", &self.client_secret_path)
            .field("max_cache_seconds", &self.max_cache_seconds)
            .field("ca_pem_path", &self.ca_pem_path)
            .field(
                "subject_token_type",
                &self.subject_token_type.as_deref().map(url_for_debug),
            )
            .finish()
    }
}

impl TokenBroker {
    /// `subject_token_type`, or its default.
    pub fn subject_token_type(&self) -> &str {
        self.subject_token_type
            .as_deref()
            .unwrap_or(JWT_TOKEN_TYPE_URN)
    }

    /// How messages name the entry.
    pub(crate) fn at(&self) -> String {
        format!("[[token_brokers]] `{}`", self.name)
    }
}

/// The form in which two values are compared that must not mean the same place. It is
/// stricter than RFC 3986 section 6.2: when in doubt two spellings are the same.
///
/// For an absolute URL with a host it is `scheme://host:port/path`, where
///
/// - scheme and host are in lower case, a final dot of the host is dropped, an IPv6 address
///   that stands for an IPv4 one is that one, and every loopback address is `localhost`;
/// - the port is written out, the scheme's own when the URL has none;
/// - each segment of the path ends at its first `;`, then the path is percent-decoded once,
///   and each segment it has now ends at its first `;` too (some servers drop such a parameter
///   before they decode the path, and some after). `.` and `..` are resolved, empty segments
///   and a final `/` are dropped, and letter case is ignored;
/// - user info, query and fragment are left out.
///
/// Anything else is its text in lower case, without white space at either end.
pub(crate) fn normal_form(value: &str) -> String {
    let text = value.trim();
    let as_text = || text.to_lowercase();
    let Ok(url) = reqwest::Url::parse(text) else {
        return as_text();
    };
    let Some(host) = url.host_str().map(|h| h.trim_end_matches('.')) else {
        return as_text();
    };
    if host.is_empty() {
        return as_text();
    }
    // An IPv6 address is in brackets, and may stand for an IPv4 one (`[::ffff:10.0.0.5]`).
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    let host = match ip.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) if ip.is_loopback() => "localhost".to_owned(),
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_owned(),
    };
    let mut out = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port_or_known_default() {
        out.push_str(&format!(":{port}"));
    }
    let raw: Vec<&str> = url.path().split('/').map(without_parameter).collect();
    let path = percent_decoded(&raw.join("/"));
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match without_parameter(segment) {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    out.to_lowercase()
}

/// The form in which two `resource` values are compared: the [`normal_form`] and the query as
/// it is written. Some servers tell their endpoints apart by the query. The broker decides what
/// a `resource` means, so two that differ there count as two, and a sensible setup is not
/// refused.
fn resource_form(value: &str) -> (String, Option<String>) {
    let query = reqwest::Url::parse(value)
        .ok()
        .and_then(|url| url.query().map(str::to_owned));
    (normal_form(value), query)
}

/// The segment of a path up to its first `;`.
fn without_parameter(segment: &str) -> &str {
    segment.split(';').next().unwrap_or_default()
}

/// `text` with each `%xx` replaced by its byte, once. Bytes that are not UTF-8 become U+FFFD.
fn percent_decoded(text: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let decoded = match (byte, hex(bytes.get(at + 1)), hex(bytes.get(at + 2))) {
            (b'%', Some(high), Some(low)) => u8::try_from(high * 16 + low).ok(),
            _ => None,
        };
        at += if decoded.is_some() { 3 } else { 1 };
        out.push(decoded.unwrap_or(byte));
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The names under which attenuo's own tokens are made: what a statement's `aud` and a
/// client id at a broker must not be. In [`normal_form`].
pub(super) struct OwnNames {
    audiences: Vec<String>,
    issuers: Vec<String>,
    public_url: Option<String>,
}

impl OwnNames {
    /// The names of the deployment, and for a tenant its own beside them. `section` is the one
    /// whose check asks.
    pub(super) fn of(
        config: &Config,
        tenant: Option<&TenantId>,
        section: &str,
    ) -> anyhow::Result<Self> {
        let mut names = Self {
            audiences: vec![normal_form(&config.issuer.audience)],
            issuers: vec![normal_form(&config.issuer.issuer)],
            public_url: config.server.public_url.as_deref().map(normal_form),
        };
        if let Some(tenant) = tenant {
            let public = config.server.public_url.as_deref().ok_or_else(|| {
                anyhow::anyhow!("{section} of a tenant needs [server] public_url")
            })?;
            let own = normal_form(&crate::tenancy::keys::issuer_url(public, tenant));
            names.audiences.push(own.clone());
            names.issuers.push(own);
        }
        Ok(names)
    }

    /// The key whose value `value` is, when a token of attenuo may have it as an `aud`: the
    /// audience, or an MCP endpoint, of the platform or of any tenant. Every name counts as an
    /// endpoint's, because an upstream may be added later.
    pub(super) fn token_audience(&self, value: &str) -> Option<&'static str> {
        let value = normal_form(value);
        if self.audiences.contains(&value) {
            return Some("[issuer] audience");
        }
        let rest = value.strip_prefix(self.public_url.as_deref()?)?;
        ["/mcp", "/t"]
            .iter()
            .filter_map(|p| rest.strip_prefix(p))
            .any(|rest| rest.is_empty() || rest.starts_with('/'))
            .then_some("an MCP endpoint or a tenant's URL under [server] public_url")
    }

    /// As [`token_audience`](Self::token_audience), and the names that stand for attenuo
    /// itself.
    fn own(&self, value: &str) -> Option<&'static str> {
        let normal = normal_form(value);
        if self.issuers.contains(&normal) {
            return Some("[issuer] issuer");
        }
        if self.public_url.as_ref() == Some(&normal) {
            return Some("[server] public_url");
        }
        self.token_audience(value)
    }
}

/// Is `value` 1 to [`MAX_VALUE_BYTES`] bytes of ASCII with no space or control character?
pub(super) fn plain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value.bytes().all(|b| b.is_ascii_graphic())
}

/// What [`plain`] asks for, in messages.
pub(super) const PLAIN: &str = "1 to 2048 characters of ASCII with no space";

/// The scopes of `scope`, or `None` when it is not a scope (RFC 6749 section 3.3): one or more
/// tokens, one space between two.
fn scopes(scope: &str) -> Option<BTreeSet<&str>> {
    (scope.len() <= MAX_VALUE_BYTES && scope.split(' ').all(scope_token))
        .then(|| scope.split(' ').collect())
}

/// Is `text` one scope (RFC 6749 section 3.3)?
pub(super) fn scope_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// Is `value` an absolute URI with no fragment (RFC 8707 section 2)?
pub(super) fn absolute_uri(value: &str) -> bool {
    plain(value) && reqwest::Url::parse(value).is_ok_and(|u| u.fragment().is_none())
}

/// The keys of `[upstreams.credential]` that only a `user_exchange` has, which are set in `c`.
fn exchange_keys(c: &CredentialConfig) -> Option<&'static str> {
    [
        ("broker", c.broker.is_some()),
        ("scope", c.scope.is_some()),
        ("resource", c.resource.is_some()),
        ("audience", c.audience.is_some()),
    ]
    .into_iter()
    .find_map(|(key, set)| set.then_some(key))
}

/// The rules of `[upstreams.credential]` that depend on nothing but the entry and its URL:
/// the keys of one kind are refused with another, and for `user_exchange` everything else that
/// can be said without the broker.
///
/// # Errors
///
/// The first rule broken, naming the upstream (`at`), never a value.
pub(crate) fn check_exchange_keys(at: &str, url: &str, c: &CredentialConfig) -> anyhow::Result<()> {
    if c.kind != CredentialKind::UserExchange {
        if let Some(key) = exchange_keys(c) {
            anyhow::bail!("{at}: {key} is only for kind = \"user_exchange\"; remove it");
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
                "{at}: {key} is refused with kind = \"user_exchange\": the token of each user \
                 comes from the broker, goes in Authorization, and is sent over https:// or to a \
                 loopback host only"
            );
        }
    }
    if c.scope.as_deref().is_some_and(|s| scopes(s).is_none()) {
        anyhow::bail!(
            "{at}: scope must be one or more scopes (RFC 6749 section 3.3) with one space \
             between two, at most {MAX_VALUE_BYTES} characters"
        );
    }
    if c.resource.as_deref().is_some_and(|r| !absolute_uri(r)) {
        anyhow::bail!("{at}: resource must be an absolute URI with no fragment (RFC 8707)");
    }
    if c.audience.as_deref().is_some_and(|a| !plain(a)) {
        anyhow::bail!("{at}: audience must be {PLAIN}");
    }
    if c.scope.is_none() && c.resource.is_none() && c.audience.is_none() {
        anyhow::bail!(
            "{at}: set at least one of audience, resource and scope, so that the broker makes a \
             token for this upstream only"
        );
    }
    check_upstream_url(at, url)
}

/// The URL rule of a user's credential: `https://`, or `http://` to a loopback host.
pub(super) fn check_upstream_url(at: &str, url: &str) -> anyhow::Result<()> {
    if reqwest::Url::parse(url).is_ok_and(|u| has_user_info(&u)) {
        anyhow::bail!(
            "{at}: the upstream url carries user info, a second credential; remove it from the \
             URL"
        );
    }
    crate::idp::jwks::check_fetch_url(url)
        .map_err(|e| anyhow::anyhow!("{at}: the upstream url: {e}"))
}

/// The client secret of each `[[token_brokers]]` entry, in the order of the entries, as the
/// start checks read and checked it: the exchange uses these and reads no file again. `Debug`
/// shows how many there are.
#[derive(Default)]
pub struct BrokerSecrets(Vec<Zeroizing<String>>);

impl BrokerSecrets {
    /// One for each entry, in order.
    pub(crate) fn into_inner(self) -> Vec<Zeroizing<String>> {
        self.0
    }
}

impl std::fmt::Debug for BrokerSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BrokerSecrets({} secrets)", self.0.len())
    }
}

impl Config {
    /// Every start check of `[[token_brokers]]`, `[upstreams.credential] kind =
    /// "user_exchange"` and `[[idps]] user_key_claim`, the client secret and CA files
    /// included. Call after [`Config::check_upstream_credentials`]. A broker no upstream uses
    /// is accepted with a warning. Gives the client secrets it read.
    ///
    /// # Errors
    ///
    /// The first rule of ADR-0046 sections 1 to 3 that is broken. The message names the entry
    /// and the key, never the client secret or a URL of the broker.
    pub fn check_token_brokers(&self) -> anyhow::Result<BrokerSecrets> {
        self.check_token_brokers_of(None, false)
    }

    /// [`check_token_brokers`](Self::check_token_brokers) for the platform config with the
    /// sections of `tenant` in place: the names of the platform and of the tenant are both
    /// refused where attenuo's own names are. Logs nothing when `quiet`: the caller then logs
    /// the warnings itself where it needs them ([`Config::log_unused_brokers`]).
    pub(crate) fn check_token_brokers_of(
        &self,
        tenant: Option<&TenantId>,
        quiet: bool,
    ) -> anyhow::Result<BrokerSecrets> {
        self.check_user_key_claims()?;
        if self.token_brokers.len() > MAX_BROKERS {
            anyhow::bail!(
                "[[token_brokers]]: there are {} entries, and the most is {MAX_BROKERS}",
                self.token_brokers.len()
            );
        }
        let own = OwnNames::of(self, tenant, "[[token_brokers]]")?;
        let mut names = BTreeSet::new();
        for (i, b) in self.token_brokers.iter().enumerate() {
            if !crate::audit_export::config::name_ok(&b.name) {
                anyhow::bail!(
                    "[[token_brokers]] entry {i}: name must be 1 to 64 letters, digits, `-` \
                     and `_`"
                );
            }
            if !names.insert(b.name.as_str()) {
                anyhow::bail!("{}: the name is listed twice", b.at());
            }
            self.check_broker(b, &own)?;
        }
        check_one_idp_per_broker(&self.token_brokers)?;
        self.check_user_exchange_upstreams()?;
        if !quiet {
            self.log_unused_brokers(tenant.map(TenantId::as_str));
        }
        // Last, because they read files.
        let secrets: anyhow::Result<_> =
            self.token_brokers.iter().map(check_broker_files).collect();
        Ok(BrokerSecrets(secrets?))
    }

    /// `[[idps]] user_key_claim`: the claim is one that the tokens carry.
    pub(super) fn check_user_key_claims(&self) -> anyhow::Result<()> {
        for idp in &self.idps {
            let oid = UserKeyClaim::Oid.as_str();
            if idp.user_key_claim == Some(UserKeyClaim::Oid)
                && !idp.attribute_claims.iter().any(|c| c == oid)
            {
                anyhow::bail!(
                    "[[idps]] `{}`: user_key_claim = \"oid\" needs \"oid\" in attribute_claims: \
                     attenuo reads it from the attributes a token carries",
                    crate::idp::jwks::url_for_log(&idp.issuer)
                );
            }
        }
        Ok(())
    }

    /// The `idp` of the entry `at`: the issuer of an `[[idps]]` entry, and of no
    /// `[[wag_issuers]]` entry.
    pub(super) fn check_idp_of_people(&self, at: &str, idp: &str) -> anyhow::Result<()> {
        if !self.idps.iter().any(|i| i.issuer == idp) {
            anyhow::bail!(
                "{at}: idp is not the issuer of an [[idps]] entry (compared byte for byte)"
            );
        }
        let idp = normal_form(idp);
        if self
            .wag_issuers
            .iter()
            .any(|w| normal_form(&w.issuer) == idp)
        {
            anyhow::bail!(
                "{at}: idp is also the issuer of a [[wag_issuers]] entry. A workload is not a \
                 person and has no account to act with, and the issuer alone does not tell it \
                 from a user"
            );
        }
        Ok(())
    }

    /// The rules of one entry, without its files.
    fn check_broker(&self, b: &TokenBroker, own: &OwnNames) -> anyhow::Result<()> {
        let at = b.at();
        // No message shows the URL: it may hold a password.
        if !plain(&b.token_url) {
            anyhow::bail!("{at}: token_url must be {PLAIN}");
        }
        if reqwest::Url::parse(&b.token_url).is_ok_and(|u| has_user_info(&u)) {
            anyhow::bail!(
                "{at}: token_url carries user info; remove it: attenuo authenticates with \
                 client_id and the secret in client_secret_path"
            );
        }
        crate::idp::jwks::check_fetch_url(&b.token_url)
            .map_err(|e| anyhow::anyhow!("{at}: token_url: {e}"))?;
        let url = reqwest::Url::parse(&b.token_url)?;
        if url.fragment().is_some() {
            anyhow::bail!("{at}: token_url has a fragment; remove it");
        }
        // Servers do not agree on what these mean, so no comparison says whether two such
        // paths are one endpoint.
        let path = url.path().to_ascii_lowercase();
        if [";", "%3b", "%2f", "%5c", "%25"]
            .iter()
            .any(|c| path.contains(c))
        {
            anyhow::bail!(
                "{at}: the path of token_url has a `;`, or an encoded `;`, `/`, `\\` or `%`; \
                 servers read these in different ways"
            );
        }
        if !plain(&b.assertion_audience) {
            anyhow::bail!("{at}: assertion_audience must be {PLAIN}");
        }
        if let Some(key) = own.own(&b.assertion_audience) {
            anyhow::bail!(
                "{at}: assertion_audience is {key}. The statement attenuo signs for the broker \
                 and attenuo's own tokens have the same key and issuer, so the broker could \
                 take one for the other. Use a value that names the broker"
            );
        }
        if !plain(&b.client_id) {
            anyhow::bail!("{at}: client_id must be {PLAIN}");
        }
        if let Some(key) = own.token_audience(&b.client_id) {
            anyhow::bail!(
                "{at}: client_id is {key}. A broker may take its client's id for the `aud` of a \
                 statement, and then attenuo's own tokens would pass for one. Use another \
                 client id"
            );
        }
        self.check_idp_of_people(&at, &b.idp)?;
        let (lo, hi) = MAX_CACHE_SECONDS_RANGE;
        if !(lo..=hi).contains(&b.max_cache_seconds) {
            anyhow::bail!("{at}: max_cache_seconds must be from {lo} to {hi}");
        }
        if let Some(t) = &b.subject_token_type {
            if b.grant != BrokerGrant::TokenExchange {
                anyhow::bail!("{at}: subject_token_type is only for grant = \"token_exchange\"");
            }
            if !absolute_uri(t) {
                anyhow::bail!("{at}: subject_token_type must be an absolute URI (RFC 8693)");
            }
        }
        Ok(())
    }

    /// Not too many upstreams have a credential of `kind`, which is one of the user's own.
    pub(super) fn check_number_of_upstreams(&self, kind: CredentialKind) -> anyhow::Result<()> {
        let credentials = self.upstreams.iter().filter_map(|u| u.credential.as_ref());
        let count = credentials.filter(|c| c.kind == kind).count();
        if count > MAX_PER_USER_UPSTREAMS {
            anyhow::bail!(
                "[[upstreams]]: {count} entries have a credential of kind = \"{kind}\", and the \
                 most is {MAX_PER_USER_UPSTREAMS}"
            );
        }
        Ok(())
    }

    /// The rules of the upstreams with a user credential that need the brokers.
    fn check_user_exchange_upstreams(&self) -> anyhow::Result<()> {
        self.check_number_of_upstreams(CredentialKind::UserExchange)?;
        // The upstream of each target, by token endpoint, audience, resource and scopes.
        let mut targets = BTreeMap::new();
        for u in &self.upstreams {
            let Some(c) = u
                .credential
                .as_ref()
                .filter(|c| c.kind == CredentialKind::UserExchange)
            else {
                continue;
            };
            let at = format!("[[upstreams]] `{}` credential", u.name);
            if self.dev.allow_root_mint {
                anyhow::bail!(
                    "{at}: kind = \"user_exchange\" is refused with [dev] allow_root_mint = \
                     true: POST /admin/root-token names any user, unchecked, so an admin could \
                     act as anyone at the upstream"
                );
            }
            let Some(broker) = &c.broker else {
                anyhow::bail!(
                    "{at}: kind = \"user_exchange\" needs broker, the name of a \
                     [[token_brokers]] entry"
                );
            };
            let Some(b) = self.token_brokers.iter().find(|b| b.name == *broker) else {
                anyhow::bail!("{at}: broker names no [[token_brokers]] entry");
            };
            if b.grant == BrokerGrant::JwtBearer && c.audience.is_some() {
                anyhow::bail!(
                    "{at}: audience is refused with a broker of grant = \"jwt_bearer\": that \
                     grant has no such field. Use resource or scope"
                );
            }
            let target = (
                normal_form(&b.token_url),
                c.audience.as_deref().map(normal_form),
                c.resource.as_deref().map(resource_form),
                c.scope.as_deref().and_then(scopes),
            );
            if let Some(other) = targets.insert(target, u.name.as_str()) {
                anyhow::bail!(
                    "{at}: it asks for the same audience, resource and scope as the upstream \
                     `{other}`, at the same token_url. The token of one would then be good at \
                     the other. Make them differ (the order of the scopes does not count)"
                );
            }
        }
        Ok(())
    }

    /// Warn of each `[[token_brokers]]` entry that no upstream uses, with the name of the
    /// tenant whose sections are in place.
    pub(crate) fn log_unused_brokers(&self, tenant: Option<&str>) {
        let used: BTreeSet<&str> = self
            .upstreams
            .iter()
            .filter(|u| exchanges(u))
            .filter_map(|u| u.credential.as_ref()?.broker.as_deref())
            .collect();
        for b in self.token_brokers.iter() {
            if !used.contains(b.name.as_str()) {
                tracing::warn!(
                    tenant,
                    broker = %b.name,
                    "[[token_brokers]]: no upstream uses this entry"
                );
            }
        }
    }

    /// The first setting of a call with the user's own token that the file has (ADR-0046): a
    /// `[[token_brokers]]` entry, an upstream with `kind = "user_exchange"`, or an `[[idps]]
    /// user_key_claim`. `None` when it has none.
    fn user_credential_setting(&self) -> Option<&'static str> {
        let upstream = || self.upstreams.iter().any(exchanges);
        let claim = || self.idps.iter().any(|i| i.user_key_claim.is_some());
        if !self.token_brokers.is_empty() {
            Some("[[token_brokers]]")
        } else if upstream() {
            Some("[upstreams.credential] kind = \"user_exchange\"")
        } else if claim() {
            Some("[[idps]] user_key_claim")
        } else {
            None
        }
    }

    /// Say in the log that the feature is experimental, when the file uses it.
    pub(crate) fn warn_of_user_credentials(&self) {
        if let Some(setting) = self.user_credential_setting() {
            tracing::warn!(
                setting,
                "calling an upstream with the user's own token is experimental: it may change \
                 in any release (ADR-0046)"
            );
        }
    }
}

/// Two entries that may be one broker serve the users of one provider: the broker knows a user
/// by the `sub` of the statement, and that of one provider can be that of another.
fn check_one_idp_per_broker(brokers: &[TokenBroker]) -> anyhow::Result<()> {
    for (i, a) in brokers.iter().enumerate() {
        for b in brokers.iter().skip(i + 1).filter(|b| b.idp != a.idp) {
            let key = if normal_form(&a.token_url) == normal_form(&b.token_url) {
                "token_url"
            } else if normal_form(&a.assertion_audience) == normal_form(&b.assertion_audience) {
                "assertion_audience"
            } else {
                continue;
            };
            anyhow::bail!(
                "{}: it has the {key} of the entry `{}` and another idp. A broker serves the \
                 users of one provider only: it could take a user of one for the user of the \
                 same name of the other",
                b.at(),
                a.name
            );
        }
    }
    Ok(())
}

/// Is the upstream called with a token that a `[[token_brokers]]` entry gives?
pub(crate) fn exchanges(u: &UpstreamConfig) -> bool {
    u.credential
        .as_ref()
        .is_some_and(|c| c.kind == CredentialKind::UserExchange)
}

/// The files of one entry ([`read_client_files`]).
fn check_broker_files(b: &TokenBroker) -> anyhow::Result<Zeroizing<String>> {
    read_client_files(&b.at(), &b.client_secret_path, b.ca_pem_path.as_deref())
}

/// The files of an entry (`at`) at whose token endpoint attenuo is a client: the client secret,
/// by the rules of `[upstreams.credential] secret_path`, and the CA certificates. Gives the
/// secret, without its line end.
pub(super) fn read_client_files(
    at: &str,
    client_secret_path: &Path,
    ca_pem_path: Option<&Path>,
) -> anyhow::Result<Zeroizing<String>> {
    let no_file = |p: &Path| p.as_os_str().is_empty();
    if no_file(client_secret_path) {
        anyhow::bail!("{at}: client_secret_path must name a file");
    }
    let (source, secret) = crate::upstream_credentials::read_secret(
        at,
        "client_secret",
        None,
        Some(client_secret_path),
        &|_: &str| None,
    )?;
    let secret = Zeroizing::new(crate::upstream_credentials::strip_one_newline(&secret).to_owned());
    let printable = secret.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&secret.len())
        || !printable
        || secret.trim() != secret.as_str()
    {
        anyhow::bail!(
            "{at}: {source}: the secret must be {MIN_SECRET_BYTES} to {MAX_SECRET_BYTES} \
             characters of printable ASCII with no space at either end"
        );
    }
    if let Some(path) = ca_pem_path {
        if no_file(path) {
            anyhow::bail!("{at}: ca_pem_path must name a file");
        }
        let shown = path.display();
        let roots = crate::idp::jwks::read_ca_pem(path)
            .map_err(|e| anyhow::anyhow!("{at}: ca_pem_path {shown}: {e}"))?;
        crate::idp::jwks::fetch_client(std::time::Duration::from_secs(10), &roots).map_err(
            |e| {
                anyhow::anyhow!(
                    "{at}: ca_pem_path {shown}: a certificate cannot be used as a trust anchor \
                     ({})",
                    crate::idp::jwks::error_chain(&e)
                )
            },
        )?;
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::{normal_form, resource_form, TokenBroker};

    /// Each group is one place in several spellings, and no two groups are the same place.
    #[test]
    fn the_normal_form_of_a_url_is_the_same_for_every_spelling() {
        let groups: &[&[&str]] = &[
            &[
                "https://sso.test/realms/corp",
                "https://sso.test/realms/corp/",
                "https://sso.test:443/realms/corp",
                "HTTPS://SSO.Test/Realms/Corp",
                "https://sso.test./realms/corp",
                "https://sso.test//realms///corp",
                "https://sso.test/a/../realms/./corp",
                "https://sso.test/a/%2e%2E/realms/corp",
                "https://sso.test/realms%2Fx%2f..%2Fcorp",
                "https://sso.test/realms/corp;x=1",
                "https://sso.test/realms;a=1;b/corp;",
                "https://sso.test/realms/x/..;y/corp/;z",
                "https://sso.test/realms/corp%3Bx=1",
                "https://sso.test/realms/corp;x%2Fy",
                "https://sso.test/realms;x%2fy;z/corp/;%2Fz",
                "https://sso.test/realms%3Bx/corp%3B%2F",
                "https://sso.test/%72ealms/corp",
                "https://sso.test/realms/corp?x=1",
                "https://sso.test/realms/corp#x",
                "https://user:pw@sso.test/realms/corp",
                "https:\\\\sso.test\\realms\\corp",
                " https://sso.test/realms/corp ",
            ],
            &[
                "https://sso.test",
                "https://sso.test/",
                "https://sso.test:443",
            ],
            &["http://sso.test", "http://sso.test:80/"],
            &["https://sso.test:8443"],
            &["http://sso.test:8443"],
            &["https://sso.test/realms/corp2"],
            &[
                "https://sso.test/realms/%2563orp",
                "https://sso.test/realms/%2563ORP",
            ],
            &[
                "http://localhost:9/x",
                "http://LOCALHOST.:9/x",
                "http://127.0.0.1:9/x",
                "http://127.1:9/x",
                "http://0x7f000001:9/x",
                "http://127.0.0.2:9/x",
                "http://[::1]:9/x",
                "http://[::ffff:127.0.0.1]:9/x",
            ],
            &[
                "https://10.0.0.5",
                "https://[::ffff:10.0.0.5]",
                "https://10.0.5",
            ],
            &["https://xn--bcher-kva.test", "https://b\u{fc}cher.test"],
            &["attenuo", "Attenuo", " attenuo "],
            &["urn:corp:sso", "URN:corp:SSO"],
            // Without a host a value is compared as text, also what looks like a parameter or a
            // query.
            &["urn:corp:sso;x=1", "URN:corp:sso;X=1"],
            &["urn:corp:sso?x"],
            &["attenuo;x=1"],
            &["a%", "A%"],
            &[""],
        ];
        for (i, group) in groups.iter().enumerate() {
            for value in *group {
                assert_eq!(normal_form(value), normal_form(group[0]), "{value}");
            }
            for other in groups.iter().skip(i + 1) {
                assert_ne!(normal_form(group[0]), normal_form(other[0]), "{other:?}");
            }
        }
        assert_eq!(
            normal_form("HTTPS://SSO.test/Realms/"),
            "https://sso.test:443/realms"
        );
        // A `%` that starts no escape stays.
        assert_eq!(
            normal_form("https://sso.test/a%zz%4"),
            "https://sso.test:443/a%zz%4"
        );
    }

    /// A `resource` counts its query, as it is written, and nothing else that the normal form
    /// leaves out.
    #[test]
    fn two_resources_may_differ_in_the_query_alone() {
        let same = [
            "https://api.test/mcp?team=a",
            "HTTPS://API.test:443/mcp/?team=a#x",
        ];
        assert_eq!(resource_form(same[0]), resource_form(same[1]));
        for other in [
            "https://api.test/mcp",
            "https://api.test/mcp?",
            "https://api.test/mcp?team=b",
            "https://api.test/mcp?team=A",
            "https://api.test/mcp?team=a&part=1",
        ] {
            assert_ne!(resource_form(same[0]), resource_form(other), "{other}");
            assert_eq!(normal_form(same[0]), normal_form(other), "{other}");
        }
        // An empty query is one, and every part of a query counts.
        for (one, two) in [
            ("https://api.test/mcp", "https://api.test/mcp?"),
            (
                "https://api.test/mcp?team=a&part=1",
                "https://api.test/mcp?team=a&part=2",
            ),
        ] {
            assert_ne!(resource_form(one), resource_form(two), "{two}");
        }
    }

    #[test]
    fn the_defaults_of_a_broker() {
        let broker = |extra: &str| -> TokenBroker {
            toml::from_str(&format!(
                "name = \"corp\"\ntoken_url = \"https://sso.test/token\"\n\
                 grant = \"token_exchange\"\nassertion_audience = \"corp\"\n\
                 idp = \"https://idp.test\"\nclient_id = \"c\"\n\
                 client_auth = \"client_secret_post\"\nclient_secret_path = \"s\"\n{extra}"
            ))
            .unwrap()
        };
        assert_eq!(
            broker("").subject_token_type(),
            "urn:ietf:params:oauth:token-type:jwt"
        );
        assert_eq!(
            broker("subject_token_type = \"urn:corp:user\"").subject_token_type(),
            "urn:corp:user"
        );
        assert_eq!(broker("").max_cache_seconds, 300);
    }
}
