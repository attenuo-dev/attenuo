//! OAuth discovery for MCP clients
//! ([ADR-0031](../../docs/decisions/0031-mcp-oauth-discovery.md)), `[oauth_discovery]`.
//!
//! An MCP client that follows the MCP authorization specification calls `/mcp/{server}`
//! without a token, reads `resource_metadata` from the `WWW-Authenticate` challenge of the
//! `401` (RFC 9728 §5.1), fetches that OAuth 2.0 Protected Resource Metadata document, and
//! from its `authorization_servers` the Authorization Server Metadata (RFC 8414) of the
//! server that issues the tokens. This module builds those documents and serves them:
//!
//! | Route | Document |
//! |---|---|
//! | `GET /.well-known/oauth-protected-resource/mcp/{server}` | RFC 9728 metadata of `/mcp/{server}`, for each `[[upstreams]]` entry; any other name is `404` |
//! | `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata of the base URL itself |
//! | `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata of the issuer (`[issuer] issuer`) and its token endpoint |
//!
//! **Only from configuration.** Every document is built once, at startup, from the config,
//! and served as the same bytes to every caller: no request header (`Host`,
//! `X-Forwarded-*`) and no part of the path but the server name (looked up, never echoed)
//! goes into a document or a challenge. The routes are public, as RFC 9728 and RFC 8414
//! intend: no credential is asked for and `Authorization` is ignored. An answer is a map
//! lookup and a copy of a few hundred bytes, and carries `Cache-Control: public,
//! max-age=300`.
//!
//! **When it is on.** `[oauth_discovery] mode = "auto"` (the default) turns it on when the
//! documents can be built truthfully, and off otherwise, with a log line at startup that says
//! why (`unavailable_because`); `"on"` refuses to start instead; `"off"` serves nothing. The
//! documents can be built when `[server] public_url` is set, has no path, and holds only
//! characters a URL may hold unescaped (so it can be quoted in a challenge), and when
//! `[issuer] issuer` is that same URL (with or without one trailing `/`): the authorization
//! server a client is sent to must be the one whose `iss` the proxy accepts, and its metadata
//! must be served where RFC 8414 §3.1 puts it, at this host's
//! `/.well-known/oauth-authorization-server`.
//!
//! **Truthful.** Only what the server does is listed. Attenuo's token endpoint is not a full
//! OAuth authorization server: there is no authorization endpoint, no dynamic client
//! registration, no refresh token. So the authorization server metadata names no
//! `authorization_endpoint`, `registration_endpoint` or `response_types_supported`, and the
//! grant types are the token exchange (RFC 8693) and, when an `[[idps]]` entry accepts ID-JAGs,
//! the JWT bearer grant (RFC 7523) with the ID-JAG profile. A generic MCP client that needs
//! an authorization code flow cannot complete against attenuo alone; see the ADR.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use attenuo_token::{AUTHORIZATION_DETAILS_TYPE, TOKEN_EXCHANGE_GRANT_TYPE};
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value};

use crate::config::{
    ActorAuth, Config, DpopMode, IdpCredential, OAuthDiscoveryMode, OAuthDiscoverySection,
    CLIENT_ASSERTION_ALGS,
};
use crate::idp::JWT_BEARER_GRANT_TYPE;
use crate::tenant::{TenantCtx, TenantState};

/// Path of the Protected Resource Metadata of the base URL (RFC 9728 §3); the metadata of
/// `/mcp/{server}` is at this path followed by `/mcp/{server}` (§3.1).
pub const PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource";

/// Path of the Authorization Server Metadata of an issuer with no path (RFC 8414 §3.1).
pub const AUTHORIZATION_SERVER_PATH: &str = "/.well-known/oauth-authorization-server";

/// The ID-JAG authorization grant profile (draft-ietf-oauth-identity-assertion-authz-grant
/// -06 §7.2), for `authorization_grant_profiles_supported`.
pub const ID_JAG_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// `Cache-Control` of every discovery document. They change only with the config, which
/// changes only at a restart; five minutes keeps a changed setting from being cached long.
const CACHE_CONTROL: &str = "public, max-age=300";

/// Longest `resource_name`, in characters.
const MAX_RESOURCE_NAME_CHARS: usize = 200;

/// Longest `resource_documentation`, in bytes: the URL length every common client and server
/// handles.
const MAX_RESOURCE_DOCUMENTATION_BYTES: usize = 2000;

/// The documents, built once from the config.
#[derive(Debug)]
pub(crate) struct Discovery {
    /// The Protected Resource Metadata of the base URL.
    root: Bytes,
    /// The Protected Resource Metadata of each `/mcp/{server}`, by server name.
    servers: HashMap<String, Bytes>,
    /// The Authorization Server Metadata of the issuer.
    authorization_server: Bytes,
    /// The URL of each server's Protected Resource Metadata, for the proxy's challenges.
    metadata_urls: BTreeMap<String, String>,
    /// The `resource` of each server's Protected Resource Metadata: its canonical URL, which
    /// a client sends as RFC 8707 `resource` (ADR-0032, `crate::resources`).
    resource_urls: BTreeMap<String, String>,
}

impl Discovery {
    /// The documents `config` describes, or `None` when `[oauth_discovery]` is off or, with
    /// `mode = "auto"`, they cannot be built (logged).
    ///
    /// # Errors
    ///
    /// When `resource_name` or `resource_documentation` is malformed (whatever the mode), or
    /// when `mode = "on"` and the documents cannot be built ([`unavailable_because`]).
    pub(crate) fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        let section = &config.oauth_discovery;
        check_section(section)?;
        if section.mode == OAuthDiscoveryMode::Off {
            return Ok(None);
        }
        if let Some(why) = unavailable_because(config) {
            if section.mode == OAuthDiscoveryMode::On {
                anyhow::bail!("[oauth_discovery] mode = \"on\", but {why}");
            }
            if config.server.public_url.is_none() {
                tracing::info!("OAuth discovery for MCP clients is off: {why}");
            } else {
                tracing::warn!(
                    "OAuth discovery for MCP clients is off: {why}. Set [oauth_discovery] mode = \
                     \"off\" to silence this."
                );
            }
            return Ok(None);
        }
        for why in non_canonical(config) {
            tracing::warn!("OAuth discovery for MCP clients: {why}");
        }
        let built = Self::build(config);
        // `unavailable_because` and the server name rules already keep a quote, a backslash
        // and anything but visible ASCII out; checked again because the proxy refuses such a
        // URL (`attenuo_proxy::ProxyConfig::with_challenges`).
        if let Some((server, url)) = built
            .metadata_urls
            .iter()
            .find(|(_, url)| !attenuo_proxy::is_challenge_url(url))
        {
            anyhow::bail!(
                "[oauth_discovery]: the metadata URL {url:?} of upstream {server:?} cannot be put \
                 in a WWW-Authenticate challenge"
            );
        }
        Ok(Some(built))
    }

    /// The documents of a tenant other than the default (plan PR 8): `config` is the platform
    /// config with the tenant's sections in place and its issuer URL
    /// (`<public_url>/t/<tenant>`) as `[issuer] issuer`, and `prefix` is `/t/<tenant>`. Its
    /// resources are `<public_url>/t/<tenant>` and `<public_url>/t/<tenant>/mcp/{server}`, and
    /// the documents are served where RFC 9728 §3.1 and RFC 8414 §3.1 put the metadata of a
    /// URL with a path: the well-known path, then the path
    /// (`/.well-known/oauth-protected-resource/t/<tenant>/mcp/{server}`,
    /// `/.well-known/oauth-authorization-server/t/<tenant>`). Nothing in them names the default
    /// tenant or another tenant. `None` when `[oauth_discovery]` is off, or the platform's
    /// public URL cannot carry the documents ([`unavailable_because`]); nothing is logged,
    /// since the platform's own start logged why.
    pub(crate) fn for_tenant(config: &Config, prefix: &str) -> Option<Self> {
        if config.oauth_discovery.mode == OAuthDiscoveryMode::Off {
            return None;
        }
        // The tenant's issuer is its own URL by construction: what is left to check is the
        // platform's public URL.
        let mut probe = config.clone();
        probe.issuer.issuer = probe.server.public_url.clone().unwrap_or_default();
        if unavailable_because(&probe).is_some() {
            return None;
        }
        Some(Self::build_at(config, prefix))
    }

    /// The documents of a config [`unavailable_because`] has nothing against.
    fn build(config: &Config) -> Self {
        Self::build_at(config, "")
    }

    /// The documents of the tenant whose routes start with `prefix` (empty for the default).
    fn build_at(config: &Config, prefix: &str) -> Self {
        let host = config
            .server
            .public_url
            .as_deref()
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned();
        let base = format!("{host}{prefix}");
        let to_bytes = |v: &Value| Bytes::from(serde_json::to_vec(v).unwrap_or_default());
        let root = to_bytes(&protected_resource(config, &base));
        let mut servers = HashMap::new();
        let mut metadata_urls = BTreeMap::new();
        let mut resource_urls = BTreeMap::new();
        for upstream in &config.upstreams {
            let resource = format!("{base}/mcp/{}", upstream.name);
            resource_urls.insert(upstream.name.clone(), resource.clone());
            servers.insert(
                upstream.name.clone(),
                to_bytes(&protected_resource(config, &resource)),
            );
            metadata_urls.insert(
                upstream.name.clone(),
                format!(
                    "{host}{PROTECTED_RESOURCE_PATH}{prefix}/mcp/{}",
                    upstream.name
                ),
            );
        }
        Self {
            root,
            servers,
            authorization_server: to_bytes(&authorization_server(config, &base)),
            metadata_urls,
            resource_urls,
        }
    }

    /// The canonical URL of each `/mcp/{server}`, by server name: the `resource` member of
    /// its Protected Resource Metadata, and the only value `POST /token` takes as RFC 8707
    /// `resource` for it (ADR-0032).
    pub(crate) fn resource_urls(&self) -> &BTreeMap<String, String> {
        &self.resource_urls
    }

    /// The URL of each `/mcp/{server}`'s Protected Resource Metadata, by server name, for
    /// [`attenuo_proxy::ProxyConfig::resource_metadata`].
    pub(crate) fn metadata_urls(&self) -> BTreeMap<String, String> {
        self.metadata_urls.clone()
    }
}

/// Why the documents cannot be built from `config`, or `None` when they can.
pub(crate) fn unavailable_because(config: &Config) -> Option<String> {
    let Some(url) = config.server.public_url.as_deref() else {
        return Some(
            "[server] public_url is not set, and the documents are built from it only".into(),
        );
    };
    if !url.bytes().all(is_url_byte) {
        return Some(format!(
            "[server] public_url = {url:?} holds a character a URL cannot hold unescaped"
        ));
    }
    let base = url.trim_end_matches('/');
    let after_scheme = base.split_once("://").map_or("", |(_, rest)| rest);
    if after_scheme.contains('/') {
        return Some(format!(
            "[server] public_url = {url:?} has a path; the metadata URLs of RFC 9728 and RFC 8414 \
             are at the root of the host, which attenuo does not serve behind a path"
        ));
    }
    if after_scheme.contains('@') {
        return Some(format!(
            "[server] public_url = {url:?} holds userinfo (`@` before the host); the metadata \
             would put it in every resource and challenge URL"
        ));
    }
    let issuer = config.issuer.issuer.as_str();
    if issuer != base && issuer.strip_suffix('/') != Some(base) {
        return Some(format!(
            "[issuer] issuer = {issuer:?} is not [server] public_url = {url:?}; clients would be \
             sent to an authorization server whose metadata is not served here"
        ));
    }
    None
}

/// What in `[server] public_url` a client may not see as the URL it called, for a warning at
/// startup: RFC 9728 §3.3 has the client compare `resource` with that URL, and a client that
/// lowercases the host or drops a default port, as RFC 3986 §6.2.3 normalization does, may
/// compare them byte for byte. Only for a config [`unavailable_because`] has nothing against.
fn non_canonical(config: &Config) -> Vec<String> {
    let url = config.server.public_url.as_deref().unwrap_or_default();
    let base = url.trim_end_matches('/');
    let Some((scheme, authority)) = base.split_once("://") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if authority.bytes().any(|b| b.is_ascii_uppercase()) {
        out.push(format!(
            "[server] public_url = {url:?} has uppercase letters in the host; a client that \
             lowercases it may not match the `resource` of the metadata"
        ));
    }
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return out,
    };
    if authority.ends_with(default_port) {
        out.push(format!(
            "[server] public_url = {url:?} names the default port {}; a client that drops it \
             may not match the `resource` of the metadata",
            &default_port[1..]
        ));
    }
    out
}

/// A byte RFC 3986 allows in a URL unescaped (unreserved, reserved, `%`): no `"`, `\`,
/// space, control character or non-ASCII byte, so the URL can be put in a quoted-string.
fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
}

/// The checks of `[oauth_discovery]` that do not depend on the rest of the config.
fn check_section(section: &OAuthDiscoverySection) -> anyhow::Result<()> {
    if let Some(name) = &section.resource_name {
        let chars = name.chars().count();
        if chars == 0 || chars > MAX_RESOURCE_NAME_CHARS || name.chars().any(char::is_control) {
            anyhow::bail!(
                "[oauth_discovery] resource_name must be 1 to {MAX_RESOURCE_NAME_CHARS} \
                 characters with no control character"
            );
        }
    }
    if let Some(url) = &section.resource_documentation {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"));
        if rest.is_none_or(str::is_empty)
            || !url.bytes().all(is_url_byte)
            || url.len() > MAX_RESOURCE_DOCUMENTATION_BYTES
        {
            anyhow::bail!(
                "[oauth_discovery] resource_documentation = {url:?} must be an https:// or \
                 http:// URL of at most {MAX_RESOURCE_DOCUMENTATION_BYTES} bytes with no space, \
                 quote or control character"
            );
        }
    }
    Ok(())
}

/// The RFC 9728 document of `resource`.
fn protected_resource(config: &Config, resource: &str) -> Value {
    let mut doc = Map::new();
    doc.insert("resource".into(), json!(resource));
    doc.insert(
        "authorization_servers".into(),
        json!([config.issuer.issuer.as_str()]),
    );
    // RFC 6750 §2.1 only: the proxy reads the token from `Authorization`, never from a body
    // or the query.
    doc.insert("bearer_methods_supported".into(), json!(["header"]));
    insert_binding(config, &mut doc);
    if config.token.dpop == DpopMode::Required {
        doc.insert("dpop_bound_access_tokens_required".into(), json!(true));
    }
    let section = &config.oauth_discovery;
    if let Some(name) = &section.resource_name {
        doc.insert("resource_name".into(), json!(name));
    }
    if let Some(url) = &section.resource_documentation {
        doc.insert("resource_documentation".into(), json!(url));
    }
    Value::Object(doc)
}

/// `dpop_signing_alg_values_supported` (RFC 9449 §5.1, RFC 9728 §2) unless `[token] dpop =
/// "off"`, and `tls_client_certificate_bound_access_tokens` (RFC 8705 §3.3, RFC 9728 §2) when
/// `[token] tls_client_certificate_bound_access_tokens` is on: the bindings new tokens can
/// get, which are also the ones the proxy checks.
fn insert_binding(config: &Config, doc: &mut Map<String, Value>) {
    if config.token.dpop != DpopMode::Off {
        doc.insert(
            "dpop_signing_alg_values_supported".into(),
            json!(attenuo_token::dpop::DPOP_ALGS),
        );
    }
    if config.token.tls_client_certificate_bound_access_tokens {
        doc.insert(
            "tls_client_certificate_bound_access_tokens".into(),
            json!(true),
        );
    }
}

/// The RFC 8414 document of the issuer, whose token endpoint is `{base}/token`.
fn authorization_server(config: &Config, base: &str) -> Value {
    let id_jag = config
        .idps
        .iter()
        .any(|i| i.credentials.contains(&IdpCredential::IdJag));
    // `[[wag_issuers]]` (experimental, ADR-0042): with at least one entry, the WAG grant
    // profile, and with it the JWT bearer grant (draft -02 §8). Without one, nothing changes.
    let wag = !config.wag_issuers.is_empty();
    let mut grants = vec![TOKEN_EXCHANGE_GRANT_TYPE];
    if id_jag || wag {
        grants.push(JWT_BEARER_GRANT_TYPE);
    }
    let mut profiles = Vec::new();
    if id_jag {
        profiles.push(ID_JAG_GRANT_PROFILE);
    }
    if wag {
        profiles.push(crate::idp::wag::GRANT_PROFILE);
    }
    let mut doc = Map::new();
    doc.insert("issuer".into(), json!(config.issuer.issuer.as_str()));
    doc.insert("token_endpoint".into(), json!(format!("{base}/token")));
    doc.insert(
        "jwks_uri".into(),
        json!(format!("{base}/.well-known/jwks.json")),
    );
    doc.insert("grant_types_supported".into(), json!(grants));
    if !profiles.is_empty() {
        doc.insert(
            "authorization_grant_profiles_supported".into(),
            json!(profiles),
        );
    }
    let methods = token_endpoint_auth_methods(config);
    if methods.contains(&"private_key_jwt") {
        doc.insert(
            "token_endpoint_auth_signing_alg_values_supported".into(),
            json!(CLIENT_ASSERTION_ALGS),
        );
    }
    doc.insert(
        "token_endpoint_auth_methods_supported".into(),
        json!(methods),
    );
    doc.insert(
        "authorization_details_types_supported".into(),
        json!([AUTHORIZATION_DETAILS_TYPE]),
    );
    insert_binding(config, &mut doc);
    Value::Object(doc)
}

/// The client authentication methods `POST /token` takes (RFC 8414 §2, names from the IANA
/// registry of RFC 7591 and RFC 8705 §2). Leaving the member out would mean
/// `client_secret_basic` (RFC 8414 §2), so it is always there.
///
/// The client credential methods unless `[token] actor_auth = "actor_token"`, which refuses
/// them; the TLS methods only with a listener that takes client certificates. Which method a
/// given client uses is its `[[agents]]` entry.
///
/// `none` whenever some token request succeeds with no client credential under this config:
///
/// - `actor_auth = "actor_token"`: the agent authenticates with an RFC 8693 `actor_token`,
///   which is not a client authentication method;
/// - `actor_auth = "either"` (the default) with an `[[actor_trust]]` entry: an `actor_token`
///   alone is accepted, at hop 0 and in an exchange;
/// - `[token] require_actor_auth = false`: an exchange of an attenuo token needs no
///   authentication at all.
fn token_endpoint_auth_methods(config: &Config) -> Vec<&'static str> {
    let token = &config.token;
    let mut methods = Vec::new();
    if token.actor_auth != ActorAuth::ActorToken {
        methods.extend([
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ]);
        if config.server.takes_client_certificates() {
            methods.extend(["tls_client_auth", "self_signed_tls_client_auth"]);
        }
    }
    let actor_token_alone = match token.actor_auth {
        ActorAuth::ActorToken => true,
        ActorAuth::Either => !config.actor_trust.is_empty(),
        ActorAuth::Secret => false,
    };
    // A `[[wag_issuers]]` entry with `client_auth = "none"` takes a grant with no client
    // credential (draft -02 §5).
    let wag_alone = config
        .wag_issuers
        .iter()
        .any(|e| e.client_auth == crate::config::WagClientAuth::None);
    if actor_token_alone || !token.require_actor_auth || wag_alone {
        methods.push("none");
    }
    methods
}

/// A document as the answer: `200`, `application/json`, [`CACHE_CONTROL`].
fn document(body: &Bytes) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL),
            ),
        ],
        body.clone(),
    )
        .into_response()
}

/// `404` with an empty body, as a path the router does not know.
fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The documents, when on.
fn discovery(tenant: &TenantState) -> Option<&Arc<Discovery>> {
    tenant.oauth_discovery.as_ref()
}

/// `GET /.well-known/oauth-protected-resource`: the RFC 9728 metadata of the base URL.
pub async fn protected_resource_root(tenant: TenantCtx) -> Response {
    match discovery(&tenant) {
        Some(d) => document(&d.root),
        None => not_found(),
    }
}

/// `GET /.well-known/oauth-protected-resource/mcp/{server}`: the RFC 9728 metadata of
/// `/mcp/{server}`. A name that is not an `[[upstreams]]` entry, or not UTF-8, is `404` with
/// an empty body, as an unknown path; the name is not logged or echoed.
pub async fn protected_resource_server(
    tenant: TenantCtx,
    server: Result<Path<HashMap<String, String>>, PathRejection>,
) -> Response {
    // A map, not one `String`: on a tenant route the request's parameters also hold the
    // route's `{tenant}` (`crate::routes::extract::param`).
    let doc = discovery(&tenant)
        .zip(server.ok())
        .and_then(|(d, Path(mut params))| d.servers.get(&params.remove("server")?));
    match doc {
        Some(body) => document(body),
        None => not_found(),
    }
}

/// `GET /.well-known/oauth-authorization-server`: the RFC 8414 metadata of the issuer.
pub async fn authorization_server_metadata(tenant: TenantCtx) -> Response {
    match discovery(&tenant) {
        Some(d) => document(&d.authorization_server),
        None => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    const BASE: &str = "[server]\npublic_url = \"https://attenuo.example\"\n\
                        [issuer]\nissuer = \"https://attenuo.example\"\n";

    #[test]
    fn the_documents_need_a_public_url_without_a_path_and_the_issuer_at_it() {
        assert!(unavailable_because(&config(BASE)).is_none());
        let slash = "[server]\npublic_url = \"https://attenuo.example/\"\n\
                     [issuer]\nissuer = \"https://attenuo.example/\"\n";
        assert!(unavailable_because(&config(slash)).is_none());
        let cases = [
            (
                "[issuer]\nissuer = \"https://attenuo.example\"\n",
                "not set",
            ),
            (
                "[server]\npublic_url = \"https://attenuo.example/a\"\n\
                 [issuer]\nissuer = \"https://attenuo.example/a\"\n",
                "has a path",
            ),
            (
                "[server]\npublic_url = \"https://attenuo.example\"\n\
                 [issuer]\nissuer = \"https://other.example\"\n",
                "is not [server] public_url",
            ),
            (
                "[server]\npublic_url = \"https://attenuo.example\"\n",
                "is not [server] public_url",
            ),
            (
                "[server]\npublic_url = \"https://attenuo.\\\"example\"\n\
                 [issuer]\nissuer = \"https://attenuo.\\\"example\"\n",
                "cannot hold unescaped",
            ),
            (
                "[server]\npublic_url = \"https://user@attenuo.example\"\n\
                 [issuer]\nissuer = \"https://user@attenuo.example\"\n",
                "userinfo",
            ),
            (
                "[server]\npublic_url = \"https://u:p@attenuo.example:8443\"\n\
                 [issuer]\nissuer = \"https://u:p@attenuo.example:8443\"\n",
                "userinfo",
            ),
        ];
        for (text, why) in cases {
            let got = unavailable_because(&config(text)).unwrap();
            assert!(got.contains(why), "{text}: {got}");
        }
    }

    #[test]
    fn a_host_in_uppercase_or_a_default_port_is_warned_about() {
        let at = |url: &str| {
            config(&format!(
                "[server]\npublic_url = \"{url}\"\n[issuer]\nissuer = \"{url}\"\n"
            ))
        };
        for url in [
            "https://attenuo.example",
            "https://attenuo.example:8443/",
            "http://127.0.0.1:8080",
            "http://attenuo.example:443",
        ] {
            assert!(unavailable_because(&at(url)).is_none(), "{url}");
            assert!(non_canonical(&at(url)).is_empty(), "{url}");
        }
        for (url, why) in [
            ("https://Attenuo.example", "uppercase"),
            ("https://attenuo.example:443", "default port 443"),
            ("https://attenuo.example:443/", "default port 443"),
            ("http://localhost:80", "default port 80"),
        ] {
            assert!(unavailable_because(&at(url)).is_none(), "{url}");
            let got = non_canonical(&at(url));
            assert_eq!(got.len(), 1, "{url}: {got:?}");
            assert!(got[0].contains(why), "{url}: {got:?}");
        }
        assert_eq!(non_canonical(&at("https://ATTENUO.example:443")).len(), 2);
    }

    #[test]
    fn mode_on_refuses_what_auto_turns_off() {
        let text = "[server]\npublic_url = \"https://attenuo.example\"\n";
        assert!(Discovery::from_config(&config(text)).unwrap().is_none());
        let on = format!("{text}[oauth_discovery]\nmode = \"on\"\n");
        let err = Discovery::from_config(&config(&on))
            .unwrap_err()
            .to_string();
        assert!(err.contains("mode = \"on\""), "{err}");
        let userinfo = "[server]\npublic_url = \"https://u@attenuo.example\"\n\
                        [issuer]\nissuer = \"https://u@attenuo.example\"\n";
        assert!(Discovery::from_config(&config(userinfo)).unwrap().is_none());
        let on = format!("{userinfo}[oauth_discovery]\nmode = \"on\"\n");
        let err = Discovery::from_config(&config(&on))
            .unwrap_err()
            .to_string();
        assert!(err.contains("userinfo"), "{err}");
        let off = format!("{BASE}[oauth_discovery]\nmode = \"off\"\n");
        assert!(Discovery::from_config(&config(&off)).unwrap().is_none());
        assert!(Discovery::from_config(&config(BASE)).unwrap().is_some());
    }

    #[test]
    fn resource_name_and_documentation_are_checked_in_every_mode() {
        for bad in [
            "resource_name = \"\"",
            "resource_name = \"a\\nb\"",
            "resource_documentation = \"ftp://x\"",
            "resource_documentation = \"https://\"",
            "resource_documentation = \"https://a b\"",
            "resource_documentation = \"https://a\\\"b\"",
        ] {
            let text = format!("{BASE}[oauth_discovery]\nmode = \"off\"\n{bad}\n");
            assert!(Discovery::from_config(&config(&text)).is_err(), "{bad}");
        }
        let path = "x".repeat(MAX_RESOURCE_DOCUMENTATION_BYTES - "https://d.example/".len());
        let text = format!(
            "{BASE}[oauth_discovery]\nresource_documentation = \"https://d.example/{path}\"\n"
        );
        assert!(Discovery::from_config(&config(&text)).unwrap().is_some());
        let text = format!(
            "{BASE}[oauth_discovery]\nresource_documentation = \"https://d.example/{path}x\"\n"
        );
        assert!(Discovery::from_config(&config(&text)).is_err());
        let long = "x".repeat(MAX_RESOURCE_NAME_CHARS + 1);
        let text = format!("{BASE}[oauth_discovery]\nresource_name = \"{long}\"\n");
        assert!(Discovery::from_config(&config(&text)).is_err());
    }

    #[test]
    fn auth_methods_follow_actor_auth_and_the_listeners() {
        const CLIENT: [&str; 3] = [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ];
        let trust = "[[actor_trust]]\nissuer = \"https://w.example\"\n\
                     jwks_url = \"https://w.example/keys\"\naudience = \"attenuo\"\n";
        let methods = |text: &str| token_endpoint_auth_methods(&config(text));
        // The default: `either`, no `[[actor_trust]]`, `require_actor_auth = true`.
        assert_eq!(methods(BASE), CLIENT);
        // `either` with `[[actor_trust]]`: an actor_token alone is accepted.
        let either = format!("{BASE}{trust}");
        assert_eq!(methods(&either), [&CLIENT[..], &["none"]].concat());
        // `secret` refuses an actor_token, with or without `[[actor_trust]]`.
        let secret = format!("{BASE}[token]\nactor_auth = \"secret\"\n{trust}");
        assert_eq!(methods(&secret), CLIENT);
        // `actor_token`: no client credential is accepted at all.
        let actor = format!("{BASE}[token]\nactor_auth = \"actor_token\"\n{trust}");
        assert_eq!(methods(&actor), ["none"]);
        let doc = authorization_server(&config(&actor), "https://attenuo.example");
        assert!(doc
            .get("token_endpoint_auth_signing_alg_values_supported")
            .is_none());
        // `require_actor_auth = false`: an exchange needs no authentication.
        let open = format!("{BASE}[token]\nactor_auth = \"secret\"\nrequire_actor_auth = false\n");
        assert_eq!(methods(&open), [&CLIENT[..], &["none"]].concat());
        let open = format!("{BASE}[token]\nrequire_actor_auth = false\n");
        assert_eq!(methods(&open), [&CLIENT[..], &["none"]].concat());
    }
}
