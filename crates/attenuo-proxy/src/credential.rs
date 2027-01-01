//! Upstream credentials (ADR-0030): a static secret the proxy adds to every request it sends to
//! one upstream, so the agent holds only its attenuo token and never the upstream's
//! credential.
//!
//! The configuration ([`CredentialConfig`], `[upstreams.credential]` in the server's file)
//! names where the secret is, never the secret itself: an environment variable
//! (`secret_env`) or a file (`secret_path`). The server reads it once at start and hands the
//! proxy an [`UpstreamCredential`] per upstream ([`UpstreamCredentials`],
//! [`crate::ProxyConfig::credentials`]).
//!
//! What the proxy does with it ([`crate::proxy`]):
//!
//! - it sets the header on every request it sends to that upstream, last, replacing any value
//!   of the same name. The agent's own headers are not forwarded except `Accept` and
//!   `Last-Event-ID`, and the agent's `Authorization` never is. Next to them go the
//!   `Mcp-Session-Id` the proxy checked and bound to the caller, the `Mcp-Protocol-Version`
//!   it checked (one header, `YYYY-MM-DD`), and on a `POST` the proxy's own
//!   `Content-Type: application/json`. That is safe: all these
//!   names are in [`RESERVED_HEADERS`], so no credential can use one of them, and the
//!   credential is set last, so none of them can replace or shadow it. The session id is
//!   one the upstream itself assigned to this caller, and the version is a ten-byte date,
//!   so neither lets the agent choose a header for the upstream;
//! - a denied call is answered by the proxy and sends nothing upstream;
//! - redirects are never followed ([`crate::proxy`]'s client), so the credential goes only to
//!   the configured URL;
//! - the value is never logged, recorded or shown: [`UpstreamCredential`]'s `Debug` prints
//!   `[redacted]`, the header value is marked sensitive, and an audit record names only the
//!   credential's kind ([`attenuo_core::DecisionRecord::upstream_credential`]).

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

/// The longest secret accepted, in bytes. Far more than any API token; a bound so a wrong
/// file cannot become a megabyte header.
pub const MAX_SECRET_BYTES: usize = 4096;

/// The shortest secret accepted, in bytes. A shorter one is too weak to stand for an
/// upstream's access, and would make the echo check ([`UpstreamCredential::appears_in`])
/// withhold ordinary answers that happen to hold its few bytes.
pub const MIN_SECRET_BYTES: usize = 16;

/// Header names a credential may not use (compared in lowercase): the ones the proxy sets or
/// forwards itself and MCP's own (`Accept`, `Content-Type`, `Last-Event-ID`, `Mcp-Session-Id`,
/// `Mcp-Protocol-Version`, `traceparent`, `tracestate`), the ones HTTP itself owns
/// (`Host`, `Content-Length`, `Content-Encoding`, `Transfer-Encoding`, `Expect`, `Range`, `Via`,
/// the hop-by-hop headers), `DPoP` (a proof
/// is made per request, a static one is no proof) and `Proxy-Authorization`, which is for a
/// forward proxy, not the upstream. Every `X-Attenuo-*` name is refused too.
pub const RESERVED_HEADERS: &[&str] = &[
    "accept",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "dpop",
    "expect",
    "host",
    "keep-alive",
    "last-event-id",
    "mcp-protocol-version",
    "mcp-session-id",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "te",
    "trailer",
    "traceparent",
    "tracestate",
    "transfer-encoding",
    "upgrade",
    "via",
];

/// How the secret is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// `Authorization: Bearer <secret>` (RFC 6750).
    Bearer,
    /// `<header>: <secret>`, the header named by [`CredentialConfig::header`], for an API key
    /// header such as `X-Api-Key`, or an `Authorization` value in another scheme.
    Header,
    /// A token of the user of each request, got from a broker (ADR-0046). It has no secret in
    /// the configuration, so no [`UpstreamCredential`] can be made from it
    /// ([`CredentialError::NotShared`]). An upstream with it is mounted only with a source
    /// ([`crate::ProxyConfig::with_user_credential_source`]).
    UserExchange,
    /// A token of the user of each request, got with a login that the user gave by signing in
    /// at the tool (ADR-0046 section 8). As [`UserExchange`](Self::UserExchange), it has no
    /// secret in the configuration and is mounted only with a source. The server refuses it at
    /// start until a later release accepts it.
    UserConnection,
}

impl CredentialKind {
    /// The kind as the configuration and the audit record write it: `bearer`, `header`,
    /// `user_exchange` or `user_connection`.
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialKind::Bearer => "bearer",
            CredentialKind::Header => "header",
            CredentialKind::UserExchange => "user_exchange",
            CredentialKind::UserConnection => "user_connection",
        }
    }

    /// Is the credential the user's own, given by a source for each request, and not one secret
    /// that all users share?
    pub fn is_per_user(self) -> bool {
        match self {
            CredentialKind::Bearer | CredentialKind::Header => false,
            CredentialKind::UserExchange | CredentialKind::UserConnection => true,
        }
    }
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[upstreams.credential]`: where the secret of one upstream is and how it is sent. Holds no
/// secret, so it can be serialized, compared and printed like the rest of the configuration.
/// For `bearer` and `header` exactly one of `secret_env` and `secret_path` must be set, and
/// for `user_exchange` and `user_connection` neither; the server checks the rest at start
/// (`Config::check_upstream_credentials`).
///
/// `secret_env` should be a variable's name, but an operator may write the secret there by
/// mistake, and a token can look like a name (`ghp_` and 36 letters and digits). So it is
/// never shown: `Debug` prints `[redacted]` for it, and serialization writes
/// `sha256:<hex>` of it, which still changes when the name does (the reload routes compare
/// sections by their serialized digests) but does not hold it. `Debug` shows `resource` as
/// [`url_for_debug`] does, and `audience`, `broker` and `provider` as [`name_for_debug`] does.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// `bearer`, `header`, `user_exchange` or `user_connection`.
    pub kind: CredentialKind,
    /// For `kind = "header"`: the header name. Not for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The name of the environment variable that holds the secret. Never shown (see above).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_digest"
    )]
    pub secret_env: Option<String>,
    /// The file that holds the secret (one trailing newline is dropped). On Unix it must not
    /// be open to others, as the TLS private key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_path: Option<PathBuf>,
    /// Send the credential to a plain `http://` upstream whose host is not loopback. Default
    /// `false`: such an upstream refuses to start, because the secret would cross the network
    /// in cleartext.
    /// Refused with `kind = "user_exchange"` and `kind = "user_connection"`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_http: bool,
    /// For `kind = "user_exchange"`, as the three below: the name of the `[[token_brokers]]`
    /// entry that gives the tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<String>,
    /// The scopes to ask the broker for, separated by spaces. At least one of this,
    /// [`resource`](Self::resource) and [`audience`](Self::audience) is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The `resource` (RFC 8707) to ask the broker for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The `audience` (RFC 8693) to ask the broker for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// For `kind = "user_connection"`: the name of the `[[upstream_providers]]` entry the users
    /// sign in at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// How `Debug` shows a URL of the configuration, in which a secret may stand by mistake: as it
/// is written, up to its query or fragment. A text that does not parse, that has no host (but
/// for a `urn:`) or that has an `@` anywhere (user info, or what was meant as such) is not
/// shown.
pub fn url_for_debug(url: &str) -> String {
    const NOT_SHOWN: &str = "[not shown]";
    let known = |u: reqwest::Url| u.has_host() || u.scheme() == "urn";
    if url.contains('@') || !reqwest::Url::parse(url).is_ok_and(known) {
        return NOT_SHOWN.to_owned();
    }
    match url.find(['?', '#']) {
        Some(end) => format!("{}{NOT_SHOWN}", &url[..=end]),
        None => url.to_owned(),
    }
}

/// How `Debug` shows a value that is a URL or a plain name: a name of letters, digits, `-`,
/// `_` and `.` as it is, and anything else by [`url_for_debug`].
pub fn name_for_debug(value: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    if value.bytes().all(plain) {
        value.to_owned()
    } else {
        url_for_debug(value)
    }
}

/// `sha256:<hex>` of `name`, for [`CredentialConfig::secret_env`].
fn serialize_digest<S: serde::Serializer>(
    name: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use sha2::Digest as _;
    match name {
        Some(n) => serializer.serialize_some(&format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(n.as_bytes()))
        )),
        None => serializer.serialize_none(),
    }
}

impl std::fmt::Debug for CredentialConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialConfig")
            .field("kind", &self.kind)
            .field("header", &self.header)
            .field(
                "secret_env",
                &self.secret_env.as_ref().map(|_| "[redacted]"),
            )
            .field("secret_path", &self.secret_path)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("broker", &self.broker.as_deref().map(name_for_debug))
            .field("scope", &self.scope)
            .field("resource", &self.resource.as_deref().map(url_for_debug))
            .field("audience", &self.audience.as_deref().map(name_for_debug))
            .field("provider", &self.provider.as_deref().map(name_for_debug))
            .finish()
    }
}

impl CredentialConfig {
    /// A credential of `kind` with no source and no header set yet.
    pub fn new(kind: CredentialKind) -> Self {
        Self {
            kind,
            header: None,
            secret_env: None,
            secret_path: None,
            allow_insecure_http: false,
            broker: None,
            scope: None,
            resource: None,
            audience: None,
            provider: None,
        }
    }

    /// Read the secret from the environment variable `name`.
    pub fn with_secret_env(mut self, name: impl Into<String>) -> Self {
        self.secret_env = Some(name.into());
        self
    }

    /// Read the secret from the file at `path`.
    pub fn with_secret_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.secret_path = Some(path.into());
        self
    }

    /// Send the secret in the header `name` (for [`CredentialKind::Header`]).
    pub fn with_header(mut self, name: impl Into<String>) -> Self {
        self.header = Some(name.into());
        self
    }
}

/// Why a secret or a header name cannot be used. The text never holds the secret or any part
/// of it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// The secret has no bytes (after one trailing newline is dropped).
    #[error("the secret is empty")]
    Empty,
    /// The secret is longer than [`MAX_SECRET_BYTES`].
    #[error("the secret is longer than {MAX_SECRET_BYTES} bytes")]
    TooLong,
    /// The secret is shorter than [`MIN_SECRET_BYTES`].
    #[error("the secret is shorter than {MIN_SECRET_BYTES} bytes")]
    TooShort,
    /// The secret holds a byte that cannot be sent in a header value as it is.
    #[error(
        "the secret holds a byte that is not printable ASCII (a control character, a second \
         line or a non-ASCII character)"
    )]
    InvalidByte,
    /// The secret starts or ends with a space, or a bearer secret holds one.
    #[error("the secret starts or ends with a space, or a bearer secret holds a space")]
    Space,
    /// The header name is not a valid HTTP header name.
    #[error("{0:?} is not a valid header name")]
    InvalidHeaderName(String),
    /// The header name is one the proxy or HTTP owns ([`RESERVED_HEADERS`], `X-Attenuo-*`).
    #[error(
        "the header {0:?} is set by the proxy or by HTTP itself and cannot carry a credential"
    )]
    ReservedHeader(String),
    /// A kind that [is per user](CredentialKind::is_per_user) has no secret that all users share.
    #[error("a user's own credential is made for each request and has no shared secret")]
    NotShared,
}

/// The header name `name` checked for a credential: valid, and not reserved
/// ([`RESERVED_HEADERS`], `X-Attenuo-*`).
///
/// # Errors
///
/// [`CredentialError::InvalidHeaderName`] or [`CredentialError::ReservedHeader`].
pub fn credential_header(name: &str) -> Result<HeaderName, CredentialError> {
    let parsed = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| CredentialError::InvalidHeaderName(name.to_owned()))?;
    let lower = parsed.as_str();
    if RESERVED_HEADERS.contains(&lower) || lower.starts_with("x-attenuo-") {
        return Err(CredentialError::ReservedHeader(name.to_owned()));
    }
    Ok(parsed)
}

/// A credential ready to send: the header, its value, and the upstream URL it was configured
/// for. The proxy adds it only to requests for that exact URL. `Debug` never prints the value.
#[derive(Clone)]
pub struct UpstreamCredential {
    kind: CredentialKind,
    header: HeaderName,
    value: HeaderValue,
    url: String,
}

impl UpstreamCredential {
    /// A credential of `kind` holding `secret`, for the upstream at `url`. `header` is the
    /// header for [`CredentialKind::Header`]; a bearer goes in `Authorization` whatever it is.
    ///
    /// The secret must be [`MIN_SECRET_BYTES`] to [`MAX_SECRET_BYTES`] bytes of printable ASCII (space to `~`),
    /// with no space at either end, and no space at all for a bearer. The header value is
    /// marked sensitive, so HTTP/2 never puts it in a compression table and `Debug` of the
    /// value hides it.
    ///
    /// # Errors
    ///
    /// [`CredentialError`]: an empty, too long or unprintable secret, a space where none may be,
    /// a header name [`credential_header`] refuses, or a kind that
    /// [is per user](CredentialKind::is_per_user).
    pub fn new(
        kind: CredentialKind,
        header: Option<&str>,
        secret: &str,
        url: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        if kind.is_per_user() {
            return Err(CredentialError::NotShared);
        }
        check_secret(kind, secret)?;
        if kind == CredentialKind::Bearer {
            return Self::bearer(secret, url.into());
        }
        let header = credential_header(header.unwrap_or_default())?;
        let mut value = HeaderValue::from_str(secret).map_err(|_| CredentialError::InvalidByte)?;
        value.set_sensitive(true);
        Ok(Self {
            kind,
            header,
            value,
            url: url.into(),
        })
    }

    /// `Authorization: Bearer <secret>` for the upstream at `url`, with a sensitive value. The
    /// caller has checked `secret`.
    pub(crate) fn bearer(secret: &str, url: String) -> Result<Self, CredentialError> {
        // A copy of the secret, zeroed when it is dropped here.
        let mut text =
            zeroize::Zeroizing::new(String::with_capacity(BEARER_PREFIX.len() + secret.len()));
        text.push_str(BEARER_PREFIX);
        text.push_str(secret);
        let mut value = HeaderValue::from_str(&text).map_err(|_| CredentialError::InvalidByte)?;
        value.set_sensitive(true);
        Ok(Self {
            kind: CredentialKind::Bearer,
            header: axum::http::header::AUTHORIZATION,
            value,
            url,
        })
    }

    /// `bearer` or `header`.
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The header the value goes in (`authorization` for a bearer).
    pub fn header(&self) -> &HeaderName {
        &self.header
    }

    /// The upstream URL the credential is for.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The value, for the request to the upstream only.
    pub(crate) fn value(&self) -> &HeaderValue {
        &self.value
    }

    /// The secret itself: the value, without `Bearer ` for a bearer.
    pub(crate) fn secret(&self) -> &[u8] {
        let value = self.value.as_bytes();
        match self.kind {
            CredentialKind::Bearer
            | CredentialKind::UserExchange
            | CredentialKind::UserConnection => {
                value.get(BEARER_PREFIX.len()..).unwrap_or_default()
            }
            CredentialKind::Header => value,
        }
    }

    /// Does `body` hold the secret byte for byte? The best-effort echo check of ADR-0030: an
    /// upstream that echoes its request headers would hand the agent the secret. A copy in
    /// another encoding (escaped, base64, split across events) passes. The secret is printable
    /// ASCII, so it can only appear inside the valid UTF-8 runs of `body`; each run is
    /// searched once, in linear time (`str::contains`).
    pub fn appears_in(&self, body: &[u8]) -> bool {
        let Ok(needle) = std::str::from_utf8(self.secret()) else {
            return false;
        };
        !needle.is_empty() && body.utf8_chunks().any(|c| c.valid().contains(needle))
    }
}

/// What a bearer's value starts with.
const BEARER_PREFIX: &str = "Bearer ";

impl std::fmt::Debug for UpstreamCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamCredential")
            .field("kind", &self.kind)
            .field("header", &self.header)
            .field("url", &self.url)
            .field("value", &"[redacted]")
            .finish()
    }
}

impl PartialEq for UpstreamCredential {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.header == other.header
            && self.url == other.url
            && self.value.as_bytes() == other.value.as_bytes()
    }
}

impl Eq for UpstreamCredential {}

/// The credentials of the upstreams, by upstream name ([`crate::ProxyConfig::credentials`]).
/// `Debug` lists names, kinds, headers and URLs, never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamCredentials(BTreeMap<String, UpstreamCredential>);

impl UpstreamCredentials {
    /// No credentials.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the credential of the upstream named `name`, replacing any it had.
    pub fn insert(&mut self, name: impl Into<String>, credential: UpstreamCredential) {
        self.0.insert(name.into(), credential);
    }

    /// The credential of the upstream named `name`.
    pub fn get(&self, name: &str) -> Option<&UpstreamCredential> {
        self.0.get(name)
    }

    /// How many upstreams have a credential.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// No upstream has a credential.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn check_secret(kind: CredentialKind, secret: &str) -> Result<(), CredentialError> {
    let bytes = secret.as_bytes();
    if bytes.is_empty() {
        return Err(CredentialError::Empty);
    }
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(CredentialError::TooLong);
    }
    if bytes.len() < MIN_SECRET_BYTES {
        return Err(CredentialError::TooShort);
    }
    if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(CredentialError::InvalidByte);
    }
    let space_at_end = bytes.first() == Some(&b' ') || bytes.last() == Some(&b' ');
    if space_at_end || (kind == CredentialKind::Bearer && bytes.contains(&b' ')) {
        return Err(CredentialError::Space);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "ghp_s3cr3t-VALUE.0123456789";

    #[test]
    fn a_bearer_goes_in_authorization_and_is_sensitive() {
        let c =
            UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, "https://u/mcp").unwrap();
        assert_eq!(c.header(), &axum::http::header::AUTHORIZATION);
        assert_eq!(c.value().as_bytes(), format!("Bearer {SECRET}").as_bytes());
        assert!(c.value().is_sensitive());
        assert_eq!(c.kind().as_str(), "bearer");
    }

    #[test]
    fn a_header_credential_goes_in_its_header_as_it_is() {
        let c = UpstreamCredential::new(
            CredentialKind::Header,
            Some("X-Api-Key"),
            SECRET,
            "https://u/mcp",
        )
        .unwrap();
        assert_eq!(c.header().as_str(), "x-api-key");
        assert_eq!(c.value().as_bytes(), SECRET.as_bytes());
        assert!(c.value().is_sensitive());
        // Another scheme in Authorization, with a space inside.
        let c = UpstreamCredential::new(
            CredentialKind::Header,
            Some("Authorization"),
            "token abc0123456789",
            "https://u/mcp",
        )
        .unwrap();
        assert_eq!(c.value().as_bytes(), b"token abc0123456789");
    }

    #[test]
    fn the_echo_check_finds_the_secret_itself_and_nothing_else() {
        let bearer =
            UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, "https://u/mcp").unwrap();
        let header =
            UpstreamCredential::new(CredentialKind::Header, Some("x-k"), SECRET, "https://u/mcp")
                .unwrap();
        for c in [&bearer, &header] {
            assert!(c.appears_in(format!("{{\"h\":\"{SECRET}\"}}").as_bytes()));
            assert!(c.appears_in(SECRET.as_bytes()));
            // Next to bytes that are not UTF-8.
            let mut raw = vec![0xff, 0xfe];
            raw.extend_from_slice(SECRET.as_bytes());
            raw.push(0xc3);
            assert!(c.appears_in(&raw));
            assert!(!c.appears_in(b""));
            assert!(!c.appears_in(br#"{"result":{"content":[]}}"#));
            assert!(!c.appears_in(&SECRET.as_bytes()[..SECRET.len() - 1]));
            // Split by an escape: not the bytes that were sent, so not found (best effort).
            assert!(!c.appears_in(SECRET.replace('-', "\\u002d").as_bytes()));
        }
        // "Bearer " alone is not the secret.
        assert!(!bearer.appears_in(b"Bearer x"));
    }

    #[test]
    fn debug_never_shows_the_value() {
        let c =
            UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, "https://u/mcp").unwrap();
        let mut all = UpstreamCredentials::new();
        all.insert("github", c.clone());
        for text in [
            format!("{c:?}"),
            format!("{c:#?}"),
            format!("{all:?}"),
            format!("{:?}", c.value()),
        ] {
            assert!(!text.contains(SECRET), "{text}");
            assert!(!text.contains("s3cr3t"), "{text}");
        }
        assert!(format!("{c:?}").contains("[redacted]"));
    }

    #[test]
    fn bad_secrets_are_refused_without_echoing_them() {
        let bad = |secret: &str, kind| {
            UpstreamCredential::new(kind, Some("x-api-key"), secret, "https://u").unwrap_err()
        };
        use CredentialKind::{Bearer, Header};
        assert_eq!(bad("", Bearer), CredentialError::Empty);
        let long = "a".repeat(MAX_SECRET_BYTES + 1);
        assert_eq!(bad(&long, Header), CredentialError::TooLong);
        UpstreamCredential::new(Header, Some("x-k"), &long[1..], "https://u").unwrap();
        for s in ["qz", "0123456789abcde", "q z x"] {
            let err = bad(s, Header);
            assert_eq!(err, CredentialError::TooShort, "{s:?}");
            assert!(err.to_string().contains("16 bytes"));
            assert!(!err.to_string().contains(s));
        }
        UpstreamCredential::new(Header, Some("x-k"), "0123456789abcdef", "https://u").unwrap();
        let pad = "0123456789abcdef";
        for s in ["a\nb", "a\rb", "a\tb", "caf\u{e9}", "a\u{7f}"] {
            let s = format!("{s}{pad}");
            let err = bad(&s, Header);
            assert_eq!(err, CredentialError::InvalidByte, "{s:?}");
            assert!(!err.to_string().contains(&s));
        }
        for (s, kind) in [
            (format!(" {pad}"), Header),
            (format!("{pad} "), Header),
            (format!("a {pad}"), Bearer),
        ] {
            assert_eq!(bad(&s, kind), CredentialError::Space, "{s:?}");
        }
    }

    /// A URL of the configuration is shown without what may be a secret in it.
    #[test]
    fn debug_shows_no_secret_of_a_url() {
        for shown in ["https://api.test:8443/Mcp/", "http://[::1]:9", "urn:jira"] {
            assert_eq!(url_for_debug(shown), shown);
            assert_eq!(name_for_debug(shown), shown);
        }
        for (url, shown) in [
            (
                format!("https://api.test/mcp?key={SECRET}"),
                "https://api.test/mcp?[not shown]",
            ),
            (
                format!("https://api.test/#{SECRET}?x"),
                "https://api.test/#[not shown]",
            ),
            (format!("https://u:{SECRET}@api.test/mcp"), "[not shown]"),
            (format!("https://{SECRET}@api.test/mcp"), "[not shown]"),
            (format!("https://u:1?{SECRET}@api.test/mcp"), "[not shown]"),
            (format!("https://u:{SECRET}@api.test:x/mcp"), "[not shown]"),
            (format!("https://u:{SECRET}/mcp"), "[not shown]"),
            (format!("u:{SECRET}@api.test/mcp"), "[not shown]"),
            (format!("u:{SECRET}"), "[not shown]"),
        ] {
            assert_eq!(url_for_debug(&url), shown);
            assert_eq!(name_for_debug(&url), shown);
            let mut config = CredentialConfig::new(CredentialKind::UserExchange);
            config.resource = Some(url.clone());
            config.audience = Some(url);
            for text in [format!("{config:?}"), format!("{config:#?}")] {
                assert!(!text.contains(SECRET), "{text}");
                assert!(text.contains(shown), "{text}");
            }
        }
        // A bare text is a name where there may be one, and not where a URL has to be.
        assert_eq!(name_for_debug("jira-api_2.x"), "jira-api_2.x");
        assert_eq!(url_for_debug("jira"), "[not shown]");
    }

    /// A user's credential is never made from a secret of the configuration, whatever the
    /// secret.
    #[test]
    fn a_users_own_credential_has_no_shared_secret() {
        for (kind, name) in [
            (CredentialKind::UserExchange, "user_exchange"),
            (CredentialKind::UserConnection, "user_connection"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert!(kind.is_per_user());
            for secret in [SECRET, ""] {
                let error =
                    UpstreamCredential::new(kind, Some("x-api-key"), secret, "https://u/mcp")
                        .unwrap_err();
                assert_eq!(error, CredentialError::NotShared);
                assert!(!error.to_string().contains(SECRET));
            }
        }
        assert!(!CredentialKind::Bearer.is_per_user());
        assert!(!CredentialKind::Header.is_per_user());
    }

    #[test]
    fn reserved_and_invalid_header_names_are_refused() {
        for name in RESERVED_HEADERS.iter().copied().chain([
            "Content-Type",
            "HOST",
            "x-attenuo-decision-id",
            "X-Attenuo-Anything",
        ]) {
            assert!(
                matches!(
                    credential_header(name),
                    Err(CredentialError::ReservedHeader(_))
                ),
                "{name}"
            );
        }
        for name in ["", "x api key", "x:y", "caf\u{e9}"] {
            assert!(
                matches!(
                    credential_header(name),
                    Err(CredentialError::InvalidHeaderName(_))
                ),
                "{name:?}"
            );
        }
        for name in ["authorization", "x-api-key", "PRIVATE-TOKEN", "cookie"] {
            credential_header(name).unwrap();
        }
    }

    #[test]
    fn the_config_holds_no_secret_and_serializes_without_empty_members() {
        let c = CredentialConfig::new(CredentialKind::Bearer).with_secret_env("GITHUB_TOKEN");
        let json = serde_json::to_value(&c).unwrap();
        // The name is never written out, only a digest of it.
        let digest = format!(
            "sha256:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"GITHUB_TOKEN"))
        );
        assert_eq!(
            json,
            serde_json::json!({"kind": "bearer", "secret_env": digest})
        );
        assert!(!format!("{c:?}").contains("GITHUB_TOKEN"));
        assert!(format!("{c:?}").contains("[redacted]"));
        let other = CredentialConfig::new(CredentialKind::Bearer).with_secret_env("OTHER");
        assert_ne!(serde_json::to_value(&other).unwrap(), json);
        let back: CredentialConfig = serde_json::from_value(
            serde_json::json!({"kind": "bearer", "secret_env": "GITHUB_TOKEN"}),
        )
        .unwrap();
        assert_eq!(back, c);
        let unknown = serde_json::json!({"kind": "bearer", "secret": "x"});
        assert!(serde_json::from_value::<CredentialConfig>(unknown).is_err());
    }
}
