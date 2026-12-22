//! The HTTP client of a Vault Transit mount: the checks on what the config says, the token and
//! reading it again, one request with every failure mapped.
//!
//! What it never does: print the token (no message or `Debug` holds it, and the header is
//! marked sensitive), follow a redirect, send the token over plain `http://` off loopback, or
//! reach a loopback Vault through a forward proxy. It logs nothing: a caller logs under its
//! own name.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderValue, CONTENT_TYPE, LOCATION};
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::net::{error_chain, host_is_loopback_address, url_host_is_loopback};

/// Longest Vault token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Largest answer read from Vault. A key with many versions is a few KiB.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Most characters of one of Vault's `errors` strings that a message keeps.
const MAX_ERROR_CHARS: usize = 200;

/// Most characters of all of Vault's `errors` strings together that a message keeps.
const MAX_ERRORS_CHARS: usize = 512;

/// Why a setting of a Vault connection was refused. The text names the config section and the
/// setting, never a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct VaultConfigError(String);

impl VaultConfigError {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }
}

fn refuse(text: String) -> Result<(), VaultConfigError> {
    Err(VaultConfigError(text))
}

/// Check the `address` of config section `at` (`[issuer.vault]`): an `https://` URL with a host
/// and no user info, query or path, or `http://` to a loopback address written as one.
/// `carries` is what crosses the connection beside the token (`every signature`), for the
/// message.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_address(at: &str, carries: &str, address: &str) -> Result<(), VaultConfigError> {
    let url = reqwest::Url::parse(address)
        .map_err(|e| VaultConfigError(format!("{at} address is not a URL: {e}")))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none_or(str::is_empty) {
        return refuse(format!("{at} address must be an https:// URL with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return refuse(format!(
            "{at} address carries user info; remove it from the URL"
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return refuse(format!(
            "{at} address is the Vault server only (scheme, host, port), with no path or query"
        ));
    }
    if url.scheme() == "http" && !host_is_loopback_address(&url) {
        return refuse(format!(
            "{at} address is plain http:// on a host that is not a loopback address \
             (127.0.0.0/8 or [::1], written as an address: a name such as localhost is not \
             taken, as it can resolve elsewhere), so the Vault token and {carries} \
             could cross the network in cleartext; use https://"
        ));
    }
    Ok(())
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Check the `mount` of config section `at`: letters, digits, `_`, `-` and `.`, with `/`
/// between segments, no `.` or `..` segment.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_mount(at: &str, mount: &str) -> Result<(), VaultConfigError> {
    if mount.split('/').all(segment_ok) {
        return Ok(());
    }
    refuse(format!(
        "{at} mount must be a Transit mount path: letters, digits, `_`, `-` and `.`, with \
         `/` between segments, no `.` or `..` segment"
    ))
}

/// Check the `key` of config section `at`: letters, digits, `_`, `-` and `.`.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_key(at: &str, key: &str) -> Result<(), VaultConfigError> {
    if segment_ok(key) {
        return Ok(());
    }
    refuse(format!(
        "{at} key must be a Transit key name: letters, digits, `_`, `-` and `.`"
    ))
}

/// Check the `namespace` of config section `at`.
///
/// # Errors
///
/// A [`VaultConfigError`] that names the section.
pub fn check_namespace(at: &str, namespace: &str) -> Result<(), VaultConfigError> {
    if namespace
        .split('/')
        .filter(|s| !s.is_empty())
        .all(segment_ok)
        && !namespace.trim_matches('/').is_empty()
    {
        return Ok(());
    }
    refuse(format!(
        "{at} namespace must be a Vault namespace path (letters, digits, `_`, `-`, `.`, `/`)"
    ))
}

/// `text` without one newline at its end.
pub fn strip_one_newline(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

/// The token in `raw`, as a file or a variable of config section `at` holds it.
///
/// # Errors
///
/// A [`VaultConfigError`] for a token that is not 1 to [`MAX_TOKEN_BYTES`] bytes of printable
/// ASCII with no space. The text does not hold the token.
pub fn check_token(at: &str, raw: &str) -> Result<Zeroizing<String>, VaultConfigError> {
    let token = strip_one_newline(raw);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(VaultConfigError(format!(
            "{at}: the Vault token must be 1 to {MAX_TOKEN_BYTES} bytes of printable ASCII \
             with no space (one trailing newline is dropped)"
        )));
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// Reads the token again from where it came from. The error text must not hold what was read.
pub type TokenReader = Box<dyn Fn() -> Result<Zeroizing<String>, String> + Send + Sync>;

/// What reading the token again gave ([`VaultClient::refresh_token`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenRefresh {
    /// Another token than the one held: it is used from now on.
    New,
    /// The token held already.
    Same,
    /// The token has no source to read again.
    NoSource,
    /// What was read is not a token; the one held is kept.
    NotAToken,
    /// It could not be read, for this reason; the one held is kept.
    Failed(String),
}

/// How to reach a Transit mount.
pub struct VaultClientConfig<'a> {
    /// The config section, for messages: `[issuer.vault]`.
    pub section: &'a str,
    /// What crosses the connection beside the token, for messages: `every signature`.
    pub carries: &'a str,
    /// The Vault server: scheme, host and port.
    pub address: &'a str,
    /// The Transit mount's path.
    pub mount: &'a str,
    /// The Vault namespace, sent as `X-Vault-Namespace`.
    pub namespace: Option<&'a str>,
    /// The longest one request takes, and the longest one connection takes to open.
    pub timeout: Duration,
    /// The only certificate authorities to trust; `None` for the built-in ones.
    pub roots: Option<Vec<reqwest::Certificate>>,
    /// The token, as [`check_token`] gave it.
    pub token: Zeroizing<String>,
    /// Reads the token again; `None` for a token that cannot change.
    pub read_again: Option<TokenReader>,
}

/// What went wrong with a request to Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientErrorKind {
    /// No answer in time.
    Timeout,
    /// Vault cannot be reached, redirected, cut its answer off, or answered 5xx.
    Unavailable,
    /// Vault answered `429`: too many requests.
    RateLimited,
    /// Vault answered `401` or `403`.
    Denied,
    /// Vault answered something else than was asked for.
    BadResponse,
}

/// A failed request to Vault. Nothing of the request is written into its text. What the text
/// quotes of the answer is the strings of its `errors` list, cut and cleaned, and of a redirect
/// the scheme, host and port it names. Whoever answered wrote those, Vault or a proxy. The quote
/// is left out when it repeats the start of the token, or all of a token shorter than 16
/// characters; the key wrapper also leaves it out when it repeats the start of the key it sent.
/// Anything else of the request that an answer repeats is quoted: the body given to
/// [`VaultClient::post`] is not looked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct ClientError {
    kind: ClientErrorKind,
    status: Option<u16>,
    errors: Option<Vec<String>>,
    detail: String,
}

impl ClientError {
    fn new(kind: ClientErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            status: None,
            errors: None,
            detail: detail.into(),
        }
    }

    /// What went wrong.
    pub fn kind(&self) -> ClientErrorKind {
        self.kind
    }

    /// The HTTP status, when Vault answered and the status is why this is an error.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Vault's `errors` strings, each cut and cleaned; `None` when the answer was not of
    /// Vault's form (a proxy's page, no body, a list that holds anything but strings), so an
    /// empty list means that Vault gave none.
    pub fn vault_errors(&self) -> Option<&[String]> {
        self.errors.as_deref()
    }

    /// The text.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// This error without what it quotes of the answer, if that repeats the first 16 characters
    /// of one of `secrets` (what the request held), or all of a shorter one. An error with no
    /// status quotes nothing.
    pub(crate) fn without(mut self, secrets: &[&str]) -> Self {
        let Some(status) = self.status else {
            return self;
        };
        let quoted = || {
            let errors = self.errors.iter().flatten().map(String::as_str);
            errors.chain([self.detail.as_str()])
        };
        let repeats = secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.get(..16).unwrap_or(s))
            .any(|start| quoted().any(|text| text.contains(start)));
        if repeats {
            self.errors = self.errors.map(|_| vec!["(left out)".into()]);
            self.detail = format!("HTTP {status}: (left out: it repeats the request)");
        }
        self
    }
}

/// The body of a `200` answer. Its buffer is zeroed when it drops, as an answer can hold a key;
/// the HTTP and TLS buffers it was copied from are not.
pub struct Answer(Zeroizing<Vec<u8>>);

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// The body's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The body as JSON. Not for an answer that holds a key: a [`Value`]'s strings are not
    /// zeroed.
    ///
    /// # Errors
    ///
    /// [`ClientErrorKind::BadResponse`] when it is not JSON.
    pub fn json(&self) -> Result<Value, ClientError> {
        serde_json::from_slice(&self.0).map_err(|_| not_json())
    }
}

/// The error of an answer that is not JSON.
pub(crate) fn not_json() -> ClientError {
    ClientError::new(ClientErrorKind::BadResponse, "the answer is not JSON")
}

/// A token as one request used it, so that a later request can use the same one.
#[derive(Clone)]
pub(crate) struct TokenInUse(Arc<Zeroizing<String>>);

impl TokenInUse {
    /// Whether both are the same token.
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.same(&other.0)
    }

    fn same(&self, other: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.as_bytes()))
    }
}

/// One request, with the token and the deadline its caller chose.
pub(crate) struct Call<'a> {
    pub(crate) path: Path<'a>,
    /// JSON to `POST`; `None` for a `GET`.
    pub(crate) body: Option<Zeroizing<Vec<u8>>>,
    pub(crate) token: &'a TokenInUse,
    pub(crate) by: Instant,
}

/// What a [`Call`] asks for.
#[derive(Clone, Copy)]
pub(crate) enum Path<'a> {
    /// Under the Transit mount.
    Mount(&'a str),
    /// Under `/v1/`.
    Root(&'a str),
}

/// The connection to one Transit mount: what every request to it needs.
pub struct VaultClient {
    client: reqwest::Client,
    /// `<address>/v1/`.
    root: reqwest::Url,
    /// `<address>/v1/<mount>/`.
    base: reqwest::Url,
    namespace: Option<HeaderValue>,
    token: Mutex<TokenInUse>,
    /// Held while the token is read again and stored. `token` is not held meanwhile, so a
    /// source that hangs holds up no request that does not read it too.
    refreshing: Mutex<()>,
    read_again: Option<TokenReader>,
}

impl fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultClient")
            .field("base", &self.base.as_str())
            .field("token", &format_args!("[redacted]"))
            .finish_non_exhaustive()
    }
}

impl VaultClient {
    /// The client of `c`. Nothing is sent.
    ///
    /// # Errors
    ///
    /// As [`check_address`], [`check_mount`], [`check_namespace`] and [`check_token`]; and when
    /// the HTTP client cannot be built.
    pub fn new(c: VaultClientConfig<'_>) -> Result<Self, VaultConfigError> {
        let at = c.section;
        check_address(at, c.carries, c.address)?;
        check_mount(at, c.mount)?;
        if let Some(ns) = c.namespace {
            check_namespace(at, ns)?;
        }
        let token = check_token(at, &c.token)?;
        let mut builder = reqwest::Client::builder()
            .timeout(c.timeout)
            .connect_timeout(c.timeout)
            .redirect(reqwest::redirect::Policy::none());
        if url_host_is_loopback(c.address) {
            // A loopback Vault (an agent on this host) is never reached through a forward
            // proxy.
            builder = builder.no_proxy();
        }
        if let Some(roots) = c.roots {
            builder = roots
                .into_iter()
                .fold(builder.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let client = builder.build().map_err(|e| {
            VaultConfigError(format!(
                "{at}: the HTTP client cannot be built ({})",
                error_chain(&e)
            ))
        })?;
        let url = |segments: &[&str]| {
            let mut url = reqwest::Url::parse(c.address)
                .map_err(|e| VaultConfigError(format!("{at} address: {e}")))?;
            url.path_segments_mut()
                .map_err(|()| VaultConfigError(format!("{at} address cannot hold a path")))?
                .pop_if_empty()
                .push("v1")
                .extend(segments)
                // A trailing empty segment, so `join` keeps the mount.
                .push("");
            Ok(url)
        };
        let mount: Vec<&str> = c.mount.split('/').collect();
        let namespace = c
            .namespace
            .map(|ns| {
                HeaderValue::from_str(ns).map_err(|e| {
                    VaultConfigError(format!("{at} namespace is not a header value: {e}"))
                })
            })
            .transpose()?;
        Ok(Self {
            client,
            root: url(&[])?,
            base: url(&mount)?,
            namespace,
            token: Mutex::new(TokenInUse(Arc::new(token))),
            refreshing: Mutex::new(()),
            read_again: c.read_again,
        })
    }

    /// The token requests use now.
    pub(crate) fn token(&self) -> TokenInUse {
        self.token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Read the token again from its source, and use what was read from now on if it is a
    /// token. Calls made at once read one after the other, so that what is used is what the
    /// last of them read.
    pub fn refresh_token(&self) -> TokenRefresh {
        let Some(read) = &self.read_again else {
            return TokenRefresh::NoSource;
        };
        let _one_at_a_time = self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let raw = match read() {
            Ok(raw) => raw,
            Err(why) => return TokenRefresh::Failed(why),
        };
        let fresh = strip_one_newline(&raw);
        if fresh.is_empty() || !fresh.bytes().all(|b| b.is_ascii_graphic()) {
            return TokenRefresh::NotAToken;
        }
        let mut token = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if token.same(fresh) {
            return TokenRefresh::Same;
        }
        *token = TokenInUse(Arc::new(Zeroizing::new(fresh.to_owned())));
        TokenRefresh::New
    }

    /// `GET /v1/<mount>/<path>`.
    ///
    /// # Errors
    ///
    /// A [`ClientError`] for every answer that is not a `200`, and for none.
    pub async fn get(&self, path: &str) -> Result<Answer, ClientError> {
        let token = self.token();
        let req = self.request(reqwest::Method::GET, &self.base, path, &token)?;
        send(req, &token).await
    }

    /// `POST /v1/<mount>/<path>` with `body`, which is JSON text. The buffer is zeroed when the
    /// request is done with it; the copies the HTTP and TLS layers make are not.
    ///
    /// # Errors
    ///
    /// As [`VaultClient::get`].
    pub async fn post(&self, path: &str, body: Zeroizing<Vec<u8>>) -> Result<Answer, ClientError> {
        let token = self.token();
        let req = self.request(reqwest::Method::POST, &self.base, path, &token)?;
        send(with_body(req, body), &token).await
    }

    /// Make `call`, ending it at its deadline.
    pub(crate) async fn call(&self, call: Call<'_>) -> Result<Answer, ClientError> {
        let (under, path) = match call.path {
            Path::Mount(p) => (&self.base, p),
            Path::Root(p) => (&self.root, p),
        };
        let method = match call.body {
            Some(_) => reqwest::Method::POST,
            None => reqwest::Method::GET,
        };
        let mut req = self
            .request(method, under, path, call.token)?
            .timeout(call.by.saturating_duration_since(Instant::now()));
        if let Some(body) = call.body {
            req = with_body(req, body);
        }
        send(req, call.token).await
    }

    fn request(
        &self,
        method: reqwest::Method,
        under: &reqwest::Url,
        path: &str,
        token: &TokenInUse,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let url = under.join(path).map_err(|e| {
            ClientError::new(ClientErrorKind::BadResponse, format!("request URL: {e}"))
        })?;
        let mut token = HeaderValue::from_str(&token.0).map_err(|_| {
            ClientError::new(
                ClientErrorKind::Denied,
                "the Vault token is not a header value",
            )
        })?;
        token.set_sensitive(true);
        // `X-Vault-Request` is what a Vault Agent or Proxy listener with
        // `require_request_header` asks for; Vault itself ignores it.
        let mut req = self
            .client
            .request(method, url)
            .header("X-Vault-Token", token)
            .header("X-Vault-Request", "true");
        if let Some(ns) = &self.namespace {
            req = req.header("X-Vault-Namespace", ns.clone());
        }
        Ok(req)
    }
}

fn with_body(req: reqwest::RequestBuilder, body: Zeroizing<Vec<u8>>) -> reqwest::RequestBuilder {
    req.header(CONTENT_TYPE, "application/json")
        .body(bytes::Bytes::from_owner(body))
}

/// Send `req`, which holds `token`, and read the answer. No error repeats the token.
async fn send(req: reqwest::RequestBuilder, token: &TokenInUse) -> Result<Answer, ClientError> {
    answer(req).await.map_err(|e| e.without(&[&token.0]))
}

/// Send `req` and read the answer, mapping every failure to a [`ClientError`].
async fn answer(req: reqwest::RequestBuilder) -> Result<Answer, ClientError> {
    use ClientErrorKind as Kind;
    let mut resp = req.send().await.map_err(|e| {
        let kind = if e.is_timeout() {
            Kind::Timeout
        } else {
            Kind::Unavailable
        };
        ClientError::new(
            kind,
            format!("request failed: {}", error_chain(&e.without_url())),
        )
    })?;
    let status = resp.status();
    if status.is_redirection() {
        // A standby node answers so, naming the active one. Redirects are not followed: the
        // token would go wherever `Location` says.
        let target = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|l| reqwest::Url::parse(l).ok())
            .map(|u| {
                let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!(" to {}://{}{port}", u.scheme(), u.host_str().unwrap_or("?"))
            })
            .unwrap_or_default();
        return Err(ClientError {
            status: Some(status.as_u16()),
            ..ClientError::new(
                Kind::Unavailable,
                format!(
                    "HTTP {}: Vault redirected{target}, as a standby node does; redirects are \
                     not followed, so set address to the active node or to a load balancer that \
                     sends requests to it",
                    status.as_u16()
                ),
            )
        });
    }
    // Room for a usual answer at once, so that one which holds a key is not left behind in a
    // smaller buffer that was outgrown; past it, each larger buffer is filled and the old one
    // zeroed.
    let mut body = Zeroizing::new(Vec::with_capacity(4096));
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY_BYTES {
                    return Err(ClientError::new(
                        Kind::BadResponse,
                        "the answer is larger than 256 KiB",
                    ));
                }
                if body.len() + chunk.len() > body.capacity() {
                    let mut larger = Zeroizing::new(Vec::with_capacity(MAX_BODY_BYTES));
                    larger.extend_from_slice(&body);
                    body = larger;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let kind = if e.is_timeout() {
                    Kind::Timeout
                } else {
                    Kind::Unavailable
                };
                return Err(ClientError::new(kind, "the answer was cut off"));
            }
        }
    }
    let kind = match status.as_u16() {
        200 => return Ok(Answer(body)),
        401 | 403 => Kind::Denied,
        429 => Kind::RateLimited,
        500..=599 => Kind::Unavailable,
        _ => Kind::BadResponse,
    };
    // Vault's `errors` are fixed words of its own ("permission denied"); they hold no token.
    // Still text from the network: cut and cleaned before it reaches a log line, an answer or
    // an audit record ([`error_list`], [`join_errors`]).
    let list = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| error_list(&v))
        .unwrap_or_default();
    Err(ClientError {
        kind,
        status: Some(status.as_u16()),
        detail: format!("HTTP {}: {}", status.as_u16(), join_errors(&list.strings)),
        errors: list.vaults_form.then_some(list.strings),
    })
}

/// The `errors` list of an answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct ErrorList {
    /// Its strings, for the text of an error.
    strings: Vec<String>,
    /// Whether it holds nothing but strings, as Vault's own always does. Only then does it say
    /// anything of the key: a proxy's `[{"status":"404"}]` is not Vault's empty list.
    vaults_form: bool,
}

/// The `errors` of a Vault answer: control characters (a newline, an escape sequence)
/// each become a space, and each string is cut at [`MAX_ERROR_CHARS`], with `...` where it was
/// cut. `None` when the answer has no `errors` list.
fn error_list(doc: &Value) -> Option<ErrorList> {
    let clean = |s: &str| -> String {
        let mut out: String = s
            .chars()
            .take(MAX_ERROR_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if s.chars().count() > MAX_ERROR_CHARS {
            out.push_str("...");
        }
        out
    };
    let list = doc.get("errors")?.as_array()?;
    Some(ErrorList {
        strings: list.iter().filter_map(Value::as_str).map(clean).collect(),
        vaults_form: list.iter().all(Value::is_string),
    })
}

/// `errors` joined with `; ` and cut at [`MAX_ERRORS_CHARS`], with `...` if it was cut.
fn join_errors(errors: &[String]) -> String {
    let joined = errors.join("; ");
    if joined.chars().count() <= MAX_ERRORS_CHARS {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_ERRORS_CHARS).collect();
    cut.push_str("...");
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vault_errors(doc: &Value) -> String {
        join_errors(&error_list(doc).unwrap_or_default().strings)
    }

    /// Vault's `errors` reach a log line, an answer and an audit record only cut and without
    /// control characters.
    #[test]
    fn vault_errors_are_cut_and_cleaned() {
        let doc = json!({"errors": ["permission denied", "line\nbreak\u{1b}[31m"]});
        assert_eq!(vault_errors(&doc), "permission denied; line break [31m");
        let long = "x".repeat(300);
        let one = vault_errors(&json!({"errors": [long]}));
        assert_eq!(one, format!("{}...", "x".repeat(MAX_ERROR_CHARS)));
        let many: Vec<String> = (0..10).map(|_| "y".repeat(150)).collect();
        let all = vault_errors(&json!({ "errors": many }));
        assert_eq!(all.chars().count(), MAX_ERRORS_CHARS + 3, "{all}");
        assert!(all.ends_with("..."));
        assert!(!all.chars().any(char::is_control));
        assert_eq!(vault_errors(&json!({"errors": "not a list"})), "");
        assert_eq!(vault_errors(&json!({})), "");
        assert_eq!(error_list(&json!({})), None);
    }

    /// The text shows the strings of any list; only a list of nothing but strings is Vault's.
    #[test]
    fn a_list_with_anything_but_strings_is_not_vaults() {
        for (errors, shown, vaults) in [
            (json!([]), "", true),
            (json!(["a", "b"]), "a; b", true),
            (json!([{"status": "404"}]), "", false),
            (json!([5]), "", false),
            (json!([{}]), "", false),
            (json!([null]), "", false),
            (json!(["a", {"status": "404"}, "b"]), "a; b", false),
        ] {
            let list = error_list(&json!({ "errors": errors })).unwrap();
            assert_eq!(list.vaults_form, vaults, "{errors}");
            assert_eq!(join_errors(&list.strings), shown, "{errors}");
        }
    }

    #[test]
    fn an_answer_that_repeats_the_request_is_not_quoted() {
        let secret = "k".repeat(43);
        let error = |text: &str| ClientError {
            kind: ClientErrorKind::BadResponse,
            status: Some(400),
            errors: Some(vec![text.to_owned()]),
            detail: format!("HTTP 400: {text}"),
        };
        let e = error(&format!("bad plaintext {secret}")).without(&[&secret]);
        assert!(!format!("{e:?} {e}").contains("kkkk"), "{e:?}");
        assert!(e.detail().starts_with("HTTP 400"));
        let plain = error("encryption key not found");
        assert_eq!(plain.clone().without(&[&secret, "", "short"]), plain);
        // A short one is looked for whole: `encryption` is, and `encryption keys` is not.
        let e = plain.clone().without(&["encryption"]);
        assert!(!format!("{e:?} {e}").contains("encryption"), "{e:?}");
        assert_eq!(plain.clone().without(&["encryption keys"]), plain);
        // An error with no status quotes no answer.
        let unanswered = ClientError::new(ClientErrorKind::Unavailable, "request failed: reset");
        assert_eq!(unanswered.clone().without(&["reset"]), unanswered);
    }

    fn config<'a>(address: &'a str, token: &str) -> VaultClientConfig<'a> {
        VaultClientConfig {
            section: "[test.vault]",
            carries: "every test",
            address,
            mount: "team/transit",
            namespace: None,
            timeout: Duration::from_secs(1),
            roots: None,
            token: Zeroizing::new(token.to_owned()),
            read_again: None,
        }
    }

    /// The constructor holds the rules itself, so no caller can forget them.
    #[test]
    fn a_client_is_not_built_for_a_refused_setting() {
        let token = "t".repeat(24);
        let ok = VaultClient::new(config("https://vault.example:8200", &token)).unwrap();
        assert_eq!(
            ok.base.as_str(),
            "https://vault.example:8200/v1/team/transit/"
        );
        assert_eq!(ok.root.as_str(), "https://vault.example:8200/v1/");
        assert!(!format!("{ok:?}").contains(&token));
        for (address, want) in [
            ("http://vault.example:8200", "cleartext"),
            ("http://localhost:8200", "cleartext"),
            ("https://user:pw@vault.example", "user info"),
            ("https://vault.example/v1", "no path"),
            ("ftp://vault.example", "https://"),
        ] {
            let e = VaultClient::new(config(address, &token)).unwrap_err();
            assert!(e.to_string().starts_with("[test.vault] address"), "{e}");
            assert!(e.to_string().contains(want), "{address}: {e}");
        }
        for mount in ["", "a//b", "../x", "/transit"] {
            let mut c = config("https://vault.example", &token);
            c.mount = mount;
            assert!(VaultClient::new(c).is_err(), "{mount}");
        }
        let mut c = config("https://vault.example", &token);
        c.namespace = Some("team a");
        assert!(VaultClient::new(c).is_err());
        let spaced = format!("{token} x");
        let e = VaultClient::new(config("https://vault.example", &spaced)).unwrap_err();
        assert!(!e.to_string().contains(&token), "{e}");
    }

    #[test]
    fn a_token_is_read_again_from_its_source() {
        let (one, two) = ("a".repeat(24), "b".repeat(24));
        let answer = Arc::new(Mutex::new(Ok(format!("{one}\n"))));
        let mut c = config("https://vault.example", &one);
        let source = Arc::clone(&answer);
        c.read_again = Some(Box::new(move || {
            source.lock().unwrap().clone().map(Zeroizing::new)
        }));
        let client = VaultClient::new(c).unwrap();
        let used = client.token();
        assert_eq!(client.refresh_token(), TokenRefresh::Same);
        assert!(client.token().same(&used.0));
        for bad in ["", "\n", "two words"] {
            *answer.lock().unwrap() = Ok(bad.to_owned());
            assert_eq!(client.refresh_token(), TokenRefresh::NotAToken, "{bad:?}");
        }
        *answer.lock().unwrap() = Err("no file".to_owned());
        assert_eq!(
            client.refresh_token(),
            TokenRefresh::Failed("no file".into())
        );
        assert!(client.token().same(&used.0));
        *answer.lock().unwrap() = Ok(two);
        assert_eq!(client.refresh_token(), TokenRefresh::New);
        assert!(!client.token().same(&used.0));

        let fixed = VaultClient::new(config("https://vault.example", &one)).unwrap();
        assert_eq!(fixed.refresh_token(), TokenRefresh::NoSource);
    }

    /// A read that began before the token was replaced does not put the old one back after a
    /// later read stored the new one.
    #[test]
    fn an_older_read_does_not_put_an_old_token_back() {
        use std::sync::mpsc::channel;
        let (old, new) = ("a".repeat(24), "b".repeat(24));
        let source = Arc::new(Mutex::new(old.clone()));
        let (began, first_began) = channel();
        let (stored, second_stored) = channel::<()>();
        let first = Mutex::new(Some((began, second_stored)));
        let mut c = config("https://vault.example", &"c".repeat(24));
        let read_from = Arc::clone(&source);
        c.read_again = Some(Box::new(move || {
            let read = read_from.lock().unwrap().clone();
            let turn = first.lock().unwrap().take();
            if let Some((began, second_stored)) = turn {
                began.send(()).unwrap();
                // The first read is slow: it ends after the second call, if that can end
                // before it. When the calls take turns it cannot, and this wait runs out.
                let _ = second_stored.recv_timeout(Duration::from_millis(500));
            }
            Ok(Zeroizing::new(read))
        }));
        let client = VaultClient::new(c).unwrap();
        std::thread::scope(|s| {
            let slow = s.spawn(|| client.refresh_token());
            first_began.recv().unwrap();
            new.clone_into(&mut source.lock().unwrap());
            assert_eq!(client.refresh_token(), TokenRefresh::New);
            let _ = stored.send(());
            assert_eq!(slow.join().unwrap(), TokenRefresh::New);
        });
        assert!(client.token().same(&new), "the token read last is used");
    }
}
