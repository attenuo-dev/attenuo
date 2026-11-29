//! `[issuer.vault]` (ADR-0035): the issuer's Ed25519 key held by HashiCorp Vault's Transit
//! secrets engine, so the private key never exists on this host.
//!
//! [`check`] checks what the file says. [`connect`] reads the Vault token (from the variable
//! `token_env` names or the file `token_path` names), reads the key's public versions
//! (`GET /v1/<mount>/keys/<key>`) and returns a [`VaultSigner`], an
//! [`attenuo_token::ExternalSigner`] that asks Vault for each signature
//! (`POST /v1/<mount>/sign/<key>`) and checks every signature against the version's public key
//! before handing it back. The issuer checks it again.
//!
//! The calls run on a thread of their own ([`Runner`]), with its own single-thread runtime, so
//! signing works from any thread: the blocking threads that mint tokens and append audit
//! records, and startup. A call waits at most `timeout_ms` per attempt and `max_attempts`
//! attempts. Vault being down, slow or refusing is an error, never an unsigned token.
//!
//! What the module never does: print the token (no message, log line or `Debug` holds it, and
//! the header is marked sensitive), follow a redirect, or send the token over plain `http://`
//! off loopback.

use std::ffi::OsString;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use attenuo_token::{ExternalSigner, SignerError, SignerErrorKind};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use reqwest::header::HeaderValue;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::{url_host_is_loopback, VaultSignerSection};
use crate::metrics::Metrics;

/// [`ExternalSigner::backend`] of this signer.
pub(crate) const BACKEND: &str = "vault";

/// Longest `timeout_ms`.
const MAX_TIMEOUT_MS: u64 = 60_000;
/// Most `max_attempts`.
const MAX_ATTEMPTS: u32 = 5;
/// Longest Vault token accepted, in bytes.
const MAX_TOKEN_BYTES: usize = 4096;
/// Largest answer read from Vault. A key with many versions is a few KiB.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Check `[issuer.vault]` as the file states it (nothing is read or sent).
///
/// # Errors
///
/// An `address` that is not an `https://` URL with a host and no user info, query or path
/// (or `http://` to a host that is not loopback); a `mount` or `key` with characters other
/// than letters, digits, `_`, `-`, `.` (and `/` between the segments of a mount), or a `.` or
/// `..` segment; `key_version` 0; an empty or ill-formed `namespace`; neither or both of
/// `token_env` and `token_path`, or a `token_env` that is not a variable's name (not quoted);
/// `timeout_ms` outside 1 to 60000; `max_attempts` outside 1 to 5.
pub(crate) fn check(c: &VaultSignerSection) -> anyhow::Result<()> {
    let at = "[issuer.vault]";
    let url = reqwest::Url::parse(&c.address)
        .map_err(|e| anyhow::anyhow!("{at} address is not a URL: {e}"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("{at} address must be an https:// URL with a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("{at} address carries user info; remove it from the URL");
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        anyhow::bail!(
            "{at} address is the Vault server only (scheme, host, port), with no path or query"
        );
    }
    if url.scheme() == "http" && !url_host_is_loopback(&c.address) {
        anyhow::bail!(
            "{at} address is plain http:// on a host that is not loopback, so the Vault token \
             and every signature would cross the network in cleartext; use https://"
        );
    }
    let segment_ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    if !c.mount.split('/').all(segment_ok) {
        anyhow::bail!(
            "{at} mount must be a Transit mount path: letters, digits, `_`, `-` and `.`, with \
             `/` between segments, no `.` or `..` segment"
        );
    }
    if !segment_ok(&c.key) {
        anyhow::bail!("{at} key must be a Transit key name: letters, digits, `_`, `-` and `.`");
    }
    if c.key_version == Some(0) {
        anyhow::bail!("{at} key_version starts at 1; leave it out to sign with the latest");
    }
    if let Some(ns) = &c.namespace {
        if !ns.split('/').filter(|s| !s.is_empty()).all(segment_ok)
            || ns.trim_matches('/').is_empty()
        {
            anyhow::bail!(
                "{at} namespace must be a Vault namespace path (letters, digits, `_`, `-`, `.`, \
                 `/`)"
            );
        }
    }
    match (&c.token_env, &c.token_path) {
        (None, None) => anyhow::bail!(
            "{at}: set token_env (an environment variable) or token_path (a file, such as a \
             Vault Agent sink) to say where the Vault token is; a token cannot be written in \
             the config file"
        ),
        (Some(_), Some(_)) => anyhow::bail!("{at}: set one of token_env and token_path, not both"),
        // Not quoted: a value that fails the check may be the token itself.
        (Some(env), None) if !crate::upstream_credentials::env_name_ok(env) => anyhow::bail!(
            "{at} token_env holds the NAME of an environment variable (letters, digits and `_`, \
             not starting with a digit, at most 64 characters), and this value is not one; if \
             it is the token itself, move it into a variable or a file and revoke it"
        ),
        (None, Some(p)) if p.as_os_str().is_empty() => {
            anyhow::bail!("{at} token_path must name a file")
        }
        _ => {}
    }
    if c.timeout_ms == 0 || c.timeout_ms > MAX_TIMEOUT_MS {
        anyhow::bail!("{at} timeout_ms must be 1 to {MAX_TIMEOUT_MS}");
    }
    if c.max_attempts == 0 || c.max_attempts > MAX_ATTEMPTS {
        anyhow::bail!("{at} max_attempts must be 1 to {MAX_ATTEMPTS}");
    }
    Ok(())
}

/// Where the Vault token comes from (the path only, never the token).
#[derive(Debug, Clone)]
enum TokenSource {
    /// An environment variable, read once.
    Env,
    /// A file, read at start and again when Vault refuses the token.
    File(PathBuf),
}

/// Read the token from the variable `token_env` names (with `env`) or from `token_path`.
fn read_token(
    c: &VaultSignerSection,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> anyhow::Result<(TokenSource, Zeroizing<String>)> {
    let at = "[issuer.vault]";
    let (source, raw) = match (&c.token_env, &c.token_path) {
        (Some(var), _) => {
            // The name is never printed: it may be the token itself.
            let what = "the variable named by token_env";
            let value = env(var).ok_or_else(|| anyhow::anyhow!("{at}: {what} is not set"))?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{at}: {what} is not UTF-8 text"))?;
            (TokenSource::Env, Zeroizing::new(value))
        }
        (None, Some(path)) => (TokenSource::File(path.clone()), read_token_file(path)?),
        (None, None) => anyhow::bail!("{at}: no token_env or token_path"),
    };
    let token = strip_one_newline(&raw);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        anyhow::bail!(
            "{at}: the Vault token must be 1 to {MAX_TOKEN_BYTES} bytes of printable ASCII \
             with no space (one trailing newline is dropped)"
        );
    }
    Ok((source, Zeroizing::new(token.to_owned())))
}

/// The token file's text: a regular file that is not open to others, as the TLS private key.
fn read_token_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let max = u64::try_from(MAX_TOKEN_BYTES + 2).unwrap_or(u64::MAX);
    let bytes =
        Zeroizing::new(crate::tls::read_file(path, max, true).map_err(|why| {
            anyhow::anyhow!("[issuer.vault] token_path {}: {why}", path.display())
        })?);
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        anyhow::anyhow!(
            "[issuer.vault] token_path {}: the file is not UTF-8 text",
            path.display()
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn strip_one_newline(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A thread with a single-thread runtime of its own that runs the HTTP calls, so that a
/// synchronous [`ExternalSigner::sign`] can wait for one from any thread, inside a tokio
/// runtime or not. It ends when the last [`Runner`] is dropped.
struct Runner {
    tx: tokio::sync::mpsc::UnboundedSender<Task>,
}

impl Runner {
    fn start() -> anyhow::Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Task>();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("[issuer.vault]: starting the signer's runtime")?;
        std::thread::Builder::new()
            .name("attenuo-vault-signer".into())
            .spawn(move || {
                runtime.block_on(async move {
                    while let Some(task) = rx.recv().await {
                        tokio::spawn(task);
                    }
                });
            })
            .context("[issuer.vault]: starting the signer's thread")?;
        Ok(Self { tx })
    }

    /// Run `fut` on the signer's thread and wait for it, at most `wait`. `None` when it did not
    /// finish in time or the thread is gone.
    fn run<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        wait: Duration,
    ) -> Option<T> {
        let (done, result) = std::sync::mpsc::sync_channel(1);
        let task: Task = Box::pin(async move {
            let _ = done.send(fut.await);
        });
        self.tx.send(task).ok()?;
        let wait_for_it = move || result.recv_timeout(wait).ok();
        // On a worker of a multi-thread runtime, let the runtime move its other tasks away
        // while this thread waits. Elsewhere (a blocking thread, startup) just wait.
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait_for_it)
            }
            _ => wait_for_it(),
        }
    }
}

/// What the signer and its HTTP calls share.
struct Inner {
    runner: Runner,
    client: reqwest::Client,
    /// `<address>/v1/<mount>/`.
    base: reqwest::Url,
    key: String,
    namespace: Option<HeaderValue>,
    token: Mutex<Zeroizing<String>>,
    source: TokenSource,
    timeout: Duration,
    max_attempts: u32,
    metrics: Option<Arc<Metrics>>,
}

/// One version of a Transit key: its number and raw Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyVersion {
    /// The version number (Vault's `key_version`).
    pub(crate) version: u64,
    /// The raw 32-byte public key.
    pub(crate) public_key: [u8; 32],
}

/// An Ed25519 Transit key of Vault as an [`ExternalSigner`]: signs with one version and knows
/// the public keys of the others.
pub(crate) struct VaultSigner {
    inner: Arc<Inner>,
    signing: KeyVersion,
    others: Vec<KeyVersion>,
    label: String,
}

impl std::fmt::Debug for VaultSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSigner")
            .field("key", &self.label)
            .field("version", &self.signing.version)
            .finish_non_exhaustive()
    }
}

/// Build the signer of `c`: check it, read the token (`env` gives the environment), build the
/// HTTP client (with `ca_pem_path` as its only roots when set), and read the key's versions
/// from Vault. Nothing is signed yet; [`attenuo_token::Issuer::self_test`] does that.
///
/// # Errors
///
/// As [`check`]; a token that is unset, unreadable, open to others or not a token; a CA file
/// that cannot be read or used; and every failure of reading the key: Vault cannot be reached,
/// refuses the token, has no such key, or the key is not a non-derived `ed25519` key holding
/// the version asked for. The messages never hold the token or the value of `token_env`.
pub(crate) fn connect(
    c: &VaultSignerSection,
    env: &dyn Fn(&str) -> Option<OsString>,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<VaultSigner> {
    check(c)?;
    let (source, token) = read_token(c, env)?;
    let timeout = Duration::from_millis(c.timeout_ms);
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if url_host_is_loopback(&c.address) {
        // A loopback Vault (an agent on this host) is never reached through a forward proxy.
        builder = builder.no_proxy();
    }
    if let Some(path) = &c.ca_pem_path {
        let roots = crate::idp::jwks::read_ca_pem(path)
            .map_err(|e| anyhow::anyhow!("[issuer.vault] ca_pem_path {}: {e}", path.display()))?;
        builder = roots
            .into_iter()
            .fold(builder.tls_built_in_root_certs(false), |b, c| {
                b.add_root_certificate(c)
            });
    }
    let client = builder.build().map_err(|e| {
        anyhow::anyhow!(
            "[issuer.vault]: the HTTP client cannot be built ({})",
            crate::idp::jwks::error_chain(&e)
        )
    })?;
    let mut base = reqwest::Url::parse(&c.address).context("[issuer.vault] address")?;
    {
        let mut segments = base
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("[issuer.vault] address cannot hold a path"))?;
        segments.pop_if_empty().push("v1");
        segments.extend(c.mount.split('/'));
        // A trailing empty segment, so `join` keeps the mount.
        segments.push("");
    }
    let namespace = match &c.namespace {
        Some(ns) => Some(
            HeaderValue::from_str(ns).context("[issuer.vault] namespace is not a header value")?,
        ),
        None => None,
    };
    let inner = Arc::new(Inner {
        runner: Runner::start()?,
        client,
        base,
        key: c.key.clone(),
        namespace,
        token: Mutex::new(token),
        source,
        timeout,
        max_attempts: c.max_attempts,
        metrics,
    });
    let label = format!("{}/{}", c.mount, c.key);
    let versions = inner
        .call(|inner| Box::pin(read_key(inner)))
        .map_err(|e| anyhow::anyhow!("[issuer.vault] reading the key {label}: {e}"))?;
    let want = match c.key_version {
        Some(v) => v,
        None => versions.latest,
    };
    let signing = *versions
        .versions
        .iter()
        .find(|v| v.version == want)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[issuer.vault] the key {label} has no version {want} (versions {:?})",
                versions
                    .versions
                    .iter()
                    .map(|v| v.version)
                    .collect::<Vec<_>>()
            )
        })?;
    let others = versions
        .versions
        .into_iter()
        .filter(|v| v.version != want)
        .collect();
    Ok(VaultSigner {
        inner,
        signing,
        others,
        label,
    })
}

impl VaultSigner {
    /// The version that signs.
    pub(crate) fn signing_version(&self) -> KeyVersion {
        self.signing
    }

    /// The key's other versions Vault lists (older ones, and newer ones when `key_version`
    /// pins an older one): trusted for verification, never used to sign.
    pub(crate) fn other_versions(&self) -> &[KeyVersion] {
        &self.others
    }

    /// `<mount>/<key>`, for logs.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }
}

impl ExternalSigner for VaultSigner {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let started = Instant::now();
        let input = STANDARD.encode(message);
        let version = self.signing.version;
        let result = self
            .inner
            .call(move |inner| Box::pin(sign_once(inner, input.clone(), version)))
            .and_then(|sig| {
                let ok = UnparsedPublicKey::new(&ED25519, &self.signing.public_key)
                    .verify(message, &sig)
                    .is_ok();
                if ok {
                    Ok(sig)
                } else {
                    Err(error(
                        SignerErrorKind::BadSignature,
                        format!(
                            "Vault answered for {} version {version} with a signature that does \
                             not verify under that version's public key",
                            self.label
                        ),
                    ))
                }
            });
        if let Some(m) = &self.inner.metrics {
            m.signer_request(result.as_ref().err().map(|e| e.kind), started.elapsed());
        }
        if let Err(e) = &result {
            tracing::warn!(
                key = %self.label,
                version,
                kind = e.kind.label(),
                error = %e.detail,
                "the external signer gave no usable signature"
            );
        }
        result
    }
}

fn error(kind: SignerErrorKind, detail: impl Into<String>) -> SignerError {
    SignerError::new(BACKEND, kind, detail)
}

type Call<T> = Pin<Box<dyn Future<Output = Result<T, SignerError>> + Send>>;

impl Inner {
    /// Run `attempt` on the signer's thread up to `max_attempts` times while it fails with
    /// [`SignerErrorKind::Unavailable`] or [`SignerErrorKind::Timeout`], and once more after
    /// re-reading a token file when Vault refuses the token.
    fn call<T: Send + 'static>(
        self: &Arc<Self>,
        attempt: impl Fn(Arc<Inner>) -> Call<T> + Send + Sync + 'static,
    ) -> Result<T, SignerError> {
        let attempt = Arc::new(attempt);
        let mut reread = matches!(self.source, TokenSource::File(_));
        let mut tries = 0;
        loop {
            tries += 1;
            let (inner, attempt_now) = (Arc::clone(self), Arc::clone(&attempt));
            // The client's own timeout ends each request; this is the backstop.
            let wait = self.timeout + Duration::from_secs(1);
            let result = self
                .runner
                .run(async move { attempt_now(inner).await }, wait)
                .unwrap_or_else(|| {
                    Err(error(
                        SignerErrorKind::Timeout,
                        format!("no answer within {} ms", self.timeout.as_millis()),
                    ))
                });
            match result {
                Err(e)
                    if matches!(
                        e.kind,
                        SignerErrorKind::Unavailable | SignerErrorKind::Timeout
                    ) && tries < self.max_attempts =>
                {
                    continue
                }
                Err(e) if e.kind == SignerErrorKind::Denied && reread => {
                    reread = false;
                    if self.reread_token() {
                        continue;
                    }
                    return Err(e);
                }
                other => return other,
            }
        }
    }

    /// Read the token file again; `true` when it now holds another token.
    fn reread_token(&self) -> bool {
        let TokenSource::File(path) = &self.source else {
            return false;
        };
        let fresh = match read_token_file(path) {
            Ok(raw) => Zeroizing::new(strip_one_newline(&raw).to_owned()),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "[issuer.vault]: re-reading the token");
                return false;
            }
        };
        if fresh.is_empty() || !fresh.bytes().all(|b| b.is_ascii_graphic()) {
            return false;
        }
        let mut token = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if *token == fresh {
            return false;
        }
        *token = fresh;
        tracing::info!("[issuer.vault]: read a new Vault token from token_path");
        true
    }

    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, SignerError> {
        let url = self
            .base
            .join(path)
            .map_err(|e| error(SignerErrorKind::BadResponse, format!("request URL: {e}")))?;
        let mut token = {
            let t = self.token.lock().unwrap_or_else(PoisonError::into_inner);
            HeaderValue::from_str(&t).map_err(|_| {
                error(
                    SignerErrorKind::Denied,
                    "the Vault token is not a header value",
                )
            })?
        };
        token.set_sensitive(true);
        let mut req = self
            .client
            .request(method, url)
            .header("X-Vault-Token", token);
        if let Some(ns) = &self.namespace {
            req = req.header("X-Vault-Namespace", ns.clone());
        }
        Ok(req)
    }
}

/// Send `req` and read a JSON answer, mapping every failure to a [`SignerError`] that holds
/// no token.
async fn send_json(req: reqwest::RequestBuilder) -> Result<Value, SignerError> {
    let mut resp = req.send().await.map_err(|e| {
        let kind = if e.is_timeout() {
            SignerErrorKind::Timeout
        } else {
            SignerErrorKind::Unavailable
        };
        error(
            kind,
            format!(
                "request failed: {}",
                crate::idp::jwks::error_chain(&e.without_url())
            ),
        )
    })?;
    let status = resp.status();
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY_BYTES {
                    return Err(error(
                        SignerErrorKind::BadResponse,
                        "the answer is larger than 256 KiB",
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let kind = if e.is_timeout() {
                    SignerErrorKind::Timeout
                } else {
                    SignerErrorKind::Unavailable
                };
                return Err(error(kind, "the answer was cut off"));
            }
        }
    }
    let kind = match status.as_u16() {
        200 => None,
        401 | 403 => Some(SignerErrorKind::Denied),
        404 => {
            return Err(error(
                SignerErrorKind::BadResponse,
                "HTTP 404: no such mount or key (check mount and key)",
            ))
        }
        429 | 500..=599 => Some(SignerErrorKind::Unavailable),
        _ => Some(SignerErrorKind::BadResponse),
    };
    if let Some(kind) = kind {
        // Vault's `errors` are fixed words of its own ("permission denied"); they hold no token.
        let errors = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.get("errors").cloned())
            .and_then(|v| {
                v.as_array().map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.chars().take(200).collect::<String>())
                        .collect::<Vec<_>>()
                        .join("; ")
                })
            })
            .unwrap_or_default();
        return Err(error(kind, format!("HTTP {}: {errors}", status.as_u16())));
    }
    serde_json::from_slice(&body)
        .map_err(|_| error(SignerErrorKind::BadResponse, "the answer is not JSON"))
}

/// The versions of the key Vault lists, and its latest.
struct Versions {
    latest: u64,
    versions: Vec<KeyVersion>,
}

/// `GET /v1/<mount>/keys/<key>`.
async fn read_key(inner: Arc<Inner>) -> Result<Versions, SignerError> {
    let req = inner.request(reqwest::Method::GET, &format!("keys/{}", inner.key))?;
    parse_key(&send_json(req).await?)
}

fn parse_key(v: &Value) -> Result<Versions, SignerError> {
    let bad = |what: &str| error(SignerErrorKind::BadResponse, what.to_owned());
    let data = v
        .get("data")
        .ok_or_else(|| bad("the answer has no `data`"))?;
    match data.get("type").and_then(Value::as_str) {
        Some("ed25519") => {}
        Some(other) => {
            let other: String = other.chars().take(40).collect();
            return Err(bad(&format!(
                "the key is of type `{other}`; the issuer signs with an `ed25519` key only"
            )));
        }
        None => return Err(bad("the answer names no key `type`")),
    }
    if data.get("derived").and_then(Value::as_bool) == Some(true) {
        return Err(bad(
            "the key is derived (it signs under a context); create it with derived=false",
        ));
    }
    let latest = data
        .get("latest_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("the answer has no `latest_version`"))?;
    let keys = data
        .get("keys")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("the answer has no `keys`"))?;
    let mut versions = Vec::with_capacity(keys.len());
    for (n, entry) in keys {
        let version: u64 = n
            .parse()
            .map_err(|_| bad("a key version is not a number"))?;
        let public_key = entry
            .get("public_key")
            .and_then(Value::as_str)
            .and_then(|b64| STANDARD.decode(b64).ok())
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
            .ok_or_else(|| {
                bad(&format!(
                    "version {version} has no `public_key` of 32 bytes in base64"
                ))
            })?;
        versions.push(KeyVersion {
            version,
            public_key,
        });
    }
    versions.sort_by_key(|v| v.version);
    if versions.is_empty() {
        return Err(bad("the key lists no version"));
    }
    Ok(Versions { latest, versions })
}

/// `POST /v1/<mount>/sign/<key>` with `{"input": <base64>, "key_version": n}`, and the
/// signature of `vault:v<n>:<base64>`.
async fn sign_once(inner: Arc<Inner>, input: String, version: u64) -> Result<Vec<u8>, SignerError> {
    let req = inner
        .request(reqwest::Method::POST, &format!("sign/{}", inner.key))?
        .json(&serde_json::json!({ "input": input, "key_version": version }));
    parse_signature(&send_json(req).await?, version)
}

fn parse_signature(v: &Value, version: u64) -> Result<Vec<u8>, SignerError> {
    let bad = |what: String| error(SignerErrorKind::BadResponse, what);
    let text = v
        .pointer("/data/signature")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the answer has no `data.signature`".into()))?;
    let prefix = format!("vault:v{version}:");
    let b64 = text.strip_prefix(&prefix).ok_or_else(|| {
        bad(format!(
            "the signature is not of the form `vault:v{version}:<base64>` (another key version \
             signed, or another format)"
        ))
    })?;
    let raw = STANDARD
        .decode(b64)
        .map_err(|_| bad("the signature is not base64".into()))?;
    if raw.len() != 64 {
        return Err(error(
            SignerErrorKind::BadSignature,
            format!("the signature is {} bytes, not 64", raw.len()),
        ));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn section() -> VaultSignerSection {
        let mut c = VaultSignerSection::new("https://vault.example:8200", "attenuo-issuer");
        c.token_path = Some("/run/secrets/vault-token".into());
        c
    }

    fn check_err(c: &VaultSignerSection) -> String {
        format!("{:#}", check(c).unwrap_err())
    }

    #[test]
    fn the_section_is_checked_before_anything_is_read() {
        check(&section()).unwrap();
        let mut loopback = section();
        loopback.address = "http://127.0.0.1:8200".into();
        check(&loopback).unwrap();
        for (address, want) in [
            ("http://vault.example:8200", "cleartext"),
            ("ftp://vault.example", "https://"),
            ("https://user:pw@vault.example", "user info"),
            ("https://vault.example/v1/transit", "no path"),
            ("https://vault.example/?x=1", "no path"),
            ("not a url", "not a URL"),
        ] {
            let mut c = section();
            c.address = address.into();
            assert!(check_err(&c).contains(want), "{address}: {}", check_err(&c));
        }
        for mount in ["", "a//b", "../x", "a b", "/transit"] {
            let mut c = section();
            c.mount = mount.into();
            assert!(check_err(&c).contains("mount"), "{mount}");
        }
        let mut nested = section();
        nested.mount = "team-a/transit".into();
        check(&nested).unwrap();
        for key in ["", "..", "a/b", "k%2f"] {
            let mut c = section();
            c.key = key.into();
            assert!(check_err(&c).contains("key"), "{key}");
        }
        let mut c = section();
        c.key_version = Some(0);
        assert!(check_err(&c).contains("key_version"));
        let mut c = section();
        c.timeout_ms = 0;
        assert!(check_err(&c).contains("timeout_ms"));
        let mut c = section();
        c.max_attempts = 6;
        assert!(check_err(&c).contains("max_attempts"));
        let mut c = section();
        c.namespace = Some("team a".into());
        assert!(check_err(&c).contains("namespace"));
    }

    #[test]
    fn one_token_source_and_a_bad_name_is_not_echoed() {
        let mut none = section();
        none.token_path = None;
        assert!(check_err(&none).contains("set token_env"));
        let mut both = section();
        both.token_env = Some("VAULT_TOKEN".into());
        assert!(check_err(&both).contains("not both"));
        // Put together here so that no token-shaped literal sits in the source.
        let pasted = format!("hvs.{}-{}", "CAESI", "x".repeat(20));
        let mut c = section();
        c.token_path = None;
        c.token_env = Some(pasted.clone());
        let err = check_err(&c);
        assert!(err.contains("NAME of an environment variable"), "{err}");
        assert!(!err.contains(&pasted));
        assert!(!format!("{c:?}").contains(&pasted));
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains(&pasted), "{json}");
        assert!(json.contains("sha256:"), "{json}");
    }

    #[test]
    fn a_token_from_the_environment_is_checked_and_never_printed() {
        let mut c = section();
        c.token_path = None;
        c.token_env = Some("ATTENUO_TEST_VAULT_TOKEN".into());
        let value = format!("s.{}", "t".repeat(24));
        let v = value.clone();
        let (_, token) = read_token(&c, &move |_| Some(OsString::from(format!("{v}\n")))).unwrap();
        assert_eq!(token.as_str(), value);
        let err = format!("{:#}", read_token(&c, &|_| None).unwrap_err());
        assert!(err.contains("is not set"), "{err}");
        let spaced = format!("{value} x");
        let err = format!(
            "{:#}",
            read_token(&c, &move |_| Some(OsString::from(spaced.clone()))).unwrap_err()
        );
        assert!(err.contains("printable ASCII"), "{err}");
        assert!(!err.contains(&value), "{err}");
    }

    /// `[issuer.vault]` is a key source: a reload applies it, so it is left out of the section
    /// digests that name the sections needing a restart.
    #[test]
    fn the_vault_section_is_not_a_restart_section() {
        let base = crate::config::Config::default();
        let mut other = base.clone();
        other.issuer.vault = Some(section());
        assert!(base
            .section_digests()
            .unwrap()
            .differing(&other.section_digests().unwrap())
            .is_empty());
        other.issuer.audience = "elsewhere".into();
        assert_eq!(
            base.section_digests()
                .unwrap()
                .differing(&other.section_digests().unwrap()),
            ["[issuer]"]
        );
    }

    #[test]
    fn key_answers_are_read_strictly() {
        let pk = STANDARD.encode([7u8; 32]);
        let good = json!({"data": {"type": "ed25519", "derived": false, "latest_version": 2,
            "keys": {"1": {"public_key": pk}, "2": {"public_key": STANDARD.encode([9u8; 32])}}}});
        let v = parse_key(&good).unwrap();
        assert_eq!(v.latest, 2);
        assert_eq!(
            v.versions,
            vec![
                KeyVersion {
                    version: 1,
                    public_key: [7; 32]
                },
                KeyVersion {
                    version: 2,
                    public_key: [9; 32]
                }
            ]
        );
        for (bad, want) in [
            (json!({}), "no `data`"),
            (
                json!({"data": {"type": "ecdsa-p256", "latest_version": 1, "keys": {}}}),
                "ecdsa-p256",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": true, "latest_version": 1, "keys": {}}}),
                "derived",
            ),
            (
                json!({"data": {"type": "ed25519", "keys": {}}}),
                "latest_version",
            ),
            (
                json!({"data": {"type": "ed25519", "latest_version": 1, "keys": {}}}),
                "no version",
            ),
            (
                json!({"data": {"type": "ed25519", "latest_version": 1, "keys": {"1": 1700000000}}}),
                "public_key",
            ),
            (
                json!({"data": {"type": "ed25519", "latest_version": 1, "keys": {"1": {"public_key": STANDARD.encode([1u8; 31])}}}}),
                "32 bytes",
            ),
            (
                json!({"data": {"type": "ed25519", "latest_version": 1, "keys": {"x": {"public_key": pk}}}}),
                "not a number",
            ),
        ] {
            let e = parse_key(&bad).err().unwrap_or_else(|| panic!("{bad}"));
            assert_eq!(e.kind, SignerErrorKind::BadResponse);
            assert!(e.detail.contains(want), "{bad}: {}", e.detail);
        }
    }

    #[test]
    fn signature_answers_are_read_strictly() {
        let sig = STANDARD.encode([3u8; 64]);
        let ok = json!({"data": {"signature": format!("vault:v4:{sig}"), "key_version": 4}});
        assert_eq!(parse_signature(&ok, 4).unwrap(), vec![3u8; 64]);
        let e = parse_signature(&ok, 3).unwrap_err();
        assert!(e.detail.contains("vault:v3:"), "{}", e.detail);
        let short =
            json!({"data": {"signature": format!("vault:v1:{}", STANDARD.encode([3u8; 63]))}});
        assert_eq!(
            parse_signature(&short, 1).unwrap_err().kind,
            SignerErrorKind::BadSignature
        );
        for bad in [
            json!({}),
            json!({"data": {"signature": 5}}),
            json!({"data": {"signature": "vault:v1:***"}}),
        ] {
            assert_eq!(
                parse_signature(&bad, 1).unwrap_err().kind,
                SignerErrorKind::BadResponse,
                "{bad}"
            );
        }
    }
}
