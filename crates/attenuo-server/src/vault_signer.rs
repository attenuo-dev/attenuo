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
//! Vault is not trusted to say which keys are the issuer's: only versions whose `kid` is in
//! `expected_kids` are used, the signing version's must be, and a public key that is a point
//! of small order or not canonically encoded is refused ([`attenuo_token::is_weak_ed25519_key`]).
//!
//! The calls run on a thread of their own ([`Runner`]), with its own single-thread runtime, so
//! signing works from any thread: the blocking threads that mint tokens and append audit
//! records, and startup. One signature waits at most [`check`]'s bound, [`MAX_WAIT_MS`] in all
//! (attempts, the pauses between them and a re-read token included). After a failed
//! signature the signer fails fast for [`FAIL_FAST`], then lets one request through as a
//! probe, so callers queued behind an outage do not each wait the full bound. Vault being
//! down, slow or refusing is an error, never an unsigned token.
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

use crate::config::{url_host_is_loopback, VaultKeyVersion, VaultSignerSection};
use crate::metrics::Metrics;

/// [`ExternalSigner::backend`] of this signer.
pub(crate) const BACKEND: &str = "vault";

/// The longest one signature may wait in all: `timeout_ms` x `max_attempts`, plus
/// [`BACKOFF_MAX_MS`] between attempts. An audit checkpoint is signed while the audit writer
/// holds the SQLite write lock, and other writers of the file (a lease revocation, a lease
/// registration) wait for it up to the 5 s busy timeout; half of that leaves them room.
pub(crate) const MAX_WAIT_MS: u64 = 2_500;
/// The longest pause between two attempts (jittered, from a quarter of it).
const BACKOFF_MAX_MS: u64 = 100;
/// Most `max_attempts`.
const MAX_ATTEMPTS: u32 = 5;
/// Most `expected_kids`.
const MAX_EXPECTED_KIDS: usize = 64;
/// After a failed signature, how long every signature fails at once, without asking Vault.
pub(crate) const FAIL_FAST: Duration = Duration::from_secs(2);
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
/// `..` segment; `key_version` 0; an `expected_kids` entry that is not a `kid` (22 characters
/// of base64url), a repeated one, or more than 64; an empty or ill-formed `namespace`; neither
/// or both of `token_env` and `token_path`, or a `token_env` that is not a variable's name
/// (not quoted); `timeout_ms` 0; `max_attempts` outside 1 to 5; and a longest wait
/// ([`max_wait`]) above [`MAX_WAIT_MS`].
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
    if url.scheme() == "http" && !host_is_loopback_address(&url) {
        anyhow::bail!(
            "{at} address is plain http:// on a host that is not a loopback address \
             (127.0.0.0/8 or [::1], written as an address: a name such as localhost is not \
             taken, as it can resolve elsewhere), so the Vault token and every signature \
             could cross the network in cleartext; use https://"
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
    if c.key_version == VaultKeyVersion::Number(0) {
        anyhow::bail!("{at} key_version starts at 1; write \"latest\" to sign with the latest");
    }
    if c.expected_kids.len() > MAX_EXPECTED_KIDS {
        anyhow::bail!("{at} expected_kids lists more than {MAX_EXPECTED_KIDS} kids");
    }
    for (i, kid) in c.expected_kids.iter().enumerate() {
        let kid_ok = kid.len() == 22
            && kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !kid_ok {
            anyhow::bail!(
                "{at} expected_kids[{i}] is not a kid: 22 characters of base64url, as the JWKS \
                 and the startup log show it"
            );
        }
        if c.expected_kids[..i].contains(kid) {
            anyhow::bail!("{at} expected_kids lists `{kid}` twice");
        }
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
    if c.timeout_ms == 0 {
        anyhow::bail!("{at} timeout_ms must be at least 1");
    }
    if c.max_attempts == 0 || c.max_attempts > MAX_ATTEMPTS {
        anyhow::bail!("{at} max_attempts must be 1 to {MAX_ATTEMPTS}");
    }
    let wait = max_wait(c);
    if wait > Duration::from_millis(MAX_WAIT_MS) {
        anyhow::bail!(
            "{at}: one signature could wait {} ms (timeout_ms {} x max_attempts {}, plus up to \
             {BACKOFF_MAX_MS} ms between attempts), more than {MAX_WAIT_MS} ms. An audit \
             checkpoint is signed while the audit writer holds the database's write lock, and \
             other writers (a lease revocation) wait for it up to the 5 s SQLite busy timeout; \
             lower timeout_ms or max_attempts",
            wait.as_millis(),
            c.timeout_ms,
            c.max_attempts
        );
    }
    Ok(())
}

/// The longest one signature of `c` waits: every attempt's `timeout_ms` and the longest pause
/// between attempts.
pub(crate) fn max_wait(c: &VaultSignerSection) -> Duration {
    let attempts = u64::from(c.max_attempts);
    Duration::from_millis(
        c.timeout_ms
            .saturating_mul(attempts)
            .saturating_add(BACKOFF_MAX_MS.saturating_mul(attempts.saturating_sub(1))),
    )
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
    /// [`max_wait`]: the deadline of one call.
    max_wait: Duration,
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
/// the public keys of the other versions `expected_kids` lists.
pub(crate) struct VaultSigner {
    inner: Arc<Inner>,
    signing: KeyVersion,
    others: Vec<KeyVersion>,
    label: String,
    fail_fast: Mutex<FailFast>,
}

/// The fail-fast window: after a failed signature, every signature fails at once until
/// `open_until`; then one is let through as a probe, and the others still fail while it runs.
/// Only the probe's own end clears `probing` ([`ProbeGuard`]): a signature that was already
/// in flight when the window opened, and ends while the probe runs, does not let a second
/// probe through.
#[derive(Debug, Default)]
struct FailFast {
    open_until: Option<Instant>,
    probing: bool,
}

/// What [`FailFast::admit`] says about a signature that is about to be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Ask Vault: the window is closed.
    Ask,
    /// Ask Vault as the one probe of an open window whose time is up.
    Probe,
    /// Fail at once.
    Refuse,
}

impl FailFast {
    /// Whether a signature asked for at `now` may ask Vault. The first one after the window's
    /// time is up is the probe, and sets `probing` until its [`ProbeGuard`] drops.
    fn admit(&mut self, now: Instant) -> Gate {
        match self.open_until {
            None => Gate::Ask,
            Some(until) if now < until || self.probing => Gate::Refuse,
            Some(_) => {
                self.probing = true;
                Gate::Probe
            }
        }
    }

    /// Record how a signature asked of Vault at all went: a failure opens the window (again)
    /// until `now + FAIL_FAST`, a success closes it. Returns whether the window was open
    /// before. `probing` is left alone: only the probe's guard clears it.
    fn settle(&mut self, ok: bool, now: Instant) -> bool {
        let was_open = self.open_until.is_some();
        self.open_until = if ok { None } else { Some(now + FAIL_FAST) };
        was_open
    }
}

/// Held by the probe while it asks Vault: dropping it, at the probe's end or when it
/// unwinds, lets the next probe through once the window's time is up again.
struct ProbeGuard<'a>(&'a Mutex<FailFast>);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .probing = false;
    }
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
        max_wait: max_wait(c),
        metrics,
    });
    let label = format!("{}/{}", c.mount, c.key);
    let versions = inner
        .call(|inner| Box::pin(read_key(inner)))
        .map_err(|e| anyhow::anyhow!("[issuer.vault] reading the key {label}: {e}"))?;
    let (signing, others) = pinned_versions(c, &label, versions)?;
    Ok(VaultSigner {
        inner,
        signing,
        others,
        label,
        fail_fast: Mutex::new(FailFast::default()),
    })
}

/// Whether `url`'s host is a loopback IP address written as one (`127.0.0.1`, `[::1]`). A
/// name, `localhost` included, is not: what it resolves to is up to the host's resolver, so
/// plain `http://` to it is not known to stay on the host.
fn host_is_loopback_address(url: &reqwest::Url) -> bool {
    // The parser writes an IP host in its canonical form, an IPv6 one in brackets; a name
    // never parses as an address.
    url.host_str().is_some_and(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    })
}

/// `version 1 kid `...`, version 2 kid `...``, for messages.
fn listing(versions: &[KeyVersion]) -> String {
    versions
        .iter()
        .map(|v| {
            format!(
                "version {} kid `{}`",
                v.version,
                attenuo_token::Issuer::public_key_id(v.public_key)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The signing version and the other trusted versions of what Vault listed, held to
/// `key_version` and `expected_kids`.
///
/// # Errors
///
/// When `expected_kids` is empty (the message lists the kids Vault answered with, so the
/// operator can check them and pin them), when the version `key_version` names is not listed,
/// and when the signing version's kid is not in `expected_kids`.
fn pinned_versions(
    c: &VaultSignerSection,
    label: &str,
    versions: Versions,
) -> anyhow::Result<(KeyVersion, Vec<KeyVersion>)> {
    let at = "[issuer.vault]";
    let kid = |v: &KeyVersion| attenuo_token::Issuer::public_key_id(v.public_key);
    let listed = listing(&versions.versions);
    if c.expected_kids.is_empty() {
        anyhow::bail!(
            "{at} expected_kids is empty. Vault answered for {label} with {listed}. Check \
             these kids against the key in Vault from a session you trust (the deploying \
             guide shows how), then list in expected_kids the kids of the versions to trust"
        );
    }
    let want = match c.key_version {
        VaultKeyVersion::Number(n) => n,
        VaultKeyVersion::Latest => versions.latest,
    };
    let Some(signing) = versions
        .versions
        .iter()
        .find(|v| v.version == want)
        .copied()
    else {
        anyhow::bail!(
            "{at} the key {label} has no version {want} that Vault lists (it lists {listed}). \
             A version can leave the listing when it is trimmed, or when the key's \
             min_decryption_version is raised above it; set key_version to a version Vault \
             lists"
        );
    };
    let signing_kid = kid(&signing);
    if !c.expected_kids.contains(&signing_kid) {
        anyhow::bail!(
            "{at} the signing version {want} of {label} has kid `{signing_kid}`, which \
             expected_kids does not list, so it is not trusted to sign. If this version is \
             yours (check it in Vault from a session you trust), add `{signing_kid}` to \
             expected_kids. Vault lists {listed}"
        );
    }
    let (others, ignored): (Vec<KeyVersion>, Vec<KeyVersion>) = versions
        .versions
        .iter()
        .filter(|v| v.version != want)
        .partition(|v| c.expected_kids.contains(&kid(v)));
    if !ignored.is_empty() {
        tracing::warn!(
            key = %label,
            ignored = %listing(&ignored),
            "[issuer.vault]: Vault lists versions whose kid expected_kids does not list; \
             they are not trusted and not in the JWKS"
        );
    }
    let seen: Vec<String> = versions.versions.iter().map(kid).collect();
    let missing: Vec<&String> = c
        .expected_kids
        .iter()
        .filter(|k| !seen.contains(k))
        .collect();
    if !missing.is_empty() {
        tracing::warn!(
            key = %label,
            missing = ?missing,
            "[issuer.vault]: expected_kids lists kids that no version Vault lists has \
             (trimmed, or below min_decryption_version); they are not in the JWKS, and tokens \
             and audit checkpoints they signed no longer verify"
        );
    }
    Ok((signing, others))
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
        self.sign_by(message, Instant::now() + self.inner.max_wait)
    }

    /// Ends its wait by `deadline` or after `max_wait`, whichever comes first.
    fn sign_by(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError> {
        let gate = self
            .fail_fast
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(Instant::now());
        // Dropped at the end of this call (also when it unwinds), after `settle`.
        let _probe = (gate == Gate::Probe).then(|| ProbeGuard(&self.fail_fast));
        if gate == Gate::Refuse {
            if let Some(m) = &self.inner.metrics {
                m.signer_fail_fast();
            }
            return Err(error(
                SignerErrorKind::Unavailable,
                format!(
                    "a signature failed less than {} s ago, so this one fails at once without \
                     asking Vault; one request is let through after that to see whether Vault \
                     answers again",
                    FAIL_FAST.as_secs()
                ),
            ));
        }
        let deadline = deadline.min(Instant::now() + self.inner.max_wait);
        let result = self.sign_now(message, deadline);
        self.settle(result.is_ok());
        result
    }
}

impl VaultSigner {
    /// Record how a signature that was asked of Vault went ([`FailFast::settle`]), and log
    /// when the window opens or closes.
    fn settle(&self, ok: bool) {
        let was_open = self
            .fail_fast
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(ok, Instant::now());
        if ok {
            if was_open {
                tracing::info!(
                    key = %self.label,
                    "[issuer.vault]: Vault signs again; no longer failing fast"
                );
            }
        } else {
            if !was_open {
                tracing::warn!(
                    key = %self.label,
                    seconds = FAIL_FAST.as_secs(),
                    "[issuer.vault]: a signature failed; failing fast, then one probe"
                );
            }
        }
    }

    /// Ask Vault for a signature of `message`, by `deadline`, and check it.
    fn sign_now(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError> {
        let started = Instant::now();
        let input = STANDARD.encode(message);
        let version = self.signing.version;
        let result = self
            .inner
            .call_by(
                move |inner| Box::pin(sign_once(inner, input.clone(), version)),
                deadline,
            )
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
    /// [`SignerErrorKind::Unavailable`] or [`SignerErrorKind::Timeout`], with a short jittered
    /// pause between attempts, and once more after re-reading a token file when Vault refuses
    /// the token. Everything ends by the deadline `max_wait` after the start: an attempt that
    /// would start after it is not made, and the wait for one is cut at it.
    fn call<T: Send + 'static>(
        self: &Arc<Self>,
        attempt: impl Fn(Arc<Inner>) -> Call<T> + Send + Sync + 'static,
    ) -> Result<T, SignerError> {
        self.call_by(attempt, Instant::now() + self.max_wait)
    }

    /// [`Inner::call`], ending by `deadline` (at most `max_wait` from now is the caller's
    /// business): the budget of an audit transaction can end it sooner.
    fn call_by<T: Send + 'static>(
        self: &Arc<Self>,
        attempt: impl Fn(Arc<Inner>) -> Call<T> + Send + Sync + 'static,
        deadline: Instant,
    ) -> Result<T, SignerError> {
        let attempt = Arc::new(attempt);
        let started = Instant::now();
        let mut reread = matches!(self.source, TokenSource::File(_));
        let mut tries = 0;
        loop {
            tries += 1;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(error(
                    SignerErrorKind::Timeout,
                    format!(
                        "no answer within {} ms in all (the bound of timeout_ms and \
                         max_attempts, or what was left of the audit transaction's signing \
                         budget)",
                        deadline.saturating_duration_since(started).as_millis()
                    ),
                ));
            }
            let (inner, attempt_now) = (Arc::clone(self), Arc::clone(&attempt));
            // The client's own timeout ends each request; this is the backstop.
            let wait = left.min(self.timeout + Duration::from_millis(50));
            let result = self
                .runner
                .run(async move { attempt_now(inner).await }, wait)
                .unwrap_or_else(|| {
                    Err(error(
                        SignerErrorKind::Timeout,
                        format!("no answer within {} ms", wait.as_millis()),
                    ))
                });
            match result {
                Err(e)
                    if matches!(
                        e.kind,
                        SignerErrorKind::Unavailable | SignerErrorKind::Timeout
                    ) && tries < self.max_attempts =>
                {
                    let pause =
                        backoff(tries).min(deadline.saturating_duration_since(Instant::now()));
                    std::thread::sleep(pause);
                    continue;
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

/// The pause after the `tries`-th failed attempt: from a quarter of [`BACKOFF_MAX_MS`] doubling
/// with each try, at most [`BACKOFF_MAX_MS`], and a random part of it, so replicas that saw the
/// same failure do not retry in step.
fn backoff(tries: u32) -> Duration {
    use ring::rand::SecureRandom as _;
    let ceiling = (BACKOFF_MAX_MS / 4)
        .saturating_mul(1u64 << tries.saturating_sub(1).min(4))
        .min(BACKOFF_MAX_MS);
    let mut byte = [0u8; 1];
    let random = ring::rand::SystemRandom::new()
        .fill(&mut byte)
        .map_or(255, |()| u64::from(byte[0]));
    // Half the ceiling, plus up to half again at random.
    Duration::from_millis(ceiling / 2 + ceiling * random / 255 / 2)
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
    if status.is_redirection() {
        // A standby node answers so, naming the active one. Redirects are not followed: the
        // token would go wherever `Location` says.
        let target = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|l| reqwest::Url::parse(l).ok())
            .map(|u| {
                let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!(" to {}://{}{port}", u.scheme(), u.host_str().unwrap_or("?"))
            })
            .unwrap_or_default();
        return Err(error(
            SignerErrorKind::Unavailable,
            format!(
                "HTTP {}: Vault redirected{target}, as a standby node does; redirects are not \
                 followed, so set address to the active node or to a load balancer that sends \
                 requests to it",
                status.as_u16()
            ),
        ));
    }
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
    let (kind, hint) = match status.as_u16() {
        200 => (None, ""),
        // Vault answers 403 also for a path the token's policy does not cover, which includes
        // a mount or key that does not exist.
        401 | 403 => (
            Some(SignerErrorKind::Denied),
            " (check the token, its policy, the mount and the key name: Vault answers 403 for \
             any path the policy does not cover)",
        ),
        404 => (
            Some(SignerErrorKind::BadResponse),
            " (no such mount or key: check mount and key)",
        ),
        400 => (
            Some(SignerErrorKind::BadResponse),
            " (Vault refused the request; a key_version below the key's \
             min_encryption_version is one cause)",
        ),
        429 | 500..=599 => (Some(SignerErrorKind::Unavailable), ""),
        _ => (Some(SignerErrorKind::BadResponse), ""),
    };
    if let Some(kind) = kind {
        // Vault's `errors` are fixed words of its own ("permission denied"); they hold no token.
        // Still text from the network: cut and cleaned before it reaches a log line, an answer
        // or an audit record ([`vault_errors`]).
        let errors = serde_json::from_slice::<Value>(&body)
            .ok()
            .map(|v| vault_errors(&v))
            .unwrap_or_default();
        return Err(error(
            kind,
            format!("HTTP {}: {errors}{hint}", status.as_u16()),
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|_| error(SignerErrorKind::BadResponse, "the answer is not JSON"))
}

/// Most characters of one of Vault's `errors` strings that a message keeps.
const MAX_ERROR_CHARS: usize = 200;

/// Most characters of all of Vault's `errors` strings together that a message keeps.
const MAX_ERRORS_CHARS: usize = 512;

/// The `errors` strings of a Vault answer, joined with `; `: control characters (a newline,
/// an escape sequence) each become a space, each string is cut at [`MAX_ERROR_CHARS`] and
/// the whole at [`MAX_ERRORS_CHARS`], with `...` where something was cut.
fn vault_errors(doc: &Value) -> String {
    let Some(list) = doc.get("errors").and_then(Value::as_array) else {
        return String::new();
    };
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
    let joined = list
        .iter()
        .filter_map(Value::as_str)
        .map(clean)
        .collect::<Vec<_>>()
        .join("; ");
    if joined.chars().count() <= MAX_ERRORS_CHARS {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_ERRORS_CHARS).collect();
    cut.push_str("...");
    cut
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
    match data.get("derived").and_then(Value::as_bool) {
        Some(false) => {}
        Some(true) => {
            return Err(bad(
                "the key is derived (it signs under a context); create it with derived=false",
            ))
        }
        None => return Err(bad("the answer does not say whether the key is `derived`")),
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
        if attenuo_token::is_weak_ed25519_key(&public_key) {
            return Err(bad(&format!(
                "version {version} has a public key that is a point of small order or not \
                 canonically encoded: no private key stands behind it, and some signatures \
                 verify under it for any message"
            )));
        }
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
        c.key_version = VaultKeyVersion::Number(0);
        assert!(check_err(&c).contains("key_version"));
        let mut c = section();
        c.timeout_ms = 0;
        assert!(check_err(&c).contains("timeout_ms"));
        for (bad, want) in [
            (vec!["short".to_owned()], "is not a kid"),
            (vec!["a".repeat(21) + "="], "is not a kid"),
            (vec!["a".repeat(22), "a".repeat(22)], "twice"),
        ] {
            let mut c = section();
            c.expected_kids = bad;
            assert!(check_err(&c).contains(want), "{}", check_err(&c));
        }
        let mut c = section();
        c.expected_kids = (0..65).map(|i| format!("{i:022}")).collect();
        assert!(check_err(&c).contains("more than 64"));
        let mut c = section();
        c.max_attempts = 6;
        assert!(check_err(&c).contains("max_attempts"));
        let mut c = section();
        c.namespace = Some("team a".into());
        assert!(check_err(&c).contains("namespace"));
    }

    /// L-1: one probe at a time. While the probe runs every other signature fails at once,
    /// even past the window's time and even when a signature that was already in flight ends
    /// meanwhile (only the probe's guard clears `probing`); the guard clears it also when the
    /// probe unwinds.
    #[test]
    fn only_one_probe_runs_and_only_its_own_end_lets_the_next_through() {
        let t0 = Instant::now();
        let ff = Mutex::new(FailFast::default());
        let admit = |at: Duration| ff.lock().unwrap().admit(t0 + at);
        let settle = |ok: bool, at: Duration| ff.lock().unwrap().settle(ok, t0 + at);
        // Closed: everyone asks. A failure opens the window.
        assert_eq!(admit(Duration::ZERO), Gate::Ask);
        assert!(!settle(false, Duration::ZERO));
        assert_eq!(admit(Duration::from_millis(10)), Gate::Refuse);
        // The time is up: one probe, and nobody else while it runs.
        let late = FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(late), Gate::Probe);
        let probe = ProbeGuard(&ff);
        assert_eq!(admit(late), Gate::Refuse);
        // A signature asked before the window opened fails now: the window opens again; and
        // once its time is up too, the probe still runs, so still nobody else.
        assert!(settle(false, late));
        let later = late + FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(later), Gate::Refuse);
        // The probe ends: the next one is let through.
        assert!(settle(false, later));
        drop(probe);
        let last = later + FAIL_FAST + Duration::from_millis(1);
        assert_eq!(admit(last), Gate::Probe);
        // A probe that panics still clears `probing`.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = ProbeGuard(&ff);
            panic!("probe");
        }));
        assert!(unwound.is_err());
        assert!(!ff.lock().unwrap().probing);
        // A success closes the window for everyone.
        assert!(settle(true, last));
        assert_eq!(admit(last), Gate::Ask);
    }

    /// L-4: Vault's `errors` reach a log line, an answer and an audit record only cut and
    /// without control characters.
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
    }

    /// L-6: plain `http://` only to a loopback address written as one; a name, `localhost`
    /// included, is refused.
    #[test]
    fn cleartext_is_taken_only_to_a_literal_loopback_address() {
        for yes in [
            "http://127.0.0.1:8200",
            "http://127.9.9.9",
            "http://[::1]:8200",
        ] {
            assert!(host_is_loopback_address(&yes.parse().unwrap()), "{yes}");
        }
        for no in [
            "http://localhost:8200",
            "http://LOCALHOST",
            "http://localhost.",
            "http://127.0.0.1.example",
            "http://10.0.0.1",
            "http://[::2]",
        ] {
            assert!(!host_is_loopback_address(&no.parse().unwrap()), "{no}");
        }
        let mut c = section();
        c.address = "http://localhost:8200".into();
        let err = format!("{:#}", check(&c).unwrap_err());
        assert!(err.contains("not a loopback address"), "{err}");
        c.address = "http://127.0.0.1:8200".into();
        check(&c).unwrap();
    }

    /// One signature waits at most 2.5 s in all, the audit log's signing budget, and half the
    /// 5 s SQLite busy timeout: a prune asks two signatures while appends wait for it.
    #[test]
    fn the_longest_wait_is_bounded_below_the_busy_timeout() {
        let c = section();
        // The defaults: 2 x 1000 ms and one pause of at most 100 ms.
        assert_eq!(max_wait(&c), Duration::from_millis(2100));
        check(&c).unwrap();
        let mut c = section();
        (c.timeout_ms, c.max_attempts) = (600, 4);
        assert_eq!(max_wait(&c), Duration::from_millis(2700));
        assert!(check_err(&c).contains("2700 ms"), "{}", check_err(&c));
        (c.timeout_ms, c.max_attempts) = (2500, 1);
        check(&c).unwrap();
        c.timeout_ms = 2501;
        assert!(check_err(&c).contains("more than 2500 ms"));
        // 25, 50, then 100 ms ceilings; each pause is between half the ceiling and all of it.
        for (tries, ceiling) in [(1, 25), (2, 50), (3, 100), (4, 100), (5, 100)] {
            for _ in 0..50 {
                let pause = backoff(tries);
                assert!(
                    pause <= Duration::from_millis(ceiling),
                    "{tries}: {pause:?}"
                );
                assert!(
                    pause >= Duration::from_millis(ceiling / 2),
                    "{tries}: {pause:?}"
                );
            }
        }
    }

    fn versions(keys: &[[u8; 32]]) -> Versions {
        Versions {
            latest: keys.len() as u64,
            versions: keys
                .iter()
                .enumerate()
                .map(|(i, k)| KeyVersion {
                    version: i as u64 + 1,
                    public_key: *k,
                })
                .collect(),
        }
    }

    fn real_key() -> [u8; 32] {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        ring::signature::KeyPair::public_key(&pair)
            .as_ref()
            .try_into()
            .unwrap()
    }

    #[test]
    fn only_pinned_versions_are_trusted_and_the_signing_one_must_be() {
        let (k1, k2, k3) = (real_key(), real_key(), real_key());
        let kid = attenuo_token::Issuer::public_key_id;
        let mut c = section();
        // Nothing pinned: refused, and the message lists the kids to check.
        let err = format!(
            "{:#}",
            pinned_versions(&c, "t/k", versions(&[k1, k2])).unwrap_err()
        );
        assert!(err.contains("expected_kids is empty"), "{err}");
        assert!(err.contains(&kid(k1)) && err.contains(&kid(k2)), "{err}");
        // The latest is version 2, which is not pinned: refused.
        c.expected_kids = vec![kid(k1)];
        let err = format!(
            "{:#}",
            pinned_versions(&c, "t/k", versions(&[k1, k2])).unwrap_err()
        );
        assert!(err.contains("not trusted to sign"), "{err}");
        assert!(err.contains(&kid(k2)), "{err}");
        // Version 1 pinned: it signs, version 2 is left out.
        c.key_version = VaultKeyVersion::Number(1);
        let (signing, others) = pinned_versions(&c, "t/k", versions(&[k1, k2, k3])).unwrap();
        assert_eq!(signing.public_key, k1);
        assert!(others.is_empty());
        // Version 3 pinned too: trusted, not signing.
        c.expected_kids.push(kid(k3));
        let (signing, others) = pinned_versions(&c, "t/k", versions(&[k1, k2, k3])).unwrap();
        assert_eq!(signing.version, 1);
        assert_eq!(others.iter().map(|v| v.version).collect::<Vec<_>>(), [3]);
        // A pinned version Vault no longer lists: refused, with the reason it may have gone.
        c.key_version = VaultKeyVersion::Number(4);
        let err = format!(
            "{:#}",
            pinned_versions(&c, "t/k", versions(&[k1, k2, k3])).unwrap_err()
        );
        assert!(
            err.contains("no version 4") && err.contains("min_decryption_version"),
            "{err}"
        );
        // A pinned kid Vault does not list is only a warning.
        c.key_version = VaultKeyVersion::Latest;
        c.expected_kids = vec![kid(k1), kid(k2)];
        let (signing, _) = pinned_versions(&c, "t/k", versions(&[k1])).unwrap();
        assert_eq!(signing.version, 1);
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
        let mut identity = [0u8; 32];
        identity[0] = 1;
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
                json!({"data": {"type": "ed25519", "latest_version": 1, "keys": {"1": {"public_key": pk}}}}),
                "`derived`",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": false, "keys": {}}}),
                "latest_version",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": false, "latest_version": 1, "keys": {}}}),
                "no version",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": false, "latest_version": 1, "keys": {"1": 1700000000}}}),
                "public_key",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": false, "latest_version": 1, "keys": {"1": {"public_key": STANDARD.encode([1u8; 31])}}}}),
                "32 bytes",
            ),
            (
                json!({"data": {"type": "ed25519", "derived": false, "latest_version": 1, "keys": {"x": {"public_key": pk}}}}),
                "not a number",
            ),
            // The identity point: `R` = identity, `s` = 0 would verify for any message.
            (
                json!({"data": {"type": "ed25519", "derived": false, "latest_version": 2, "keys": {"1": {"public_key": pk}, "2": {"public_key": STANDARD.encode(identity)}}}}),
                "small order",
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
