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
//! The thread the calls run on, the bound on one signature with its retries, the fail-fast
//! window and the check against the pins are the part every key service shares
//! ([`super::core`]). Vault being down, slow or refusing is an error, never an unsigned token.
//!
//! The HTTP client is the one the Vault key wrapper uses too
//! ([`attenuo_kms::vault::VaultClient`]): it never prints the token (no message, log line or
//! `Debug` holds it, and the header is marked sensitive), follows a redirect, or sends the
//! token over plain `http://` off loopback.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use attenuo_kms::vault::{
    check_address, check_key, check_mount, check_namespace, check_token, Answer, ClientError,
    ClientErrorKind, TokenInUse, TokenReader, TokenRefresh, VaultClient, VaultClientConfig,
    MAX_TOKEN_BYTES,
};
use attenuo_token::{SignerError, SignerErrorKind};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use zeroize::Zeroizing;

use super::core::{self, Backend, Link, Signer, Words, BACKOFF_MAX_MS, LOG_TARGET, MAX_WAIT_MS};
use super::limiter::{Limiter, MIN_RATE};
use super::pins::{self, pin, Listing, PinRefusal, Pinned, Wanted};
use crate::config::{VaultKeyVersion, VaultSignerSection};
use crate::metrics::Metrics;
use crate::tenancy::key_reload::KEY_READ_DEADLINE;

/// [`attenuo_token::ExternalSigner::backend`] of this signer.
const BACKEND: &str = "vault";

/// Most `max_attempts`.
const MAX_ATTEMPTS: u32 = 5;
/// Most `expected_kids`.
const MAX_EXPECTED_KIDS: usize = 64;
/// The config section, for messages.
const SECTION: &str = "[issuer.vault]";
/// What crosses the connection to Vault beside the token, for messages.
const CARRIES: &str = "every signature";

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
/// (not quoted); `timeout_ms` 0; `max_attempts` outside 1 to 5; a longest wait
/// ([`max_wait`]) above [`MAX_WAIT_MS`]; a `max_signatures_per_second` below [`MIN_RATE`]; and
/// what [`crate::config::TokenSigningKeys::check`] refuses, `token_signing = "delegated"` for
/// now among it.
pub(crate) fn check(c: &VaultSignerSection) -> anyhow::Result<()> {
    let at = SECTION;
    check_address(at, CARRIES, &c.address)?;
    check_mount(at, &c.mount)?;
    check_key(at, &c.key)?;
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
        check_namespace(at, ns)?;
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
    if let Some(rate) = c.max_signatures_per_second.filter(|r| *r < MIN_RATE) {
        anyhow::bail!(
            "{at} max_signatures_per_second is {rate}; it must be at least {MIN_RATE}, or be \
             left out for no limit. Two a second are kept for the audit log, and a start alone \
             signs three messages at once"
        );
    }
    c.token_signing_keys().check(at)?;
    Ok(())
}

/// The longest one signature of `c` waits: every attempt's `timeout_ms` and the longest pause
/// between attempts.
pub(crate) fn max_wait(c: &VaultSignerSection) -> Duration {
    core::max_wait(c.timeout_ms, c.max_attempts)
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
    let at = SECTION;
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
    Ok((source, check_token(at, &raw)?))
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

/// The issuer's key at Vault: the connection and the key's name.
pub(crate) struct Vault {
    client: VaultClient,
    key: String,
    /// The last refusal of the token, for [`Backend::refresh_credential`], which is told
    /// neither the token nor the time that is left.
    refused: Mutex<Option<Refused>>,
}

/// A request that Vault refused.
#[derive(Clone)]
struct Refused {
    /// The token it was made with.
    token: TokenInUse,
    /// How long the signature may wait for the token file: until the core would have stopped
    /// waiting for the request, which is within the signature's deadline.
    by: Instant,
}

/// One version of a Transit key: its number (Vault's `key_version`) and raw public key.
type KeyVersion = pins::KeyVersion<u64>;

/// The versions of the key Vault lists, and its latest.
type Versions = Listing<u64>;

/// An Ed25519 Transit key of Vault as an [`attenuo_token::ExternalSigner`].
pub(crate) type VaultSigner = Signer<Vault>;

impl Backend for Vault {
    const NAME: &'static str = BACKEND;
    const WORDS: Words<u64> = Words {
        thread: "attenuo-vault-signer",
        no_runtime: "[issuer.vault]: starting the signer's runtime",
        no_thread: "[issuer.vault]: starting the signer's thread",
        failing_fast: |window| {
            format!(
                "a signature failed less than {} s ago, so this one fails at once without \
                 asking Vault; one request is let through after that to see whether Vault \
                 answers again",
                window.as_secs()
            )
        },
        bad_signature: |label, version| {
            format!(
                "Vault answered for {} version {version} with a signature that does \
                 not verify under that version's public key",
                label
            )
        },
        window_opened: "[issuer.vault]: a signature failed; failing fast, then one probe",
        window_closed: "[issuer.vault]: Vault signs again; no longer failing fast",
    };
    /// As RFC 8032 says; the self-test holds Vault to it at every start and keys reload.
    const DETERMINISTIC: bool = true;
    type Version = u64;

    /// `GET /v1/<mount>/keys/<key>`: every version Vault lists, whatever is wanted.
    async fn read_listing(
        &self,
        _wanted: &Wanted<u64>,
        by: Instant,
    ) -> Result<Versions, SignerError> {
        let token = self.client.token();
        let answer = self.client.get(&format!("keys/{}", self.key)).await;
        self.note_refusal(&answer, token, by);
        parse_key(&answer.and_then(|a| a.json()).map_err(signer_error)?)
    }

    /// `POST /v1/<mount>/sign/<key>` with `{"input": <base64>, "key_version": n}`. The client's
    /// timeout ends the request.
    async fn sign_once(
        &self,
        version: &u64,
        message: &[u8],
        by: Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let input = STANDARD.encode(message);
        let body = serde_json::json!({ "input": input, "key_version": version }).to_string();
        let token = self.client.token();
        let answer = self
            .client
            .post(
                &format!("sign/{}", self.key),
                Zeroizing::new(body.into_bytes()),
            )
            .await;
        self.note_refusal(&answer, token, by);
        parse_signature(
            &answer.and_then(|a| a.json()).map_err(signer_error)?,
            *version,
        )
    }

    fn refresh_credential(&self) -> bool {
        self.reread_token()
    }

    /// None that Transit is known to have, and tokens of any size are signed with it today.
    fn max_message(&self) -> Option<usize> {
        None
    }
}

impl std::fmt::Debug for VaultSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSigner")
            .field("key", &self.label())
            .field("version", &self.signing_version().version)
            .finish_non_exhaustive()
    }
}

/// Build the signer of `c`: check it, read the token (`env` gives the environment), build the
/// HTTP client (with `ca_pem_path` as its only roots when set), and read the key's versions
/// from Vault. Nothing is signed yet; [`attenuo_token::Issuer::self_test`] does that, and
/// [`Signer::connected`] says that it did.
///
/// Every request for a signature takes a slot of `limiter`, the one of the server's connection
/// to Vault, as a share of `tenant` (`default`, `platform` or a tenant's name). The limiter's
/// rate is the one in force for the server, whatever `c` sets. Until [`Signer::connected`] the
/// signer waits for its slots as long as the read of a tenant's key may take
/// ([`KEY_READ_DEADLINE`], from the beginning of this call): a reload that reads many of them
/// under a low limit then gets to as many as the time allows.
///
/// # Errors
///
/// As [`check`]; a token that is unset, unreadable, open to others or not a token; a CA file
/// that cannot be read or used; and every failure of reading the key: Vault cannot be reached,
/// refuses the token, has no such key, or the key is not a non-derived `ed25519` key holding
/// the version asked for. The messages never hold the token or the value of `token_env`.
pub(crate) fn connect(
    c: &VaultSignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    env: &dyn Fn(&str) -> Option<OsString>,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<VaultSigner> {
    check(c)?;
    let share = limiter.share(tenant).connecting(KEY_READ_DEADLINE);
    let (source, token) = read_token(c, env)?;
    let roots = match &c.ca_pem_path {
        Some(path) => Some(
            crate::idp::jwks::read_ca_pem(path)
                .map_err(|e| anyhow::anyhow!("{SECTION} ca_pem_path {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let client = VaultClient::new(VaultClientConfig {
        section: SECTION,
        carries: CARRIES,
        address: &c.address,
        mount: &c.mount,
        namespace: c.namespace.as_deref(),
        timeout: Duration::from_millis(c.timeout_ms),
        roots,
        token,
        read_again: match source {
            TokenSource::Env => None,
            TokenSource::File(path) => {
                Some(
                    Box::new(move || read_token_file(&path).map_err(|e| format!("{e:#}")))
                        as TokenReader,
                )
            }
        },
    })?;
    let vault = Vault {
        client,
        key: c.key.clone(),
        refused: Mutex::new(None),
    };
    let link = Link::start(vault, c.timeout_ms, c.max_attempts, metrics)?;
    let label = format!("{}/{}", c.mount, c.key);
    let versions = link
        .read_listing(wanted(c))
        .map_err(|e| anyhow::anyhow!("[issuer.vault] reading the key {label}: {e}"))?;
    let keys = pinned_versions(c, &label, versions)?;
    Ok(Signer::new(link, keys, label, Some(share)))
}

/// The version `key_version` asks for.
fn wanted(c: &VaultSignerSection) -> Wanted<u64> {
    match c.key_version {
        VaultKeyVersion::Number(n) => Wanted::Named(vec![n]),
        VaultKeyVersion::Latest => Wanted::Latest,
    }
}

/// `version 1 kid `...`, version 2 kid `...``, for messages.
fn listing(versions: &[KeyVersion]) -> String {
    versions
        .iter()
        .map(|v| format!("version {} kid `{}`", v.version, pins::kid(v)))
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
) -> anyhow::Result<Pinned<u64>> {
    let at = "[issuer.vault]";
    let listed = listing(&versions.versions);
    let want = match c.key_version {
        VaultKeyVersion::Number(n) => n,
        VaultKeyVersion::Latest => versions.latest,
    };
    let keys = pin(&wanted(c), &c.expected_kids, &versions).map_err(|refusal| match refusal {
        PinRefusal::NoExpectedKids => anyhow::anyhow!(
            "{at} expected_kids is empty. Vault answered for {label} with {listed}. Check \
             these kids against the key in Vault from a session you trust (the deploying \
             guide shows how), then list in expected_kids the kids of the versions to trust"
        ),
        PinRefusal::NotListed => anyhow::anyhow!(
            "{at} the key {label} has no version {want} that Vault lists (it lists {listed}). \
             A version can leave the listing when it is trimmed, or when the key's \
             min_decryption_version is raised above it; set key_version to a version Vault \
             lists"
        ),
        PinRefusal::NotExpected(signing_kid) => anyhow::anyhow!(
            "{at} the signing version {want} of {label} has kid `{signing_kid}`, which \
             expected_kids does not list, so it is not trusted to sign. If this version is \
             yours (check it in Vault from a session you trust), add `{signing_kid}` to \
             expected_kids. Vault lists {listed}"
        ),
    })?;
    if !keys.ignored().is_empty() {
        tracing::warn!(
            target: LOG_TARGET,
            key = %label,
            ignored = %listing(keys.ignored()),
            "[issuer.vault]: Vault lists versions whose kid expected_kids does not list; \
             they are not trusted and not in the JWKS"
        );
    }
    if !keys.missing().is_empty() {
        tracing::warn!(
            target: LOG_TARGET,
            key = %label,
            missing = ?keys.missing(),
            "[issuer.vault]: expected_kids lists kids that no version Vault lists has \
             (trimmed, or below min_decryption_version); they are not in the JWKS, and tokens \
             and audit checkpoints they signed no longer verify"
        );
    }
    Ok(keys)
}

fn error(kind: SignerErrorKind, detail: impl Into<String>) -> SignerError {
    SignerError::new(BACKEND, kind, detail)
}

impl Vault {
    fn refused(&self) -> std::sync::MutexGuard<'_, Option<Refused>> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `token` and `by`, with which a request began, if `answer` to it is a refusal.
    fn note_refusal(
        &self,
        answer: &Result<Answer, ClientError>,
        token: TokenInUse,
        mut by: Instant,
    ) {
        if matches!(answer, Err(e) if e.kind() == ClientErrorKind::Denied) {
            let mut refused = self.refused();
            // Two signatures refused at once share this place, so the earlier time is kept:
            // neither waits past its own.
            if let Some(other) = refused.as_ref().filter(|r| Instant::now() < r.by) {
                by = by.min(other.by);
            }
            *refused = Some(Refused { token, by });
        }
    }

    /// Read the token file again, unless the refused token was replaced since; `true` when
    /// another token than the refused one is in use now. A file that cannot be read to its end
    /// (a mount that hangs) does not hold the signature past its bound.
    fn reread_token(&self) -> bool {
        // There is one: the core calls this for a refusal only.
        let Some(Refused { token, by }) = self.refused().clone() else {
            return false;
        };
        match self.client.refresh_token(&token, by) {
            TokenRefresh::New => {
                tracing::info!(
                    target: LOG_TARGET,
                    "[issuer.vault]: read a new Vault token from token_path"
                );
                true
            }
            TokenRefresh::Replaced => true,
            TokenRefresh::Failed(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    error = %error,
                    "[issuer.vault]: re-reading the token"
                );
                false
            }
            TokenRefresh::StillReading => {
                tracing::warn!(
                    target: LOG_TARGET,
                    error = "token_path has not been read within the signature's time",
                    "[issuer.vault]: re-reading the token"
                );
                false
            }
            _ => false,
        }
    }
}

/// The signer's error for a failed request, with what to check for the statuses that have one
/// usual cause.
fn signer_error(e: ClientError) -> SignerError {
    let kind = match e.kind() {
        ClientErrorKind::Timeout => SignerErrorKind::Timeout,
        ClientErrorKind::Unavailable => SignerErrorKind::Unavailable,
        ClientErrorKind::RateLimited => SignerErrorKind::Throttled,
        ClientErrorKind::Denied => SignerErrorKind::Denied,
        _ => SignerErrorKind::BadResponse,
    };
    let hint = match e.status() {
        // Vault answers 403 also for a path the token's policy does not cover, which includes
        // a mount or key that does not exist.
        Some(401 | 403) => {
            " (check the token, its policy, the mount and the key name: Vault answers 403 for \
             any path the policy does not cover)"
        }
        Some(404) => " (no such mount or key: check mount and key)",
        Some(400) => {
            " (Vault refused the request; a key_version below the key's \
             min_encryption_version is one cause)"
        }
        Some(429) => " (Vault limits the rate of requests: see its rate limit quotas)",
        _ => "",
    };
    error(kind, format!("{}{hint}", e.detail()))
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

/// The signature of `vault:v<n>:<base64>`.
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
    use super::super::core::backoff;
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
        // The limit leaves tokens something beside the audit log's part.
        for rate in [0, 1, MIN_RATE - 1] {
            c = section();
            c.max_signatures_per_second = Some(rate);
            assert!(check_err(&c).contains("at least 5"), "{}", check_err(&c));
        }
        c.max_signatures_per_second = Some(MIN_RATE);
        check(&c).unwrap();
        // Vault signs every token: delegated signing comes with other key services.
        c.token_signing = Some(crate::config::TokenSigning::Direct);
        check(&c).unwrap();
        c.token_signing = Some(crate::config::TokenSigning::Delegated);
        let e = check_err(&c);
        assert!(e.starts_with("[issuer.vault] token_signing"), "{e}");
        assert!(e.contains("PR 6") && e.contains("PR 8"), "{e}");
    }

    /// L-6: plain `http://` only to a loopback address written as one; a name, `localhost`
    /// included, is refused.
    #[test]
    fn cleartext_is_taken_only_to_a_literal_loopback_address() {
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
        let keys = pinned_versions(&c, "t/k", versions(&[k1, k2, k3])).unwrap();
        assert_eq!(keys.signing().public_key, k1);
        assert!(keys.others().is_empty());
        // Version 3 pinned too: trusted, not signing.
        c.expected_kids.push(kid(k3));
        let keys = pinned_versions(&c, "t/k", versions(&[k1, k2, k3])).unwrap();
        assert_eq!(keys.signing().version, 1);
        assert_eq!(
            keys.others().iter().map(|v| v.version).collect::<Vec<_>>(),
            [3]
        );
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
        let keys = pinned_versions(&c, "t/k", versions(&[k1])).unwrap();
        assert_eq!(keys.signing().version, 1);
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

    /// A Transit mount that signs for one token, on threads of its own.
    struct Transit {
        address: String,
        pair: ring::signature::Ed25519KeyPair,
        token: Mutex<String>,
        /// The requests refused so far; an answer to one waits until there are `hold` of them.
        refused: (Mutex<usize>, std::sync::Condvar),
        hold: usize,
    }

    impl Transit {
        fn start(token: &str, hold: usize) -> Arc<Self> {
            let doc =
                ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                    .unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let transit = Arc::new(Self {
                address: format!("http://{}", listener.local_addr().unwrap()),
                pair: ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
                token: Mutex::new(token.to_owned()),
                refused: Default::default(),
                hold,
            });
            let serving = Arc::clone(&transit);
            // It ends with the test's process.
            std::thread::spawn(move || {
                for io in listener.incoming().flatten() {
                    let transit = Arc::clone(&serving);
                    std::thread::spawn(move || transit.answer(io));
                }
            });
            transit
        }

        fn answer(&self, io: std::net::TcpStream) {
            use std::io::{BufRead as _, Read as _, Write as _};
            let mut io = std::io::BufReader::new(io);
            let (mut token, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                io.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(": ") {
                    match name.to_ascii_lowercase().as_str() {
                        "x-vault-token" => value.clone_into(&mut token),
                        "content-length" => length = value.parse().unwrap(),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0; length];
            io.read_exact(&mut body).unwrap();
            let known = *self.token.lock().unwrap() == token;
            let (status, answer) = if known {
                let v: Value = serde_json::from_slice(&body).unwrap();
                let message = STANDARD.decode(v["input"].as_str().unwrap()).unwrap();
                let sig = STANDARD.encode(self.pair.sign(&message));
                let sig = format!("vault:v1:{sig}");
                (200, json!({"data": {"signature": sig}}))
            } else {
                let mut refused = self.refused.0.lock().unwrap();
                *refused += 1;
                self.refused.1.notify_all();
                drop(self.refused.1.wait_while(refused, |n| *n < self.hold));
                (403, json!({"errors": ["permission denied"]}))
            };
            let answer = answer.to_string();
            let length = answer.len();
            let _ = write!(
                io.get_mut(),
                "HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{answer}"
            );
        }

        /// This mount as a signer with `token` knows it, which reads the token again with
        /// `read_again`.
        fn vault(&self, token: &str, timeout_ms: u64, read_again: Option<TokenReader>) -> Vault {
            let client = VaultClient::new(VaultClientConfig {
                section: SECTION,
                carries: CARRIES,
                address: &self.address,
                mount: "transit",
                namespace: None,
                timeout: Duration::from_millis(timeout_ms),
                roots: None,
                token: Zeroizing::new(token.to_owned()),
                read_again,
            });
            Vault {
                client: client.unwrap(),
                key: "issuer".into(),
                refused: Mutex::new(None),
            }
        }

        fn link(&self, token: &str, timeout_ms: u64, read_again: TokenReader) -> Arc<Link<Vault>> {
            let vault = self.vault(token, timeout_ms, Some(read_again));
            Link::start(vault, timeout_ms, 1, None).unwrap()
        }

        /// A signer on `link`, with no failure behind it that it would fail fast for.
        fn signer(&self, link: &Arc<Link<Vault>>) -> VaultSigner {
            let public_key = ring::signature::KeyPair::public_key(&self.pair)
                .as_ref()
                .try_into()
                .unwrap();
            let signing = KeyVersion {
                version: 1,
                public_key,
            };
            let kids = [pins::kid(&signing)];
            let listed = Listing {
                latest: 1,
                versions: vec![signing],
            };
            let keys = pin(&Wanted::Latest, &kids, &listed).unwrap_or_else(|_| panic!("pinned"));
            Signer::new(Arc::clone(link), keys, "transit/issuer".into(), None)
        }
    }

    /// Two signatures refused with the old token at a rotation: the file is read once, and both
    /// are made with the new token.
    #[test]
    fn two_signatures_refused_at_a_rotation_both_succeed() {
        use attenuo_token::ExternalSigner as _;
        let (old, new) = ("a".repeat(24), "b".repeat(24));
        let transit = Transit::start(&new, 2);
        let reads = Arc::new(Mutex::new(0));
        let (begun, file) = (Arc::clone(&reads), new.clone());
        let read_again = Box::new(move || {
            *begun.lock().unwrap() += 1;
            Ok(Zeroizing::new(file.clone()))
        });
        let signer = transit.signer(&transit.link(&old, MAX_WAIT_MS, read_again));
        std::thread::scope(|s| {
            for signature in [0, 1].map(|_| s.spawn(|| signer.sign(b"message"))) {
                signature.join().unwrap().unwrap();
            }
        });
        assert_eq!(*transit.refused.0.lock().unwrap(), 2);
        assert_eq!(*reads.lock().unwrap(), 1);
    }

    /// A token file that hangs: every signature ends in its own time, as refused, and one read
    /// is begun for all of them. Once the file answers, its token is used.
    #[test]
    fn a_token_file_that_hangs_holds_no_signature_past_its_bound() {
        // A signature whose time was over before Vault refused it says nothing here; on a busy
        // machine that can be, so it gets more.
        let mut timeout_ms = 300;
        while !refused_while_the_file_hangs(timeout_ms) {
            timeout_ms *= 2;
            assert!(timeout_ms < MAX_WAIT_MS, "no signature was refused in time");
        }
    }

    fn refused_while_the_file_hangs(timeout_ms: u64) -> bool {
        use attenuo_token::ExternalSigner as _;
        use std::sync::mpsc::channel;
        let (old, new) = ("a".repeat(24), "b".repeat(24));
        let transit = Transit::start(&new, 1);
        let ((tell, told), (begin, begun)) = (channel::<String>(), channel::<()>());
        let source = Mutex::new((told, begin));
        let read_again = Box::new(move || {
            let (told, begin) = &*source.lock().unwrap();
            let _ = begin.send(());
            told.recv().map(Zeroizing::new).map_err(|e| e.to_string())
        });
        let link = transit.link(&old, timeout_ms, read_again);
        for _ in 0..2 {
            let signer = transit.signer(&link);
            let (done, ended) = channel();
            std::thread::spawn(move || done.send(signer.sign(b"message")));
            // The file is not read before `tell` is used below.
            let refused = ended
                .recv_timeout(Duration::from_secs(60))
                .expect("a signature is held up by the file")
                .unwrap_err();
            if refused.kind == SignerErrorKind::Timeout {
                return false;
            }
            assert_eq!(refused.kind, SignerErrorKind::Denied);
        }
        assert_eq!(begun.try_iter().count(), 1, "one read for both");
        tell.send(new).unwrap();
        let give_up = Instant::now() + Duration::from_secs(20);
        while transit.signer(&link).sign(b"message").is_err() {
            assert!(Instant::now() < give_up, "the new token is not used");
        }
        true
    }

    /// The time a refused signature waits for the token file is within its own bound, also when
    /// another one that has more time is refused right after it.
    #[test]
    fn a_refusal_keeps_the_earlier_time() {
        let vault = Transit::start("one", 1).vault("another", MAX_WAIT_MS, None);
        let refusal = || {
            let body = Zeroizing::new(br#"{"input": ""}"#.to_vec());
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(vault.client.post("sign/issuer", body))
        };
        let now = Instant::now();
        let [past, soon, late] = [0, 60, 120].map(|s| now + Duration::from_secs(s));
        for (by, want) in [(past, past), (late, late), (soon, soon), (late, soon)] {
            vault.note_refusal(&refusal(), vault.client.token(), by);
            assert_eq!(vault.refused().as_ref().unwrap().by, want);
        }
    }
}
