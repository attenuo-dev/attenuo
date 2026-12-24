//! `[issuer.gcp_kms]` (ADR-0041): the issuer's Ed25519 key held by Google Cloud KMS, so the
//! private key never exists on this host. Google signs every token and the audit log.
//!
//! [`check`] checks what the file says. [`connect`] gets an access token from the metadata
//! server ([`crate::cloud::gcp::token`]), reads the public key of each version the config names
//! (`GET /v1/<version>/publicKey`) and returns a [`GcpSigner`], which asks for each signature
//! (`POST /v1/<version>:asymmetricSign`).
//!
//! Google is not trusted to say which keys are the issuer's: every version's `kid` must be in
//! `expected_kids`, and a weak public key is refused. Its answers are held to what was asked: the
//! version's name, the algorithm (`EC_SIGN_ED25519`, which is pure Ed25519), and the CRC32C of
//! what crossed the network, in both directions. The core then checks each signature under the
//! pinned key.
//!
//! An answer whose checksum is wrong was damaged on its way, as a connection that broke: it is
//! asked for again within `max_attempts`, and never used.
//!
//! No message or log line holds an answer's body, the access token, or a name Google answered
//! with. Of an error they show the HTTP status and the status word when it is one of
//! [`STATUSES`].

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::{Issuer, IssuerConfig, SignatureClass, SignerError, SignerErrorKind};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::FutureExt as _;
use reqwest::Method;
use serde::Deserialize;

use super::core::{Backend, Link, Signer, Words, LOG_TARGET};
use super::crc32c::crc32c;
use super::limiter::Limiter;
use super::limits;
use super::pins::{self, pin, KeyVersion, Listing, PinRefusal, Pinned, Wanted};
use crate::cloud::gcp::token::{
    AccessToken, CredentialError, CredentialErrorKind, TokenProvider, TokenSettings,
};
use crate::cloud::http::{secret_header, Answer, Client, Endpoint, HttpError};
use crate::cloud::refresh::object;
use crate::config::{GcpKmsSignerSection, GcpProtectionLevel, IssuerSection, TokenSigning};
use crate::metrics::Metrics;
use crate::tenancy::key_reload::KEY_READ_DEADLINE;

/// [`attenuo_token::ExternalSigner::backend`] of this signer.
pub(crate) const BACKEND: &str = "gcp_kms";
/// The config section, for messages.
pub(crate) const SECTION: &str = "[issuer.gcp_kms]";
/// The only algorithm taken: Ed25519 over the message itself (RFC 8032, no pre-hash).
const ALGORITHM: &str = "EC_SIGN_ED25519";
/// Most `verify_versions`. Each is one request at a start and a keys reload.
const MAX_VERIFY_VERSIONS: usize = 16;
/// Largest answer read. A public key and a signature are a few hundred bytes.
const MAX_BODY: usize = 16 * 1024;
/// The bound on one request for an access token. It is not a signature's: a refresh runs in the
/// background, and a signature that waits for one ends by its own bound.
const TOKEN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long before the core stops waiting an attempt ends by itself, so that what it found out is
/// the answer.
const MARGIN: Duration = Duration::from_millis(25);
/// The DER of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410) before the 32 bytes of the key.
const SPKI_ED25519: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The status words of Google's errors (`google.rpc.Code`) that a message may show.
const STATUSES: [&str; 16] = [
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "UNAUTHENTICATED",
    "RESOURCE_EXHAUSTED",
    FAILED_PRECONDITION,
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
];
/// What Google answers for a version whose state does not allow the call.
const FAILED_PRECONDITION: &str = "FAILED_PRECONDITION";

/// With `[issuer.gcp_kms]`, no other source of the signing key may be set.
///
/// # Errors
///
/// When `private_key_pem_path` or `[issuer.vault]` is set too.
pub(crate) fn check_only_source(issuer: &IssuerSection) -> anyhow::Result<()> {
    if issuer.gcp_kms.is_none() {
        return Ok(());
    }
    if issuer.vault.is_some() {
        anyhow::bail!(
            "[issuer] has both [issuer.vault] and {SECTION}: the signing key is held by Vault or \
             by Google Cloud KMS, not by both. Remove one of them, and list the public file of \
             the key that is no longer used in previous_key_paths so that tokens it signed keep \
             verifying"
        );
    }
    if issuer.private_key_pem_path.is_some() {
        anyhow::bail!(
            "[issuer] sets both private_key_pem_path and {SECTION}: the signing key is either in \
             a file or held by Google Cloud KMS. To move from the file to Google Cloud KMS, \
             remove private_key_pem_path and list the file in previous_key_paths so that tokens \
             it signed keep verifying"
        );
    }
    Ok(())
}

/// `[issuer.gcp_kms]` is for a server with one tenant.
///
/// # Errors
///
/// When it is set and tenancy is on: the tenants' keys cannot be in Google Cloud KMS yet.
pub(crate) fn check_tenancy(issuer: &IssuerSection, tenancy: bool) -> anyhow::Result<()> {
    if tenancy && issuer.gcp_kms.is_some() {
        anyhow::bail!(
            "{SECTION} is not supported with [tenancy] enabled = true yet: there is no \
             [tenancy.gcp_kms] for the tenants' keys. Turn tenancy off, or use another source \
             for the signing key"
        );
    }
    Ok(())
}

/// The issuer whose key Google holds. It signs for `tenant`, with a share of `limiter`. Blocking.
///
/// # Errors
///
/// As [`connect`], and when the self-test fails: two signatures of one message that both verify
/// and differ are such a failure, as the secret of the DPoP nonces is made from a signature.
pub(super) fn issuer(
    config: IssuerConfig,
    c: &GcpKmsSignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<Issuer> {
    let signer = connect(c, tenant, limiter, Some(Arc::clone(metrics)))?;
    let named = |label: &str, version: &u64| format!("{label} version {version}");
    let test = super::SelfTest::Always;
    crate::state::issuer_of_signer(config, signer, SECTION, "Google Cloud KMS", &test, named)
}

/// Check `[issuer.gcp_kms]` as the file states it (nothing is read or sent).
///
/// # Errors
///
/// A `key` that is not the name of a key; `key_version` 0; a `verify_versions` that has 0, a
/// version twice, the signing one, or more than 16; `expected_kids`, `timeout_ms`,
/// `max_attempts` and `max_signatures_per_second` as [`super::limits`] says;
/// `token_signing = "delegated"`; and an `endpoint` that is neither Google's nor a loopback
/// address.
pub(crate) fn check(c: &GcpKmsSignerSection) -> anyhow::Result<()> {
    let at = SECTION;
    if c.token_signing == TokenSigning::Delegated {
        anyhow::bail!(
            "{at} token_signing = \"delegated\" is not supported yet: it comes in a later \
             version. Write token_signing = \"direct\", with which Google Cloud KMS signs every \
             token"
        );
    }
    check_key(&c.key)?;
    if c.key_version == 0 {
        anyhow::bail!("{at} key_version starts at 1");
    }
    if c.verify_versions.len() > MAX_VERIFY_VERSIONS {
        anyhow::bail!("{at} verify_versions lists more than {MAX_VERIFY_VERSIONS} versions");
    }
    for (i, version) in c.verify_versions.iter().enumerate() {
        if *version == 0 {
            anyhow::bail!("{at} verify_versions[{i}] is 0; versions start at 1");
        }
        if *version == c.key_version {
            anyhow::bail!(
                "{at} verify_versions lists {version}, which is key_version: the version that \
                 signs is trusted already"
            );
        }
        if c.verify_versions[..i].contains(version) {
            anyhow::bail!("{at} verify_versions lists {version} twice");
        }
    }
    limits::check_expected_kids(at, &c.expected_kids)?;
    limits::check_wait(at, c.timeout_ms, c.max_attempts)?;
    limits::check_rate(at, Some(c.max_signatures_per_second), "")?;
    endpoint(&c.endpoint).map(drop)
}

/// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`, each part in the
/// characters Google allows. It goes into the path of a request as it is.
fn check_key(key: &str) -> anyhow::Result<()> {
    let parts: Vec<&str> = key.split('/').collect();
    let within = |part: &str, most: usize, also: &str| {
        (1..=most).contains(&part.len())
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || also.contains(c))
    };
    // A ring's and a key's name may have capitals too.
    let named = |part: &str| within(&part.to_ascii_lowercase(), 63, "-_");
    let ok = match parts[..] {
        ["projects", project, "locations", location, "keyRings", ring, "cryptoKeys", key] => {
            // An old project's id has its domain in front: `example.com:name`.
            within(project, 100, "-.:")
                && project.starts_with(|c: char| c.is_ascii_alphanumeric())
                && within(location, 63, "-")
                && named(ring)
                && named(key)
        }
        _ => false,
    };
    if !ok {
        anyhow::bail!(
            "{SECTION} key must be projects/<project>/locations/<location>/keyRings/<ring>/\
             cryptoKeys/<key>, without a version (that is key_version)"
        );
    }
    Ok(())
}

/// The API's base URL. The access token is sent there, so it is Google's or on this host.
fn endpoint(url: &str) -> anyhow::Result<Endpoint> {
    let endpoint =
        Endpoint::parse(url, &[]).map_err(|e| anyhow::anyhow!("{SECTION} endpoint {e}"))?;
    if !endpoint.is_base() {
        anyhow::bail!("{SECTION} endpoint must have no path");
    }
    let host = endpoint.host();
    let loopback = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if !loopback && !host.ends_with(".googleapis.com") {
        anyhow::bail!(
            "{SECTION} endpoint must be an https:// URL of a host under googleapis.com (or a \
             loopback address, written as an address): the access token is sent to it"
        );
    }
    Ok(endpoint)
}

/// The issuer's key at Google: the connection and the key's name.
pub(crate) struct GcpKms {
    client: Client,
    tokens: Arc<TokenProvider>,
    key: String,
    protection_level: Option<GcpProtectionLevel>,
    /// The access token of the last refusal, for [`Backend::refresh_credential`]: `None` when it
    /// was not about the token.
    refused: Mutex<Option<Arc<AccessToken>>>,
    /// The longest message signed yet, in bytes ([`GcpKms::too_large`]).
    longest: AtomicUsize,
}

/// The versions of the key, as the config names them.
type Versions = Listing<u64>;

/// An Ed25519 key of Google Cloud KMS as an [`attenuo_token::ExternalSigner`].
pub(crate) type GcpSigner = Signer<GcpKms>;

impl std::fmt::Debug for GcpSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpSigner")
            .field("key", &self.label())
            .field("version", &self.signing_version().version)
            .finish_non_exhaustive()
    }
}

impl Backend for GcpKms {
    const NAME: &'static str = BACKEND;
    const WORDS: Words<u64> = Words {
        thread: "attenuo-gcp-signer",
        no_runtime: "[issuer.gcp_kms]: starting the signer's runtime",
        no_thread: "[issuer.gcp_kms]: starting the signer's thread",
        failing_fast: |window| {
            format!(
                "a signature failed less than {} s ago, so this one fails at once without \
                 asking Google Cloud KMS; one request is let through after that to see whether \
                 it answers again",
                window.as_secs()
            )
        },
        bad_signature: |label, version| {
            format!(
                "Google Cloud KMS answered for {label} version {version} with a signature that \
                 does not verify under that version's public key"
            )
        },
        window_opened: "[issuer.gcp_kms]: a signature failed; failing fast, then one probe",
        window_closed: "[issuer.gcp_kms]: Google Cloud KMS signs again; no longer failing fast",
    };
    /// As RFC 8032 says. Google does not say it, so the self-test holds it to that at every
    /// start and keys reload.
    const DETERMINISTIC: bool = true;
    const OWN_QUEUE: bool = false;
    type Version = u64;

    /// `GET /v1/<version>/publicKey` for each version of the config, all at once: attenuo does
    /// not list the key's versions, so that it needs no permission to.
    async fn read_listing(
        &self,
        wanted: &Wanted<u64>,
        by: Instant,
    ) -> Result<Versions, SignerError> {
        let Wanted::Named(named) = wanted else {
            return Err(bad(
                "Google Cloud KMS has no latest version of a signing key",
            ));
        };
        let reads = named.iter().map(|version| self.public_key(*version, by));
        let versions = futures_util::future::try_join_all(reads).await?;
        Ok(Versions {
            latest: None,
            versions,
        })
    }

    /// `POST /v1/<version>:asymmetricSign` with `{"data": <base64>, "dataCrc32c": "<crc>"}`.
    async fn sign_once(
        &self,
        _class: SignatureClass,
        version: &u64,
        message: &[u8],
        by: Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let name = self.version_name(*version);
        let body = serde_json::json!({
            "data": STANDARD.encode(message),
            "dataCrc32c": crc32c(message).to_string(),
        })
        .to_string();
        let path = format!("/v1/{name}:asymmetricSign");
        let answer = self.ask(Method::POST, &path, Some(body), by).await?;
        if answer.status != 200 {
            if self.too_large(&answer, message.len()) {
                return Err(error(
                    SignerErrorKind::MessageTooLarge,
                    format!(
                        "Google Cloud KMS refused a message of {} bytes{}, taken as a refusal for \
                         its size",
                        message.len(),
                        shown(&answer)
                    ),
                ));
            }
            return Err(refusal(&answer, *version, SIGNING_HINT));
        }
        let signature = signature(&answer.body, &name)?;
        self.longest.fetch_max(message.len(), Ordering::Relaxed);
        Ok(signature)
    }

    /// Whether there is another access token than the one Google refused. The attempt that was
    /// refused has asked for one ([`GcpKms::ask`]); this only looks.
    fn refresh_credential(&self) -> bool {
        let Some(refused) = self.refused().clone() else {
            return false;
        };
        let renewed = self
            .tokens
            .credentials()
            .now_or_never()
            .is_some_and(|now| now.is_ok_and(|now| !Arc::ptr_eq(&now, &refused)));
        if renewed {
            tracing::info!(
                target: LOG_TARGET,
                "[issuer.gcp_kms]: Google refused the access token; asking again with a new one"
            );
        }
        renewed
    }

    /// Google names no limit for Ed25519, so nothing is refused without asking. See
    /// [`GcpKms::too_large`].
    fn max_message(&self) -> Option<usize> {
        None
    }
}

/// What to look at when Google refuses to sign with a version, or to give its public key.
const SIGNING_HINT: &str = "the version must be enabled";
const READING_HINT: &str =
    "Google gives the public key of an enabled version only: for one that is disabled or \
     destroyed, take it out of verify_versions and list the file of its public key in \
     previous_key_paths";

impl GcpKms {
    fn refused(&self) -> MutexGuard<'_, Option<Arc<AccessToken>>> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `projects/.../cryptoKeyVersions/<n>`.
    fn version_name(&self, version: u64) -> String {
        format!("{}/cryptoKeyVersions/{version}", self.key)
    }

    /// The public key of `version`.
    async fn public_key(&self, version: u64, by: Instant) -> Result<KeyVersion<u64>, SignerError> {
        let name = self.version_name(version);
        let path = format!("/v1/{name}/publicKey");
        let answer = self.ask(Method::GET, &path, None, by).await?;
        if answer.status != 200 {
            return Err(refusal(&answer, version, READING_HINT));
        }
        let (public_key, level) = public_key(&answer.body, &name).map_err(|e| of(version, e))?;
        if let Some(pin) = self.protection_level.filter(|pin| Some(*pin) != level) {
            return Err(of(
                version,
                bad(format!(
                    "its protection level is {} and protection_level asks for {}. Google Cloud \
                     KMS holds Ed25519 keys in software only",
                    named(level),
                    pin.as_str()
                )),
            ));
        }
        tracing::info!(
            target: LOG_TARGET,
            key = %self.key,
            version,
            protection_level = named(level),
            "[issuer.gcp_kms]: read a public key"
        );
        Ok(KeyVersion {
            version,
            public_key,
        })
    }

    /// Send one request with the access token, and end shortly before `by`. When Google refuses
    /// the token, ask for another one, for [`Backend::refresh_credential`].
    async fn ask(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        by: Instant,
    ) -> Result<Answer, SignerError> {
        let by = by.checked_sub(MARGIN).unwrap_or(by).into();
        let late = |_| error(SignerErrorKind::Timeout, "no answer in time");
        let token = tokio::time::timeout_at(by, self.tokens.credentials())
            .await
            .map_err(|_| {
                error(
                    SignerErrorKind::Timeout,
                    "no access token in time from the metadata server",
                )
            })?
            .map_err(|e| {
                *self.refused() = None;
                no_token(&e)
            })?;
        let bearer = zeroize::Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut request = self
            .client
            .request(method, path)
            .map_err(|e| not_answered(&e))?
            .header(
                reqwest::header::AUTHORIZATION,
                secret_header(&bearer).map_err(|e| not_answered(&e))?,
            );
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let answer = tokio::time::timeout_at(by, self.client.send(request, MAX_BODY))
            .await
            .map_err(late)?
            .map_err(|e| not_answered(&e))?;
        match answer.status {
            200 => {}
            401 => {
                // The outcome is looked at later: whatever it is, this request was refused.
                let _ = tokio::time::timeout_at(by, self.tokens.refresh(&token)).await;
                *self.refused() = Some(token);
            }
            _ => *self.refused() = None,
        }
        Ok(answer)
    }

    /// Whether Google refused a message of `len` bytes for its size. HTTP 413 says so. Google
    /// names neither a limit for Ed25519 nor the error of a message past it, so a message that
    /// is refused as invalid, and is longer than every one signed since the start, counts too:
    /// the size is all that sets it apart from those.
    fn too_large(&self, answer: &Answer, len: usize) -> bool {
        let longest = self.longest.load(Ordering::Relaxed);
        answer.status == 413
            || (answer.status == 400
                && status_word(answer) == Some("INVALID_ARGUMENT")
                && longest > 0
                && len > longest)
    }
}

/// Build the signer of `c`: check it, get an access token, and read the public keys of the
/// versions it names. Nothing is signed yet; [`Issuer::self_test`] does that, and
/// [`Signer::connected`] says that it did.
///
/// Every request for a signature takes a slot of `limiter`, the server's one limiter, as a share
/// of `tenant`, as [`super::vault::connect`] says. The limiter's rate is the one in force for the
/// server, whatever `c` sets.
///
/// # Errors
///
/// As [`check`]; no access token; every failure of reading a public key (Google cannot be
/// reached or refuses, the version is not an enabled `EC_SIGN_ED25519` one, or not at the
/// `protection_level` asked for); and a version whose kid is not in `expected_kids`. The
/// messages never hold the token.
pub(crate) fn connect(
    c: &GcpKmsSignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: Option<Arc<Metrics>>,
) -> anyhow::Result<GcpSigner> {
    check(c)?;
    let share = limiter.share(tenant).connecting(KEY_READ_DEADLINE);
    let endpoint = endpoint(&c.endpoint)?;
    let settings = TokenSettings {
        section: SECTION,
        timeout: TOKEN_TIMEOUT,
    };
    let tokens = crate::cloud::gcp::testing::connect(&settings, &endpoint)?;
    let client = Client::new(endpoint, Duration::from_millis(c.timeout_ms), None)
        .map_err(|e| anyhow::anyhow!("{SECTION} {e}"))?;
    let kms = GcpKms {
        client,
        tokens: Arc::clone(&tokens),
        key: c.key.clone(),
        protection_level: c.protection_level,
        refused: Mutex::new(None),
        longest: AtomicUsize::new(0),
    };
    let link = Link::start(kms, c.timeout_ms, c.max_attempts, metrics.clone())?;
    let versions = link
        .read_listing(wanted(c))
        .map_err(|e| super::KeyNotRead {
            shown: format!("{SECTION} reading the public keys of {}: {e}", c.key),
            kind: e.kind,
        })?;
    let keys = pinned_versions(c, &versions)?;
    if let Some(metrics) = metrics {
        metrics.watch_signer_credentials(&tokens);
    }
    Ok(Signer::new(link, keys, c.key.clone(), Some(share)))
}

/// The versions the config names; the first one signs.
fn wanted(c: &GcpKmsSignerSection) -> Wanted<u64> {
    let versions = std::iter::once(&c.key_version).chain(&c.verify_versions);
    Wanted::Named(versions.copied().collect())
}

/// `version 1 kid `...`, version 2 kid `...``, for messages.
fn listing(versions: &[KeyVersion<u64>]) -> String {
    versions
        .iter()
        .map(|v| format!("version {} kid `{}`", v.version, pins::kid(v)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The versions the config names, held to `expected_kids`.
///
/// # Errors
///
/// When `expected_kids` is empty (the message lists the kids Google answered with, so the
/// operator can check them and pin them), and when it does not list the kid of a version.
fn pinned_versions(c: &GcpKmsSignerSection, versions: &Versions) -> anyhow::Result<Pinned<u64>> {
    let (at, key, signing) = (SECTION, &c.key, c.key_version);
    let listed = listing(&versions.versions);
    let keys = pin(&wanted(c), &c.expected_kids, versions).map_err(|refusal| match refusal {
        PinRefusal::NoExpectedKids => anyhow::anyhow!(
            "{at} expected_kids is empty. Google answered for {key} with {listed}. Check these \
             kids against the key from a session you trust (the deploying guide shows how), then \
             list them in expected_kids"
        ),
        PinRefusal::NotListed => {
            anyhow::anyhow!("{at} Google did not answer for version {signing} of {key}")
        }
        PinRefusal::NotExpected(kid) => anyhow::anyhow!(
            "{at} the signing version {signing} of {key} has kid `{kid}`, which expected_kids \
             does not list, so it is not trusted to sign. If this version is yours (check it \
             from a session you trust), add `{kid}` to expected_kids"
        ),
    })?;
    if !keys.ignored().is_empty() {
        anyhow::bail!(
            "{at} verify_versions names versions of {key} whose kid expected_kids does not list: \
             {}. Add the kids of those that are yours (check them from a session you trust), or \
             take the versions out of verify_versions",
            listing(keys.ignored())
        );
    }
    if !keys.missing().is_empty() {
        tracing::warn!(
            target: LOG_TARGET,
            key = %key,
            missing = ?keys.missing(),
            "[issuer.gcp_kms]: expected_kids lists kids that neither key_version nor any of \
             verify_versions has; they are not in the JWKS, and tokens and audit checkpoints \
             they signed do not verify"
        );
    }
    Ok(keys)
}

fn error(kind: SignerErrorKind, detail: impl Into<String>) -> SignerError {
    SignerError::new(BACKEND, kind, detail)
}

/// An answer that is not what was asked for.
fn bad(detail: impl Into<String>) -> SignerError {
    error(SignerErrorKind::BadResponse, detail)
}

/// Bytes that changed on their way, in either direction. Google advises to throw the answer away
/// and to ask again a few times, which the core does for a connection that broke.
fn damaged(what: &str) -> SignerError {
    error(
        SignerErrorKind::Unavailable,
        format!("the bytes were damaged on their way ({what}); the answer was not used"),
    )
}

/// `e`, which is about `version`.
fn of(version: u64, e: SignerError) -> SignerError {
    error(e.kind, format!("version {version}: {}", e.detail))
}

/// There is no access token to ask with.
fn no_token(e: &CredentialError) -> SignerError {
    let kind = match e.kind {
        CredentialErrorKind::Timeout => SignerErrorKind::Timeout,
        CredentialErrorKind::Unavailable | CredentialErrorKind::Expired => {
            SignerErrorKind::Unavailable
        }
        CredentialErrorKind::Denied | CredentialErrorKind::File => SignerErrorKind::Denied,
        CredentialErrorKind::BadAnswer => SignerErrorKind::BadResponse,
    };
    error(kind, format!("no access token: {e}"))
}

/// A request that got no answer.
fn not_answered(e: &HttpError) -> SignerError {
    let kind = match e {
        HttpError::Timeout => SignerErrorKind::Timeout,
        HttpError::Unavailable(_) => SignerErrorKind::Unavailable,
        _ => SignerErrorKind::BadResponse,
    };
    error(kind, format!("Google Cloud KMS: {e}"))
}

/// The status word of one of Google's errors, when it is one of [`STATUSES`].
fn status_word(answer: &Answer) -> Option<&'static str> {
    #[derive(Deserialize)]
    struct Body {
        error: Status,
    }
    #[derive(Deserialize)]
    struct Status {
        status: String,
    }
    let body: Body = object(&answer.body)?;
    STATUSES.into_iter().find(|s| *s == body.error.status)
}

/// ` (HTTP 400 INVALID_ARGUMENT)`.
fn shown(answer: &Answer) -> String {
    let word = status_word(answer).map(|w| format!(" {w}"));
    format!(" (HTTP {}{})", answer.status, word.unwrap_or_default())
}

/// The error of an answer that is not 200, about `version`; `state` is what its state has to do
/// with it.
fn refusal(answer: &Answer, version: u64, state: &str) -> SignerError {
    let (kind, hint) = match (answer.status, status_word(answer)) {
        (429, _) | (_, Some("RESOURCE_EXHAUSTED")) => (
            SignerErrorKind::Throttled,
            "the project's quota for Cloud KMS is used up; it is shared with everything else in \
             the project",
        ),
        (401, _) => (
            SignerErrorKind::Denied,
            "Google does not take the access token the metadata server gave",
        ),
        (403, _) => (
            SignerErrorKind::Denied,
            "check that the workload's service account has cloudkms.cryptoKeyVersions.useToSign \
             and cloudkms.cryptoKeyVersions.viewPublicKey on the key, and that key is right: \
             Google answers so for a key that does not exist too",
        ),
        (400, Some(FAILED_PRECONDITION)) => (SignerErrorKind::Denied, state),
        (404, _) => (
            SignerErrorKind::BadResponse,
            "there is no such key or version: check key, key_version and verify_versions",
        ),
        (408, _) => (SignerErrorKind::Timeout, "it took too long"),
        (500..=599, _) => (SignerErrorKind::Unavailable, "it cannot serve now"),
        _ => (SignerErrorKind::BadResponse, "it did not take the request"),
    };
    error(
        kind,
        format!(
            "Google Cloud KMS refused version {version}{}: {hint}",
            shown(answer)
        ),
    )
}

/// The checksum of an answer: `sent` is the member, a number in a string.
///
/// # Errors
///
/// When it is missing, and when it is not that of `bytes`.
fn check_crc(what: &str, sent: Option<&str>, bytes: &[u8]) -> Result<(), SignerError> {
    let sent = sent.ok_or_else(|| bad(format!("the answer has no {what}")))?;
    if sent.parse() == Ok(crc32c(bytes)) {
        Ok(())
    } else {
        Err(damaged(&format!("{what} is not that of the answer")))
    }
}

/// Whether the answer is about the version that was asked for.
fn check_name(name: Option<&str>, asked: &str) -> Result<(), SignerError> {
    if name == Some(asked) {
        return Ok(());
    }
    Err(bad(
        "the answer is about another key version than the one asked for (`name` is not equal). \
         If key names the project by its number, name it by its id",
    ))
}

/// Google's name of a protection level, for messages.
fn named(level: Option<GcpProtectionLevel>) -> &'static str {
    level.map_or("not one attenuo knows", GcpProtectionLevel::as_str)
}

/// The raw public key in an answer to `publicKey` for the version `asked`, and its protection
/// level when that is a known one.
fn public_key(
    body: &[u8],
    asked: &str,
) -> Result<([u8; 32], Option<GcpProtectionLevel>), SignerError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PublicKey {
        name: Option<String>,
        algorithm: Option<String>,
        pem: Option<String>,
        pem_crc32c: Option<String>,
        protection_level: Option<serde_json::Value>,
    }
    let answer: PublicKey =
        object(body).ok_or_else(|| bad("the answer is not the JSON of a public key"))?;
    check_name(answer.name.as_deref(), asked)?;
    let algorithm = answer.algorithm.unwrap_or_default();
    if algorithm != ALGORITHM {
        // The name of an algorithm and nothing else is shown.
        let word = algorithm.len() <= 60
            && algorithm
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let is = if word { &algorithm } else { "another one" };
        return Err(bad(format!(
            "its algorithm is `{is}`; the issuer signs with an {ALGORITHM} version only"
        )));
    }
    let pem = answer.pem.ok_or_else(|| bad("the answer has no pem"))?;
    check_crc("pemCrc32c", answer.pem_crc32c.as_deref(), pem.as_bytes())?;
    let raw = raw_public_key(&pem)
        .ok_or_else(|| bad("pem is not the SubjectPublicKeyInfo of an Ed25519 key"))?;
    if attenuo_token::is_weak_ed25519_key(&raw) {
        return Err(bad(
            "its public key is a point of small order or not canonically encoded: no private \
             key stands behind it, and some signatures verify under it for any message",
        ));
    }
    let level = answer
        .protection_level
        .and_then(|l| serde_json::from_value(l).ok());
    Ok((raw, level))
}

/// The key in a PEM block that is an Ed25519 `SubjectPublicKeyInfo` and nothing else.
fn raw_public_key(pem: &str) -> Option<[u8; 32]> {
    let base64: String = pem
        .trim_end()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")?
        .strip_suffix("-----END PUBLIC KEY-----")?
        .lines()
        .collect();
    let der = STANDARD.decode(base64).ok()?;
    der.strip_prefix(&SPKI_ED25519)?.try_into().ok()
}

/// The signature in an answer to `asymmetricSign` by the version `asked`.
fn signature(body: &[u8], asked: &str) -> Result<Vec<u8>, SignerError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Signed {
        name: Option<String>,
        signature: Option<String>,
        signature_crc32c: Option<String>,
        // Left out when it is false.
        #[serde(default)]
        verified_data_crc32c: bool,
    }
    let answer: Signed =
        object(body).ok_or_else(|| bad("the answer is not the JSON of a signature"))?;
    check_name(answer.name.as_deref(), asked)?;
    if !answer.verified_data_crc32c {
        return Err(damaged(
            "Google did not get the message with its checksum: verifiedDataCrc32c is not true",
        ));
    }
    let signature = answer
        .signature
        .and_then(|b64| STANDARD.decode(b64).ok())
        .ok_or_else(|| bad("the answer has no signature in base64"))?;
    check_crc(
        "signatureCrc32c",
        answer.signature_crc32c.as_deref(),
        &signature,
    )?;
    if signature.len() != 64 {
        return Err(error(
            SignerErrorKind::BadSignature,
            format!("the signature is {} bytes, not 64", signature.len()),
        ));
    }
    Ok(signature)
}

#[cfg(test)]
#[path = "gcp_kms_tests.rs"]
mod tests;
