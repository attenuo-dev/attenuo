//! Client authentication of agents (`[[agents]]`) and policy enforcement points (`[[peps]]`).
//!
//! Used for agents at `POST /token` (IdP intake and, with `[token] require_actor_auth`, every
//! exchange) and for PEPs at the AuthZEN endpoints (an unsigned body chain with
//! `[authzen] allow_unsigned_chain`, or diagnostics).
//!
//! A client authenticates in exactly one of four ways per request (RFC 6749 §2.3):
//!
//! - **Client secret.** HTTP Basic (RFC 6749 §2.3.1: id and secret form-encoded, then base64)
//!   or two body fields, never both. Secrets are stored as the lowercase hex SHA-256 of the
//!   secret (`secret_sha256`) and compared in constant time, against a dummy hash for unknown
//!   ids and for entries without a secret, so timing does not reveal which ids exist.
//! - **`private_key_jwt`** (RFC 7523 §2.2 and §3). `client_assertion_type` =
//!   `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion` = a JWT
//!   signed by one of the entry's keys. See [`Clients::verify_assertion`] for the checks. The
//!   assertion's `jti` is recorded in the replay store ([`crate::replay::ReplayCache`]) when
//!   [`Authenticated::commit`] runs, so an assertion authenticates one request, across restarts
//!   when the store is a database file.
//! - **`self_signed_tls_client_auth`** (RFC 8705 §2.2). The client presents a certificate in
//!   the TLS handshake of `[server.tls]` (with `client_certificates = "optional"`) and names
//!   itself with the id field (`client_id`, `pep_id`), with no secret, no HTTP Basic and no
//!   assertion. The TLS layer proved that the client holds the certificate's key
//!   ([`crate::client_cert_verifier`]); here the certificate's SHA-256 thumbprint must be one
//!   the entry lists in `tls_client_cert_sha256` (compared in constant time, against decoys
//!   for unknown ids and entries without thumbprints), and the certificate must be usable at
//!   the request's time ([`ClientCertificate::check_usable`]: its dates, not a CA, `clientAuth`
//!   when it names extended key usages). A certificate comes only from the connection, never
//!   from a header. With a secret or an assertion in the request, that credential decides and
//!   the certificate is ignored.
//!
//!   With `tls_client_cert_from_jwks = true` instead of `tls_client_cert_sha256`, the
//!   certificates are those the client registers in its JWK Set (RFC 8705 §2.2.2): the first
//!   certificate of the `x5c` of a key of the entry's `jwks`, or of the key set fetched from its
//!   `jwks_url` ([`crate::client_x5c`]). The presented certificate must be one of them, byte for
//!   byte, and pass the same [`ClientCertificate::check_usable`]. For `jwks_url` the set is
//!   fetched on the async side, like an assertion's key ([`Clients::fetch_certificate`]), so a
//!   client rotates its certificate by publishing a new set. Without the setting a key's `x5c`
//!   is never read. A key with `x5c` is still a key for `private_key_jwt`.
//! - **`tls_client_auth`** (RFC 8705 §2.1). The same request shape, but the certificate is
//!   issued by a CA: it must chain, through the intermediates the client sent, to a CA of the
//!   entry's `tls_client_ca_pem_path`, be usable for client authentication at the request's
//!   time, and carry the entry's `tls_client_auth_san_uri` or `tls_client_auth_san_dns`
//!   ([`crate::client_pki`]). With `tls_client_crl_paths`, no certificate in its path may be
//!   listed by the entry's CRL files ([`crate::client_crl`]); no OCSP, and nothing is fetched.
//!   With `tls_client_spiffe_bundle_url` instead of `tls_client_ca_pem_path`, the CAs are the
//!   X.509 roots of the SPIFFE bundle of the trust domain of `tls_client_auth_san_uri`,
//!   fetched on the async side ([`Clients::fetch_certificate`], [`crate::client_spiffe`]), and
//!   refreshed with no reload.
//!
//! An entry may hold a secret, keys and certificate settings, in any mix, except that it
//! checks certificates one way: `tls_client_cert_sha256`, `tls_client_cert_from_jwks`,
//! `tls_client_ca_pem_path` or `tls_client_spiffe_bundle_url`, only one of them. It can only be authenticated by what it
//! holds. Sending a secret and an assertion together is `multiple_client_auth`.
//!
//! # Keys from a URL (`jwks_url`)
//!
//! An entry's keys are inline (`jwks`) or published by the client at `jwks_url`, never both,
//! so one place says which keys are in force. Fetched keys pass the rules of inline ones
//! ([`parse_client_jwk_set`]: a private member, a symmetric key or an oversized set refuses the
//! whole document), except that a key the server does not use is skipped, and are checked the
//! same way. They come through the cache and fetch rules of the `[[idps]]` keys
//! ([`JwksCache`]): `https://` only (plain `http://` only to a loopback host), no redirects, a
//! 256 KiB and 5 second bound, `ca_pem_path`, kept for `jwks_ttl_seconds`, fetched again at
//! most once per 30 seconds on an unknown `kid`, and dropped when a refresh fails. Rules for
//! clients only ([`FailurePolicy`]): after a failed fetch, the next starts only after
//! [`CLIENT_JWKS_FAILURE_BACKOFF`]; a failed refetch for an unknown `kid` keeps the keys still
//! within their TTL; and the cache logs each failed fetch once. Nothing is fetched at startup;
//! a fetch is only ever for an id that is configured with `jwks_url`.
//!
//! A certificate looked up in a fetched set goes through the same cache and the same limits:
//! a certificate the fresh set does not hold is a refetch, at most once per
//! [`crate::idp::jwks::UNKNOWN_KID_REFETCH_COOLDOWN`] for the entry, shared with unknown
//! `kid`s; a failed fetch holds the next one back for [`CLIENT_JWKS_FAILURE_BACKOFF`]. So an
//! anonymous caller that names such an entry with a certificate of its own makes at most one
//! fetch per 30 seconds per entry while the URL answers, and one per 5 seconds while it fails,
//! however many requests it sends.
//!
//! Verification is synchronous (the AuthZEN endpoints and the exchange run on the blocking
//! pool), so the keys are fetched first, on the async side, by [`Clients::fetch_key`], and the
//! result is handed to [`Clients::authenticate_with`]. A client whose keys cannot be fetched
//! gets the same answer as an unknown client (`client_authentication_failed`, SR-110); the
//! cause is logged at warn level (`client JWKS unavailable`) once per failed fetch.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use axum::http::{header, HeaderMap, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use attenuo_token::client_assertion::CLIENT_ASSERTION_TYP;
pub(crate) use attenuo_token::client_assertion::CLIENT_ASSERTION_TYPE;

use crate::client_cert::ClientCertificate;
use crate::client_pki::Pki;
use crate::client_x5c::X5c;
use crate::config::{ActorAuth, AgentConfig, CLIENT_ASSERTION_ALGS};
use crate::error::ApiError;
use crate::idp::jwks::{FailurePolicy, JwksCache, JwksError};
use crate::replay::{ReplayCache, ReplayRefusal};
use crate::routes::admin::constant_time_eq;

/// Which list is being authenticated against; only changes error texts and sub-codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientKind {
    /// `[[agents]]`, body fields `client_id` / `client_secret`.
    Agent,
    /// `[[peps]]`, body fields `pep_id` / `pep_secret`.
    Pep,
}

impl ClientKind {
    fn section(self) -> &'static str {
        match self {
            ClientKind::Agent => "[[agents]]",
            ClientKind::Pep => "[[peps]]",
        }
    }

    fn fields(self) -> (&'static str, &'static str) {
        match self {
            ClientKind::Agent => ("client_id", "client_secret"),
            ClientKind::Pep => ("pep_id", "pep_secret"),
        }
    }

    fn none_configured(self) -> &'static str {
        match self {
            ClientKind::Agent => "no_agents_configured",
            ClientKind::Pep => "no_peps_configured",
        }
    }

    /// The namespace of this list's assertion `jti`s in the replay store.
    fn replay_namespace(self) -> &'static str {
        match self {
            ClientKind::Agent => "agent",
            ClientKind::Pep => "pep",
        }
    }

    /// The `kind` of a failed authentication in the metrics and the log
    /// ([`crate::failed_auth`]).
    pub(crate) fn label(self) -> &'static str {
        crate::metrics::CLIENT_AUTH_KINDS[usize::from(self == ClientKind::Pep)]
    }
}

/// How a client authenticated; the value recorded as `agent_auth` / `actor_auth` in the
/// arguments of the audit records of `POST /token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientMethod {
    /// A client secret (HTTP Basic or the body fields).
    Secret,
    /// A `private_key_jwt` client assertion.
    PrivateKeyJwt,
    /// A self-signed TLS client certificate pinned by its thumbprint (RFC 8705 §2.2).
    SelfSignedTls,
    /// A TLS client certificate issued by a CA, matched by a name (RFC 8705 §2.1).
    Tls,
}

impl ClientMethod {
    /// `client_secret`, `private_key_jwt`, `self_signed_tls_client_auth` or
    /// `tls_client_auth`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ClientMethod::Secret => "client_secret",
            ClientMethod::PrivateKeyJwt => "private_key_jwt",
            ClientMethod::SelfSignedTls => "self_signed_tls_client_auth",
            ClientMethod::Tls => "tls_client_auth",
        }
    }

    /// The method together with an actor token that named the same agent.
    pub(crate) fn with_actor_token(self) -> &'static str {
        match self {
            ClientMethod::Secret => "actor_token+client_secret",
            ClientMethod::PrivateKeyJwt => "actor_token+private_key_jwt",
            ClientMethod::SelfSignedTls => "actor_token+self_signed_tls_client_auth",
            ClientMethod::Tls => "actor_token+tls_client_auth",
        }
    }
}

pub(crate) fn invalid_request(description: &'static str, detail: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_request", detail).with_description(description)
}

pub(crate) fn invalid_client(description: &'static str, detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid_client", detail).with_description(description)
}

/// Client credentials from HTTP Basic (RFC 6749 §2.3.1, form-encoded id and secret).
/// `Ok(None)` when there is no `Authorization` header or it is not Basic.
pub(crate) fn basic_credentials(headers: &HeaderMap) -> Result<Option<(String, String)>, ApiError> {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = raw.to_str().unwrap_or_default();
    let Some((scheme, b64)) = raw.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    let bad = || invalid_client("malformed_client_auth", "malformed Basic credentials");
    let decoded = STANDARD.decode(b64.trim()).map_err(|_| bad())?;
    let decoded = String::from_utf8(decoded).map_err(|_| bad())?;
    let (id, secret) = decoded.split_once(':').ok_or_else(bad)?;
    let unescape = |s: &str| -> Result<String, ApiError> {
        let pairs: Vec<(String, String)> =
            serde_urlencoded::from_str(&format!("v={s}")).map_err(|_| bad())?;
        Ok(pairs.into_iter().next().map(|(_, v)| v).unwrap_or_default())
    };
    Ok(Some((unescape(id)?, unescape(secret)?)))
}

/// Remove `client_assertion` / `client_assertion_type` from a request body and check them:
/// both or neither (`malformed_request`), and the type is [`CLIENT_ASSERTION_TYPE`]
/// (`client_assertion_type_unsupported`). Returns the assertion.
pub(crate) fn take_client_assertion(
    obj: &mut Map<String, Value>,
) -> Result<Option<String>, ApiError> {
    let take = |obj: &mut Map<String, Value>, k: &str| -> Result<Option<String>, ApiError> {
        match obj.remove(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(invalid_request(
                "malformed_request",
                format!("{k} must be a string"),
            )),
        }
    };
    let assertion = take(obj, "client_assertion")?;
    let assertion_type = take(obj, "client_assertion_type")?;
    match (assertion, assertion_type) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(invalid_request(
            "malformed_request",
            "client_assertion_type is required with client_assertion (RFC 7521 §4.2)",
        )),
        (None, Some(_)) => Err(invalid_request(
            "malformed_request",
            "client_assertion_type without client_assertion",
        )),
        (Some(a), Some(t)) if t == CLIENT_ASSERTION_TYPE => Ok(Some(a)),
        (Some(_), Some(_)) => Err(invalid_request(
            "client_assertion_type_unsupported",
            format!("unsupported client_assertion_type; use `{CLIENT_ASSERTION_TYPE}`"),
        )),
    }
}

/// Did the request present client credentials of any kind: a secret (HTTP Basic or the body
/// field), an assertion, or a client id (`body_id`) on a connection with a client certificate
/// (`cert`, from the TLS handshake)? Called at `POST /token`, for `[[agents]]`: HTTP Basic
/// credentials that cannot be read (not base64, not UTF-8, no colon) are refused with 401
/// `malformed_client_auth`, marked as a failed sign-in of reason `malformed`
/// ([`crate::failed_auth`]), so they are counted and logged as the other failures are.
pub(crate) fn presented(
    headers: &HeaderMap,
    body_id: Option<&str>,
    body_secret: Option<&str>,
    assertion: Option<&str>,
    cert: Option<&ClientCertificate>,
) -> Result<bool, ApiError> {
    let basic = basic_credentials(headers).map_err(|e| {
        let code = e.description.unwrap_or("invalid_client");
        let failed = crate::failed_auth::FailedClient::new(
            ClientKind::Agent,
            crate::metrics::ClientAuthFailure::Malformed,
            code,
            None,
            false,
        );
        e.with_failed_client(failed)
    })?;
    Ok(body_secret.is_some()
        || assertion.is_some()
        || basic.is_some()
        || (body_id.is_some() && cert.is_some()))
}

/// The client id a request authenticates by its TLS client certificate, as
/// [`Clients::authenticate_with`] decides: the request names it (`body_id`), has a
/// certificate, and carries no assertion, no body secret and no HTTP Basic credentials.
/// `None` otherwise, malformed Basic credentials included (refused later). For the callers
/// that fetch a key set before that check ([`Clients::fetch_certificate`]).
pub(crate) fn certificate_client<'a>(
    headers: &HeaderMap,
    body_id: Option<&'a str>,
    body_secret: Option<&str>,
    assertion: Option<&str>,
    cert: Option<&ClientCertificate>,
) -> Option<&'a str> {
    let basic = basic_credentials(headers).map_or(true, |b| b.is_some());
    body_id.filter(|_| cert.is_some() && assertion.is_none() && body_secret.is_none() && !basic)
}

/// A public key of a client, bound at startup to the one algorithm it verifies.
#[derive(Clone)]
struct ClientKey {
    kid: Option<String>,
    alg: Algorithm,
    key: DecodingKey,
    /// The certificate the key's `x5c` registers, read only for an entry with
    /// `tls_client_cert_from_jwks` ([`crate::client_x5c`]); `None` otherwise.
    x5c: Option<X5c>,
}

impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("x5c", &self.x5c)
            .finish_non_exhaustive()
    }
}

/// One `[[agents]]` or `[[peps]]` entry, validated.
#[derive(Clone)]
pub struct Client {
    /// The client id.
    pub id: String,
    /// Lowercase hex SHA-256 of the secret, when the entry has one.
    secret_sha256: Option<String>,
    /// The entry's `jwks`; empty when it has none.
    keys: Vec<ClientKey>,
    /// The key cache of the entry's `jwks_url`, when it has one. Built anew by every check of
    /// the lists, so an agents reload starts with no keys from before.
    remote: Option<Arc<JwksCache<ClientKey>>>,
    /// The SHA-256 (lowercase hex) of the entry's `ca_pem_path` file as it was read, for the
    /// list digest and the changes of a reload.
    ca_pem_sha256: Option<String>,
    /// The entry's `tls_client_cert_sha256`, decoded; empty when it has none.
    cert_sha256: Vec<[u8; 32]>,
    /// The entry's `tls_client_auth` settings: its CA file, read when the list was built, and
    /// the name its certificate must carry. Never together with `cert_sha256`.
    pki: Option<Arc<Pki>>,
    /// `tls_client_cert_from_jwks`: the certificates of the `x5c` of the keys of `jwks` or of
    /// `remote` authenticate the client. Never with `cert_sha256` or `pki`.
    cert_from_jwks: bool,
    /// With `cert_from_jwks` and `jwks`: the SHA-256 of each certificate the keys register,
    /// compared like `cert_sha256`; empty otherwise.
    x5c_sha256: Vec<[u8; 32]>,
    /// The entry's `tls_client_spiffe_bundle_url` settings: `tls_client_auth` with the CAs of a
    /// SPIFFE bundle. Never with `pki`, `cert_sha256` or `cert_from_jwks`.
    spiffe: Option<Arc<Spiffe>>,
}

/// The `tls_client_spiffe_bundle_url` settings of an entry: where its CAs come from, and the
/// SPIFFE ID its certificate must carry.
pub(crate) struct Spiffe {
    /// The bundle of the trust domain of `name`, shared by the entries that name its URL.
    pub(crate) source: crate::client_spiffe::BundleSource,
    /// `tls_client_auth_san_uri`, a SPIFFE ID.
    pub(crate) name: crate::client_pki::SanName,
}

impl std::fmt::Debug for Spiffe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spiffe")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.id)
            .field("secret", &self.secret_sha256.is_some())
            .field("keys", &self.keys.len())
            .field("jwks_url", &self.remote.is_some())
            .field("certificates", &self.cert_sha256.len())
            .field("pki", &self.pki)
            .field("cert_from_jwks", &self.cert_from_jwks)
            .field("spiffe", &self.spiffe)
            .finish()
    }
}

impl Client {
    /// Whether the entry has a secret.
    pub fn has_secret(&self) -> bool {
        self.secret_sha256.is_some()
    }

    /// Whether the entry has keys for `private_key_jwt`, inline or at a `jwks_url`.
    pub fn has_keys(&self) -> bool {
        !self.keys.is_empty() || self.remote.is_some()
    }

    /// Whether the entry accepts client certificates (`tls_client_cert_sha256`,
    /// `tls_client_cert_from_jwks`, `tls_client_ca_pem_path` or
    /// `tls_client_spiffe_bundle_url`).
    pub fn has_certificates(&self) -> bool {
        !self.cert_sha256.is_empty()
            || self.pki.is_some()
            || self.cert_from_jwks
            || self.spiffe.is_some()
    }

    /// The key that gives the entry its certificate settings, for a message.
    fn certificate_key(&self) -> &'static str {
        if self.pki.is_some() {
            "tls_client_ca_pem_path"
        } else if self.spiffe.is_some() {
            "tls_client_spiffe_bundle_url"
        } else if self.cert_from_jwks {
            "tls_client_cert_from_jwks"
        } else {
            "tls_client_cert_sha256"
        }
    }
}

/// How long the fetch of a client's `jwks_url` may take, as for the `[[idps]]` keys.
const CLIENT_JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Default `jwks_ttl_seconds` of an entry with `jwks_url`, as for `[[idps]]`.
const DEFAULT_CLIENT_JWKS_TTL_SECONDS: u64 = 300;
/// After a failed fetch of a client's `jwks_url`, how long until the next may start. Until
/// then every assertion of that client is refused without a fetch, so a flood of assertions
/// naming a client whose URL is down makes at most one fetch per this time.
pub(crate) const CLIENT_JWKS_FAILURE_BACKOFF: Duration = Duration::from_secs(5);

/// The key one client assertion is verified with, fetched by [`Clients::fetch_key`] before
/// the (synchronous) check, for an entry with `jwks_url`, and the outcome of the lookup of a
/// client certificate in the fetched key sets of entries with `jwks_url` and
/// `tls_client_cert_from_jwks` ([`Clients::fetch_certificate`]). Empty for anything else.
#[derive(Default)]
pub(crate) struct FetchedKey {
    assertion: Option<Fetched>,
    certs: Vec<FetchedCert>,
    bundles: Vec<FetchedBundle>,
}

/// The SPIFFE bundle one entry with `tls_client_spiffe_bundle_url` checks the request's
/// certificate against ([`Clients::fetch_certificate`]).
struct FetchedBundle {
    /// The entry the request named.
    client: String,
    /// That entry's source, so that a bundle of another list is never used.
    source: crate::client_spiffe::BundleSource,
    /// The bundle, or the reason for the log (`spiffe_bundle_unavailable`,
    /// `spiffe_bundle_expired`, `san_mismatch`, `too_many_certificate_lookups`).
    outcome: Result<Arc<crate::client_spiffe::Bundle>, &'static str>,
    /// Whether the source was asked (it may have fetched); not for a refusal made before.
    looked_up: bool,
}

/// Whether one entry's fetched key set registers one certificate.
struct FetchedCert {
    /// The entry the request named.
    client: String,
    /// That entry's cache, so that an outcome for another list is never used.
    cache: Arc<JwksCache<ClientKey>>,
    /// The SHA-256 of the certificate looked up.
    sha256: [u8; 32],
    /// `Ok(())`: a key of the set registers the certificate. Otherwise the reason for the log
    /// (`x5c_mismatch`, `jwks_unavailable`).
    outcome: Result<(), &'static str>,
}

struct Fetched {
    /// The entry the assertion's `sub` named.
    client: String,
    /// That entry's cache, so that a key fetched for another list is never used.
    cache: Arc<JwksCache<ClientKey>>,
    outcome: Result<ClientKey, Unverified>,
}

impl FetchedKey {
    /// No key fetched: for a request without an assertion, or lists without `jwks_url`.
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// The outcome fetched for `client`, whose cache is `cache`.
    fn for_client(
        &self,
        client: &str,
        cache: &Arc<JwksCache<ClientKey>>,
    ) -> Option<&Result<ClientKey, Unverified>> {
        self.assertion
            .as_ref()
            .filter(|f| f.client == client && Arc::ptr_eq(&f.cache, cache))
            .map(|f| &f.outcome)
    }

    /// The bundle fetched for `client`, whose source is `source`; `None` when none was.
    fn bundle_for(
        &self,
        client: &str,
        source: &crate::client_spiffe::BundleSource,
    ) -> Option<&Result<Arc<crate::client_spiffe::Bundle>, &'static str>> {
        self.bundles
            .iter()
            .find(|f| f.client == client && f.source.is(source))
            .map(|f| &f.outcome)
    }

    /// How many lookups of a certificate were made: key sets and bundles.
    fn lookups(&self) -> usize {
        self.certs.len() + self.bundles.iter().filter(|b| b.looked_up).count()
    }

    /// The outcome of the lookup of the certificate with SHA-256 `sha256` in the key set of
    /// `client`, whose cache is `cache`; `None` when none was made.
    fn cert_for(
        &self,
        client: &str,
        cache: &Arc<JwksCache<ClientKey>>,
        sha256: &[u8; 32],
    ) -> Option<Result<(), &'static str>> {
        self.certs
            .iter()
            .find(|f| f.client == client && Arc::ptr_eq(&f.cache, cache) && &f.sha256 == sha256)
            .map(|f| f.outcome)
    }
}

/// The key of `keys` an assertion with header `kid` and `alg` is checked with, the same for
/// inline and fetched keys: the key the `kid` names, or without a `kid` the set's only key;
/// it must be a key of `alg`. `Ok(None)`: the `kid` names none of the keys (for fetched keys,
/// worth one refetch).
fn pick_key<'a>(
    keys: &'a [ClientKey],
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<Option<&'a ClientKey>, Unverified> {
    let key = match kid {
        None => match keys {
            [only] => only,
            _ => return Err(Unverified::UnknownKid),
        },
        Some(kid) => match keys.iter().find(|k| k.kid.as_deref() == Some(kid)) {
            Some(k) => k,
            None => return Ok(None),
        },
    };
    if key.alg != alg {
        return Err(Unverified::KeyAlgMismatch);
    }
    Ok(Some(key))
}

/// The keys of a fetched client JWK Set: [`parse_client_jwk_set`] with `skip_foreign`, so a
/// key the server cannot use is left out instead of refusing the set.
fn parse_fetched_client_jwks(doc: &Value, label: &str) -> Result<Vec<ClientKey>, String> {
    parse_client_jwk_set(doc, Some(label), false)
        .map_err(|e| format!("the client's key set is refused: {e}"))
}

/// [`parse_fetched_client_jwks`] for an entry with `tls_client_cert_from_jwks`: each `x5c` is
/// read too ([`crate::client_x5c::parse`]), and a bad one refuses the whole set, as a key
/// whose members are not what a JWK holds does.
fn parse_fetched_client_jwks_x5c(doc: &Value, label: &str) -> Result<Vec<ClientKey>, String> {
    parse_client_jwk_set(doc, Some(label), true)
        .map_err(|e| format!("the client's key set is refused: {e}"))
}

/// What an assertion's header and payload say before any key is looked up, once the checks
/// that do not depend on the client have passed (steps 1 to 3 of
/// [`Clients::verify_assertion`]).
struct Unverifiable<'a> {
    sub: &'a str,
    alg: Algorithm,
    kid: Option<&'a str>,
}

/// What a client assertion must satisfy beyond its signature: the server's issuer identifier
/// as `aud`, the most an `exp` may lie ahead, and the clock skew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionPolicy {
    /// `[issuer] issuer`.
    pub audience: String,
    /// `[token] client_assertion_max_lifetime_seconds`.
    pub max_lifetime_seconds: i64,
    /// `[token] client_assertion_clock_skew_seconds`.
    pub clock_skew_seconds: i64,
}

impl AssertionPolicy {
    /// The policy `config` sets.
    pub fn from_config(config: &crate::config::Config) -> Self {
        let secs = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        Self {
            audience: config.issuer.issuer.clone(),
            max_lifetime_seconds: secs(config.token.client_assertion_max_lifetime_seconds),
            clock_skew_seconds: secs(config.token.client_assertion_clock_skew_seconds),
        }
    }
}

/// The validated `[[agents]]` or `[[peps]]` list, with the assertion policy.
#[derive(Debug, Clone)]
pub struct Clients {
    kind: ClientKind,
    list: Vec<Client>,
    /// The id of each entry, to its index in `list`: an entry is looked up by its id at every
    /// authentication and for every row of [`list_sha256`], so never by a walk of the list.
    by_id: HashMap<String, usize>,
    policy: AssertionPolicy,
    /// [`DECOY_JWKS`], parsed.
    decoys: Vec<ClientKey>,
    /// The `tls_client_auth` names of the list (URI as written, DNS in lowercase), each to the
    /// index of its entry in `list`: a certificate that carries the name of another entry is
    /// refused ([`Clients::authenticate_pki`]).
    pki_names: HashMap<PkiNameKey, usize>,
    /// Whether an entry has `tls_client_crl_paths`.
    has_crls: bool,
    /// The SHA-256 of each certificate an entry of the list names in its config
    /// (`tls_client_cert_sha256`, or `x5c` in `jwks` with `tls_client_cert_from_jwks`), to the
    /// index of that entry: a certificate a fetched set registers for another entry is refused
    /// ([`Clients::authenticate_certificate`]).
    cert_index: HashMap<[u8; 32], usize>,
    /// The log of [`Clients::bound_certificate_refusal`].
    refusal_log: Arc<LogLimit>,
    /// The log of a check that finds no fetch for an entry with `jwks_url`, a caller's bug
    /// ([`Clients::verify_assertion`], [`Clients::authenticate_certificate`]).
    unfetched_log: Arc<LogLimit>,
    /// The logs of [`Clients::authenticate_pki`].
    pki_logs: Arc<PkiLogs>,
    /// Where [`Clients::authenticate_pki`] counts; `None` in tests that build a list alone.
    metrics: Option<Arc<crate::metrics::Metrics>>,
}

/// The limited logs of [`Clients::authenticate_pki`], each at most one line per
/// [`BOUND_REFUSAL_LOG_SECS`] and key: a CRL refusal by entry id and reason; and a path
/// through an intermediate the client sent without a CRL, accepted (`unchecked`) or refused
/// (`missing`), by entry id and the intermediate's subject.
#[derive(Debug, Default)]
struct PkiLogs {
    refused: KeyedLogLimit<(String, &'static str)>,
    unchecked: KeyedLogLimit<(String, Arc<str>)>,
    missing: KeyedLogLimit<(String, Arc<str>)>,
}

/// How often, at most, [`Clients::bound_certificate_refusal`] logs a refusal, in seconds.
pub(crate) const BOUND_REFUSAL_LOG_SECS: i64 = 10;

/// At most one log line per [`BOUND_REFUSAL_LOG_SECS`]: the second of the last line, and how
/// many were left out since.
#[derive(Debug, Default)]
struct LogLimit(std::sync::Mutex<(Option<i64>, u64)>);

impl LogLimit {
    /// Whether a line may be logged at `now` (Unix seconds): with the number left out before
    /// it, or `None` when this one is left out.
    fn admit(&self, now: i64) -> Option<u64> {
        admit_slot(
            &mut self.0.lock().unwrap_or_else(PoisonError::into_inner),
            now,
        )
    }
}

/// [`LogLimit::admit`] on one slot: the second of the last line, and how many were left out
/// since.
fn admit_slot(last: &mut (Option<i64>, u64), now: i64) -> Option<u64> {
    match last.0 {
        Some(at) if now >= at && now - at < BOUND_REFUSAL_LOG_SECS => {
            last.1 += 1;
            None
        }
        _ => {
            let left_out = last.1;
            *last = (Some(now), 0);
            Some(left_out)
        }
    }
}

/// Most keys a [`KeyedLogLimit`] holds a slot for.
const LOG_LIMIT_KEYS: usize = 256;

/// A [`LogLimit`] per key, for at most [`LOG_LIMIT_KEYS`] keys. When the map is full, the
/// slots whose window has passed are dropped first; a new key that still finds it full shares
/// one overflow slot with every other such key. The overflow slot's line is never written as
/// any one key's: [`Admitted::overflow`] gives its count for a line of its own. So at most
/// `LOG_LIMIT_KEYS + 1` lines go out per [`BOUND_REFUSAL_LOG_SECS`], however many keys there
/// are. Lines left out are never lost from the count: those of a dropped slot move to the
/// overflow slot, whose count is given on the next call after its window, whatever the key.
#[derive(Debug)]
struct KeyedLogLimit<K>(std::sync::Mutex<KeyedSlots<K>>);

#[derive(Debug)]
struct KeyedSlots<K> {
    slots: HashMap<K, (Option<i64>, u64)>,
    overflow: (Option<i64>, u64),
}

impl<K> Default for KeyedLogLimit<K> {
    fn default() -> Self {
        Self(std::sync::Mutex::new(KeyedSlots {
            slots: HashMap::new(),
            overflow: (None, 0),
        }))
    }
}

/// What [`KeyedLogLimit::admit`] lets through.
#[derive(Debug, Default, PartialEq, Eq)]
struct Admitted {
    /// The key's own line may be written, with the number of its lines left out before it.
    own: Option<u64>,
    /// An overflow line may be written, with the number of lines of keys without a slot of
    /// their own (or of dropped slots) left out, this call's included when it had no slot.
    /// It names no key.
    overflow: Option<u64>,
}

impl<K: std::hash::Hash + Eq> KeyedLogLimit<K> {
    /// [`LogLimit::admit`] for `key`; for a key past the cap, the shared overflow slot's.
    fn admit(&self, key: K, now: i64) -> Admitted {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let KeyedSlots { slots, overflow } = &mut *s;
        let live =
            |at: Option<i64>| at.is_some_and(|at| now >= at && now - at < BOUND_REFUSAL_LOG_SECS);
        // A count the overflow slot holds goes out once its window has passed, whatever key
        // the call is for.
        let pending = |overflow: &mut (Option<i64>, u64)| {
            (overflow.1 > 0 && !live(overflow.0))
                .then(|| admit_slot(overflow, now))
                .flatten()
        };
        if let Some(slot) = slots.get_mut(&key) {
            let own = admit_slot(slot, now);
            return Admitted {
                own,
                overflow: pending(overflow),
            };
        }
        if slots.len() >= LOG_LIMIT_KEYS {
            slots.retain(|_, (at, left_out)| {
                let keep = live(*at);
                if !keep {
                    overflow.1 += *left_out;
                }
                keep
            });
            if slots.len() >= LOG_LIMIT_KEYS {
                // This call's line is one of the overflow's: counted in, never written as its.
                overflow.1 += 1;
                let out = (!live(overflow.0))
                    .then(|| admit_slot(overflow, now))
                    .flatten();
                return Admitted {
                    own: None,
                    overflow: out,
                };
            }
        }
        let own = admit_slot(slots.entry(key).or_default(), now);
        Admitted {
            own,
            overflow: pending(overflow),
        }
    }
}

/// A key of [`Clients::pki_names`]: (`true` for a DNS name, the name).
type PkiNameKey = (bool, String);

fn pki_name_key(name: &crate::client_pki::SanName) -> PkiNameKey {
    (
        matches!(name, crate::client_pki::SanName::Dns(_)),
        name.value().to_owned(),
    )
}

/// Most keys one entry's `jwks` may hold.
pub(crate) const MAX_CLIENT_KEYS: usize = 8;
/// Most thumbprints one entry's `tls_client_cert_sha256` may hold, as for keys.
pub(crate) const MAX_CLIENT_CERTS: usize = 8;
/// Most key-set lookups of a certificate one request makes ([`Clients::fetch_certificate`]).
/// One certificate authenticates one client, so a request that authenticates needs one; an
/// AuthZEN batch can name more PEPs, and each lookup may wait for a fetch of up to 5 seconds.
pub(crate) const MAX_CERTIFICATE_LOOKUPS: usize = 2;
// An inline `jwks` registers at most one certificate per key, and the certificate check has
// `MAX_CLIENT_CERTS` slots for them.
const _: () = assert!(MAX_CLIENT_KEYS <= MAX_CLIENT_CERTS);
/// What a presented certificate's thumbprint is compared with in the slots an entry does not
/// fill, and for an unknown id: every check makes [`MAX_CLIENT_CERTS`] comparisons, so timing
/// does not tell which ids exist or how many certificates an entry lists. Never a real
/// thumbprint: its match counts for nothing.
const DECOY_CERT_SHA256: [u8; 32] = [0; 32];
/// The answer to a certificate refused by the CRL check (`reason` from
/// [`crate::client_crl::Status::reason`]).
fn crl_refusal(reason: &str) -> ApiError {
    if reason == crate::client_crl::REVOKED_LOG_REASON {
        invalid_client(
            "client_certificate_revoked",
            "the TLS client certificate, or a CA certificate in its path, is revoked by a CRL \
             of its issuer",
        )
    } else {
        invalid_client(
            "client_certificate_revocation_unknown",
            "the revocation status of the TLS client certificate is unknown: the CRL of a CA \
             in its path is stale (its nextUpdate has passed) or missing",
        )
    }
}

/// The `detail` of every refused client certificate (SR-110).
const CERT_REFUSED: &str = "unknown client, or the TLS client certificate is not one the client's \
                            entry accepts";
/// Smallest RSA modulus accepted in a client's `jwks`, in bits: `jsonwebtoken` verifies with
/// none that is smaller.
const MIN_RSA_MODULUS_BITS: usize = 2048;
/// Longest `jti` accepted in a client assertion, in bytes.
const MAX_JTI_BYTES: usize = 256;
/// Private-key and symmetric-key members of a JWK (RFC 7518 §6.2.2, §6.3.2, §6.4; RFC 8037
/// §2). None of them may appear in a client's `jwks`.
const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

impl Clients {
    /// Validate the `[[agents]]` entries.
    ///
    /// # Errors
    ///
    /// As [`Clients::from_config`].
    pub fn agents(entries: &[AgentConfig], policy: AssertionPolicy) -> anyhow::Result<Self> {
        Self::from_config(
            ClientKind::Agent,
            entries,
            policy,
            &mut HashMap::new(),
            &mut crate::client_crl::Loading::new(OffsetDateTime::now_utc()),
            &mut crate::client_spiffe::Sources::new(
                attenuo_core::clock::system_clock(),
                None,
                Vec::new(),
            ),
        )
    }

    /// Validate the `[[peps]]` entries.
    ///
    /// # Errors
    ///
    /// As [`Clients::from_config`].
    pub fn peps(entries: &[AgentConfig], policy: AssertionPolicy) -> anyhow::Result<Self> {
        Self::from_config(
            ClientKind::Pep,
            entries,
            policy,
            &mut HashMap::new(),
            &mut crate::client_crl::Loading::new(OffsetDateTime::now_utc()),
            &mut crate::client_spiffe::Sources::new(
                attenuo_core::clock::system_clock(),
                None,
                Vec::new(),
            ),
        )
    }

    /// Validate a list at startup: ids non-empty and unique; at least one of
    /// `secret_sha256` (64 hex characters), keys, either `jwks` (see
    /// [`parse_client_jwks`]) or `jwks_url` (see [`remote_keys`]), not both, and
    /// certificate settings, one of `tls_client_cert_sha256` (see [`client_cert_pins`]),
    /// `tls_client_cert_from_jwks` (see [`jwks_cert_settings`]; with `jwks`, a key with `x5c`)
    /// and `tls_client_ca_pem_path` with one name (see [`client_pki_settings`]); no
    /// certificate (a thumbprint or an inline `x5c`) and no name on two entries. A CA file is
    /// read once per path: `ca_files` holds the files already read, by path, and is shared by the agents and PEPs of one
    /// start or reload, so both lists see the same bytes. CRL files likewise, in `crls`, which
    /// also holds the time the CRLs are checked at ([`crate::client_crl`]). The SPIFFE bundle
    /// sources likewise, in `sources`, one per bundle URL ([`client_spiffe_settings`]).
    pub(crate) fn from_config(
        kind: ClientKind,
        entries: &[AgentConfig],
        policy: AssertionPolicy,
        ca_files: &mut crate::client_pki::CaFiles,
        crls: &mut crate::client_crl::Loading,
        sources: &mut crate::client_spiffe::Sources,
    ) -> anyhow::Result<Self> {
        let section = kind.section();
        check_endpoint_ids(&[(section, entries)])?;
        let mut list: Vec<Client> = Vec::with_capacity(entries.len());
        let mut by_id: HashMap<String, usize> = HashMap::with_capacity(entries.len());
        // For the entries with `jwks_url`.
        let mut clients = crate::idp::jwks::EntryClients::new(CLIENT_JWKS_FETCH_TIMEOUT);
        let mut pki_names: HashMap<PkiNameKey, usize> = HashMap::new();
        let mut cert_index: HashMap<[u8; 32], usize> = HashMap::new();
        // The `jwks_url` of each entry with `tls_client_cert_from_jwks`, normalised.
        let mut cert_urls: HashMap<String, usize> = HashMap::new();
        for a in entries {
            if a.id.is_empty() {
                anyhow::bail!("{section}: id must not be empty");
            }
            if by_id.insert(a.id.clone(), list.len()).is_some() {
                anyhow::bail!("{section}: id `{}` is listed twice", a.id);
            }
            let secret_sha256 = match &a.secret_sha256 {
                None => None,
                Some(h) => {
                    let h = h.to_ascii_lowercase();
                    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        anyhow::bail!(
                            "{section} `{}`: secret_sha256 must be 64 hex characters",
                            a.id
                        );
                    }
                    Some(h)
                }
            };
            jwks_cert_settings(section, a)?;
            let keys = match &a.jwks {
                None => Vec::new(),
                Some(text) => parse_client_jwks(text, a.tls_client_cert_from_jwks)
                    .map_err(|e| anyhow::anyhow!("{section} `{}`: jwks: {e}", a.id))?,
            };
            let x5c_sha256: Vec<[u8; 32]> = keys
                .iter()
                .filter_map(|k| k.x5c.as_ref().map(|x| *x.sha256()))
                .collect();
            if a.tls_client_cert_from_jwks && a.jwks.is_some() && x5c_sha256.is_empty() {
                anyhow::bail!(
                    "{section} `{}`: tls_client_cert_from_jwks = true needs a key with x5c in \
                     jwks: the certificate the client presents",
                    a.id
                );
            }
            let (remote, ca_pem_sha256) = match remote_keys(section, a, &mut clients)? {
                Some((cache, ca)) => (Some(Arc::new(cache)), ca),
                None => (None, None),
            };
            // One key set, one client: two entries that read their certificates from one URL
            // would each accept every certificate of it.
            if let Some(url) = a
                .jwks_url
                .as_deref()
                .filter(|_| a.tls_client_cert_from_jwks)
            {
                let key = normalised_url(url);
                if let Some(&other) = cert_urls.get(&key) {
                    anyhow::bail!(
                        "{section} `{}`: its jwks_url is also the jwks_url of `{}`, and both \
                         have tls_client_cert_from_jwks; use one key set per entry",
                        a.id,
                        list[other].id
                    );
                }
                cert_urls.insert(key, list.len());
            }
            let cert_sha256 = client_cert_pins(section, a)?;
            let spiffe = client_spiffe_settings(section, a, sources)?.map(Arc::new);
            let pki = match spiffe {
                Some(_) => None,
                None => client_pki_settings(section, a, ca_files, crls)?.map(Arc::new),
            };
            if secret_sha256.is_none()
                && keys.is_empty()
                && remote.is_none()
                && cert_sha256.is_empty()
                && pki.is_none()
                && spiffe.is_none()
            {
                anyhow::bail!(
                    "{section} `{}`: set secret_sha256, jwks or jwks_url (private_key_jwt), or \
                     tls_client_cert_sha256, tls_client_ca_pem_path or \
                     tls_client_spiffe_bundle_url (a TLS client certificate); several may be \
                     set together",
                    a.id
                );
            }
            // One name, one client: a certificate from a shared CA would otherwise
            // authenticate both entries. Names from a CA file and from a bundle count alike.
            let name = pki
                .as_ref()
                .map(|p| &p.name)
                .or(spiffe.as_ref().map(|s| &s.name));
            if let Some(name) = name {
                if let Some(&other) = pki_names.get(&pki_name_key(name)) {
                    anyhow::bail!(
                        "{section} `{}`: its {} is also the name of `{}`; one certificate name \
                         may authenticate only one client",
                        a.id,
                        name.key(),
                        list[other].id
                    );
                }
                pki_names.insert(pki_name_key(name), list.len());
            }
            // One certificate, one client: the certificate alone would otherwise not say
            // which entry it stands for. A pinned thumbprint and a certificate in `jwks` count
            // alike.
            for sha in cert_sha256.iter().chain(&x5c_sha256) {
                if let Some(&other) = cert_index.get(sha) {
                    if other == list.len() {
                        anyhow::bail!("{section} `{}`: lists the same certificate twice", a.id);
                    }
                    if a.tls_client_cert_from_jwks {
                        anyhow::bail!(
                            "{section} `{}`: a certificate in its jwks (x5c) is also one of \
                             `{}`; one certificate may authenticate only one client",
                            a.id,
                            list[other].id
                        );
                    }
                    anyhow::bail!(
                        "{section} `{}`: a tls_client_cert_sha256 value is also listed by `{}`; \
                         one certificate may authenticate only one client",
                        a.id,
                        list[other].id
                    );
                }
                cert_index.insert(*sha, list.len());
            }
            list.push(Client {
                id: a.id.clone(),
                secret_sha256,
                keys,
                remote,
                ca_pem_sha256,
                cert_sha256,
                pki,
                cert_from_jwks: a.tls_client_cert_from_jwks,
                x5c_sha256,
                spiffe,
            });
        }
        let decoys = parse_client_jwks(DECOY_JWKS, false)
            .map_err(|e| anyhow::anyhow!("the decoy client keys do not parse: {e}"))?;
        let has_crls = list
            .iter()
            .any(|c| c.pki.as_ref().is_some_and(|p| p.crls.is_some()));
        Ok(Self {
            kind,
            list,
            by_id,
            policy,
            decoys,
            pki_names,
            has_crls,
            cert_index,
            refusal_log: Arc::default(),
            unfetched_log: Arc::default(),
            pki_logs: Arc::default(),
            metrics: None,
        })
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The entries, in config order.
    pub fn iter(&self) -> impl Iterator<Item = &Client> {
        self.list.iter()
    }

    /// The assertion policy.
    pub fn policy(&self) -> &AssertionPolicy {
        &self.policy
    }

    fn find(&self, id: &str) -> Option<&Client> {
        self.list.get(*self.by_id.get(id)?)
    }

    /// The CRLs of each entry that has `tls_client_crl_paths`.
    pub(crate) fn crl_sets(&self) -> impl Iterator<Item = &crate::client_crl::CrlSet> + Clone {
        self.list
            .iter()
            .filter_map(|c| c.pki.as_ref().and_then(|p| p.crls.as_deref()))
    }

    /// The revocation check of a token bound to a certificate (`cnf.x5t#S256`) whose
    /// thumbprint matched the request's certificate `cert` ([`crate::cert_binding`]): for each
    /// agent of the token's `chain`, last hop first, whose entry in this list has
    /// `tls_client_auth` with `tls_client_crl_paths` and whose name the certificate carries
    /// ([`crate::client_pki::carries_name`]), the whole check of that entry runs again
    /// ([`crate::client_pki::verify`]: path, dates, CRLs, name; from the connection's cache
    /// while it holds). The reason of the first refusal, if any.
    ///
    /// Entries are found by the token's agents, then kept only when the certificate is that
    /// agent's: it carries the entry's `tls_client_auth_san_uri` or `tls_client_auth_san_dns`.
    /// An entry may also accept a secret or a key, and a hop that authenticated so may have
    /// used another agent's certificate on its connection (the actor of an exchange shows the
    /// subject's certificate): that entry does not decide on a certificate that is not its own.
    /// The name test reads the certificate only, and a revocation never changes its names, so
    /// a certificate checked once by an entry is checked by it on every request. When no
    /// agent's entry carries the certificate's name (the entry was removed, has no CRLs, or
    /// its name rule changed), nothing is checked here: the thumbprint decides, as without
    /// CRLs. `cert` is `None` only when the caller could not hand the certificate over:
    /// refused (`certificate_not_shown`) when an agent's entry has CRLs.
    ///
    /// A refusal is logged at info level, at most once per [`BOUND_REFUSAL_LOG_SECS`] for the
    /// list, with the number of refusals left out of the log since.
    pub(crate) fn bound_certificate_refusal(
        &self,
        chain: &attenuo_core::DelegationChain,
        cert: Option<&ClientCertificate>,
        now: OffsetDateTime,
    ) -> Option<&'static str> {
        if !self.has_crls {
            return None;
        }
        let mut seen: Vec<&str> = Vec::with_capacity(chain.hops.len());
        for hop in chain.hops.iter().rev() {
            let id = hop.agent.0.as_str();
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            let Some(client) = self.find(id) else {
                continue;
            };
            let Some(pki) = client.pki.as_ref().filter(|p| p.crls.is_some()) else {
                continue;
            };
            let reason = match cert {
                None => "certificate_not_shown",
                // Not this agent's certificate.
                Some(cert) if !crate::client_pki::carries_name(pki, cert) => continue,
                Some(cert) => match crate::client_pki::verify(pki, cert, now) {
                    Ok(()) => continue,
                    Err(why) => why.reason,
                },
            };
            if let Some(suppressed) = self.refusal_log.admit(now.unix_timestamp()) {
                tracing::info!(
                    reason,
                    client = ?client.id,
                    x5t_s256 = %cert.map(ClientCertificate::x5t_s256).unwrap_or_default(),
                    source = cert.map_or("none", |c| c.source().as_str()),
                    suppressed,
                    "certificate-bound token refused: its certificate fails its entry's check"
                );
            }
            return Some(reason);
        }
        None
    }

    /// The SHA-256 of the `ca_pem_path` file of entry `id`, as it was read when the list was
    /// built.
    fn ca_pem_sha256(&self, id: &str) -> Option<&str> {
        self.find(id).and_then(|c| c.ca_pem_sha256.as_deref())
    }

    /// Whether an entry takes its keys from a `jwks_url`, so that an assertion needs
    /// [`fetch_key`](Self::fetch_key) first. Without one, `fetch_key` does nothing.
    pub(crate) fn fetches_keys(&self) -> bool {
        self.list.iter().any(|c| c.remote.is_some())
    }

    /// Whether an entry has certificates that
    /// [`fetch_certificate`](Self::fetch_certificate) looks up (see
    /// [`fetches_certificates_of`](Self::fetches_certificates_of)).
    pub(crate) fn fetches_certificates(&self) -> bool {
        self.list
            .iter()
            .any(|c| (c.cert_from_jwks && c.remote.is_some()) || c.spiffe.is_some())
    }

    /// Whether `id` names an entry whose certificates
    /// [`fetch_certificate`](Self::fetch_certificate) looks up: one with `jwks_url` and
    /// `tls_client_cert_from_jwks`, or one with `tls_client_spiffe_bundle_url`.
    pub(crate) fn fetches_certificates_of(&self, id: &str) -> bool {
        self.find(id)
            .is_some_and(|c| (c.cert_from_jwks && c.remote.is_some()) || c.spiffe.is_some())
    }

    /// Fetch, on the async side, the key `assertion` will be checked with, when its `sub`
    /// names an entry with `jwks_url`; hand the result to
    /// [`authenticate_with`](Self::authenticate_with). Nothing is fetched for an assertion
    /// that fails a check made before the client lookup, nor for an id that is not configured
    /// with `jwks_url`, and nothing here refuses the request: the check does, at its usual
    /// step.
    pub(crate) async fn fetch_key(&self, assertion: Option<&str>) -> FetchedKey {
        let Some(assertion) = assertion.filter(|_| self.fetches_keys()) else {
            return FetchedKey::none();
        };
        let Ok((header, payload)) = peek(assertion) else {
            return FetchedKey::none();
        };
        let Ok(Unverifiable { sub, alg, kid }) = unverifiable(&header, &payload, None) else {
            return FetchedKey::none();
        };
        let Some((client, cache)) = self
            .find(sub)
            .and_then(|c| c.remote.as_ref().map(|r| (c, r)))
        else {
            return FetchedKey::none();
        };
        let found = cache
            .find(kid, |keys| match pick_key(keys, kid, alg) {
                Ok(None) => Ok(None),
                Ok(Some(k)) => Ok(Some(Ok(k.clone()))),
                Err(why) => Ok(Some(Err(why))),
            })
            .await;
        let outcome = match found {
            Ok(picked) => picked,
            Err(JwksError::Unavailable(detail)) => {
                // The cache logged the failed fetch at warn level, once; a request answered
                // with it, or with the stored failure during the backoff, is logged here at
                // debug level only. The detail names the URL: logged, never answered (SR-17).
                tracing::debug!(
                    client = ?client.id,
                    list = self.kind.section(),
                    detail = ?detail,
                    "client JWKS unavailable; assertion refused"
                );
                Err(Unverified::KeysUnavailable)
            }
            Err(JwksError::AlgMismatch { .. }) => Err(Unverified::KeyAlgMismatch),
            Err(JwksError::UnknownKid | JwksError::MissingKid) => Err(Unverified::UnknownKid),
        };
        FetchedKey {
            assertion: Some(Fetched {
                client: client.id.clone(),
                cache: Arc::clone(cache),
                outcome,
            }),
            certs: Vec::new(),
            bundles: Vec::new(),
        }
    }

    /// Fetch, on the async side, the key sets of the entries `ids` names that have
    /// `jwks_url` and `tls_client_cert_from_jwks`, and look `cert` up in each: a key whose
    /// `x5c` registers it. The outcomes go into `fetched`, for
    /// [`authenticate_with`](Self::authenticate_with). Nothing is fetched without a
    /// certificate, for an id no such entry has, or twice for one id; nothing here refuses the
    /// request: the check does, at its usual step.
    ///
    /// The lookup goes through the entry's cache ([`JwksCache::find`]): a certificate the
    /// fresh keys do not register makes one refetch, at most once per 30 seconds for the
    /// entry, so a client that publishes a new certificate can use it at once, and a caller
    /// with a certificate no set holds cannot make the server fetch more often than that.
    ///
    /// Two bounds on top: a certificate that is not usable at `now` (expired, a CA
    /// certificate, one a CA issued: [`ClientCertificate::check_usable`]) is never looked up,
    /// and one request makes at most [`MAX_CERTIFICATE_LOOKUPS`] lookups, so a request waits
    /// for at most that many fetches one after another. Both are recorded as refused, with
    /// the reason the check logs; the answer is the usual one.
    ///
    /// For an entry with `tls_client_spiffe_bundle_url`, the lookup is of the bundle to check
    /// `cert` against ([`crate::client_spiffe::BundleSource::bundle`]): fetched when it is due,
    /// and once more, at most once per 30 seconds for the source, when the certificate's issuer
    /// is not a root of the bundle in force. A certificate that does not carry the entry's
    /// `tls_client_auth_san_uri` is refused without a lookup, so it makes no fetch; nor does a
    /// certificate outside its dates make a refetch for an unknown issuer. The bundle lookups
    /// count towards [`MAX_CERTIFICATE_LOOKUPS`] with the key-set lookups.
    pub(crate) async fn fetch_certificate(
        &self,
        fetched: &mut FetchedKey,
        ids: &[&str],
        cert: Option<&ClientCertificate>,
        now: OffsetDateTime,
    ) {
        let Some(cert) = cert else {
            return;
        };
        // Checked once, and only when an id needs a lookup.
        let mut usable: Option<Result<(), &'static str>> = None;
        for id in ids {
            if let Some((client, sp)) = self
                .find(id)
                .and_then(|c| c.spiffe.as_ref().map(|s| (c, s)))
            {
                if fetched.bundle_for(&client.id, &sp.source).is_some() {
                    continue;
                }
                let carries = crate::client_pki::names(cert)
                    .uris
                    .iter()
                    .any(|n| n == sp.name.value());
                let (outcome, looked_up) = if !carries {
                    (Err("san_mismatch"), false)
                } else if fetched.lookups() >= MAX_CERTIFICATE_LOOKUPS {
                    (Err("too_many_certificate_lookups"), false)
                } else {
                    let t = now.unix_timestamp();
                    let dated = crate::client_pki::validity(cert.der().as_ref())
                        .is_some_and(|(nb, na)| nb <= t && t <= na);
                    let found = sp
                        .source
                        .bundle(t, |b| !dated || b.roots.knows_issuer(cert, t))
                        .await;
                    (found, true)
                };
                fetched.bundles.push(FetchedBundle {
                    client: client.id.clone(),
                    source: sp.source.clone(),
                    outcome,
                    looked_up,
                });
                continue;
            }
            let Some((client, cache)) = self
                .find(id)
                .filter(|c| c.cert_from_jwks)
                .and_then(|c| c.remote.as_ref().map(|r| (c, r)))
            else {
                continue;
            };
            if fetched.cert_for(&client.id, cache, cert.sha256()).is_some() {
                continue;
            }
            let usable = *usable.get_or_insert_with(|| {
                cert.check_usable(now)
                    .map_err(crate::client_cert::NotUsable::reason)
            });
            let refused = match usable {
                Err(why) => Some(why),
                Ok(()) if fetched.lookups() >= MAX_CERTIFICATE_LOOKUPS => {
                    Some("too_many_certificate_lookups")
                }
                Ok(()) => None,
            };
            if let Some(why) = refused {
                fetched.certs.push(FetchedCert {
                    client: client.id.clone(),
                    cache: Arc::clone(cache),
                    sha256: *cert.sha256(),
                    outcome: Err(why),
                });
                continue;
            }
            let found = cache
                .find(None, |keys| {
                    Ok(keys
                        .iter()
                        .any(|k| k.x5c.as_ref().is_some_and(|x| x.is(cert)))
                        .then_some(()))
                })
                .await;
            let outcome = match found {
                Ok(()) => Ok(()),
                Err(JwksError::Unavailable(detail)) => {
                    // Logged at warn level by the cache, once per failed fetch (SR-17).
                    tracing::debug!(
                        client = ?client.id,
                        list = self.kind.section(),
                        detail = ?detail,
                        "client JWKS unavailable; TLS client certificate refused"
                    );
                    Err("jwks_unavailable")
                }
                Err(_) => Err("x5c_mismatch"),
            };
            fetched.certs.push(FetchedCert {
                client: client.id.clone(),
                cache: Arc::clone(cache),
                sha256: *cert.sha256(),
                outcome,
            });
        }
    }

    /// Verify `assertion` against the decoy key of `alg` and throw the outcome away: the work
    /// a refusal without a key of the client to verify with does instead (SR-110).
    fn decoy_verify(&self, alg: Algorithm, assertion: &str) {
        if let Some(decoy) = self.decoys.iter().find(|k| k.alg == alg) {
            let outcome = jsonwebtoken::decode::<Map<String, Value>>(
                assertion,
                &decoy.key,
                &signature_only(alg),
            );
            std::hint::black_box(outcome.is_ok());
        }
    }

    /// Authenticate a client by whichever credential the request carries; see the module
    /// docs. `body_id` / `body_secret` are the body fields ([`ClientKind`] names them),
    /// `assertion` the `client_assertion` taken by [`take_client_assertion`].
    ///
    /// Sub-codes: `client_auth_missing`, `multiple_client_auth`, `malformed_client_auth`,
    /// `client_authentication_failed`, `no_agents_configured` / `no_peps_configured`, and the
    /// `client_assertion_*` codes of [`AssertionError`]. The assertion's single use is recorded
    /// only by [`Authenticated::commit`].
    pub(crate) fn authenticate(
        &self,
        headers: &HeaderMap,
        body_id: Option<&str>,
        body_secret: Option<&str>,
        assertion: Option<&str>,
        cert: Option<&ClientCertificate>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        self.authenticate_with(
            headers,
            body_id,
            body_secret,
            assertion,
            &FetchedKey::none(),
            cert,
            now,
        )
    }

    /// [`authenticate`](Self::authenticate) with the key [`fetch_key`](Self::fetch_key)
    /// fetched for `assertion`. Without it, an assertion of an entry with `jwks_url` is
    /// refused. `cert` is the client certificate of the request's TLS connection, as the
    /// accept loop attached it ([`ClientCertificate`]); it authenticates only a request that
    /// carries no other credential and names the client in the id field.
    ///
    /// A refusal carries a [`crate::failed_auth::FailedClient`], which the failed sign-in
    /// counters and log read from the answer.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authenticate_with(
        &self,
        headers: &HeaderMap,
        body_id: Option<&str>,
        body_secret: Option<&str>,
        assertion: Option<&str>,
        fetched: &FetchedKey,
        cert: Option<&ClientCertificate>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        self.authenticate_unmarked(headers, body_id, body_secret, assertion, fetched, cert, now)
            .map_err(|e| {
                let failed = self.failure(headers, body_id, body_secret, assertion, cert, &e);
                e.with_failed_client(failed)
            })
    }

    /// What [`authenticate_with`](Self::authenticate_with) refused, `e`, as the failed sign-in
    /// counters and log see it: the kind of credential, the code, and the id the request named
    /// (the id field, else the Basic credentials' id).
    fn failure(
        &self,
        headers: &HeaderMap,
        body_id: Option<&str>,
        body_secret: Option<&str>,
        assertion: Option<&str>,
        cert: Option<&ClientCertificate>,
        e: &ApiError,
    ) -> crate::failed_auth::FailedClient {
        use crate::metrics::ClientAuthFailure as Why;
        let basic = basic_credentials(headers).ok().flatten();
        let id = body_id.or(basic.as_ref().map(|(id, _)| id.as_str()));
        let code = e.description.unwrap_or("invalid_client");
        let reason = match code {
            "multiple_client_auth" | "malformed_client_auth" => Why::Malformed,
            "client_auth_missing" => Why::Missing,
            "no_agents_configured" | "no_peps_configured" => Why::NotConfigured,
            _ if e.status == StatusCode::BAD_REQUEST => Why::Malformed,
            _ if assertion.is_some() => Why::Assertion,
            _ if basic.is_some() || body_secret.is_some() => Why::Secret,
            _ if cert.is_some() && body_id.is_some() => Why::Certificate,
            _ => Why::Missing,
        };
        let known = id.is_some_and(|i| self.find(i).is_some());
        crate::failed_auth::FailedClient::new(self.kind, reason, code, id, known)
    }

    /// [`authenticate_with`](Self::authenticate_with) without the mark of a refusal.
    #[allow(clippy::too_many_arguments)]
    fn authenticate_unmarked(
        &self,
        headers: &HeaderMap,
        body_id: Option<&str>,
        body_secret: Option<&str>,
        assertion: Option<&str>,
        fetched: &FetchedKey,
        cert: Option<&ClientCertificate>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        let kind = self.kind;
        let (id_field, secret_field) = kind.fields();
        let basic = basic_credentials(headers)?;
        if cert.is_some() && (assertion.is_some() || basic.is_some() || body_secret.is_some()) {
            tracing::debug!(
                list = kind.section(),
                "the request carries a client credential: its TLS client certificate is not used \
                 to authenticate it"
            );
        }
        if let Some(assertion) = assertion {
            if basic.is_some() || body_secret.is_some() {
                return Err(invalid_request(
                    "multiple_client_auth",
                    "use either a client secret or client_assertion, not both (RFC 6749 §2.3)",
                ));
            }
            if self.is_empty() {
                return Err(invalid_client(
                    kind.none_configured(),
                    format!("no {} are configured", kind.section()),
                ));
            }
            let v = self.verify_assertion(assertion, body_id, fetched, now)?;
            return Ok(Authenticated {
                id: v.client,
                method: ClientMethod::PrivateKeyJwt,
                replay: Some((v.used, v.replay_until)),
                client_cert: None,
                cert_registered: None,
                spiffe_bundle: None,
            });
        }
        let (id, secret) = match (basic, body_secret) {
            (Some(_), Some(_)) => {
                return Err(invalid_request(
                    "multiple_client_auth",
                    format!("use either HTTP Basic or {secret_field} in the body, not both"),
                ))
            }
            (Some((id, secret)), None) => {
                if body_id.is_some_and(|c| c != id) {
                    return Err(invalid_client(
                        "client_authentication_failed",
                        format!("{id_field} differs from the Basic credentials"),
                    ));
                }
                (id, secret)
            }
            (None, Some(secret)) => match body_id {
                Some(id) => (id.to_owned(), secret.to_owned()),
                None => {
                    return Err(invalid_client(
                        "client_auth_missing",
                        format!("{id_field} is required"),
                    ))
                }
            },
            (None, None) => {
                if let (Some(id), Some(cert)) = (body_id, cert) {
                    return self.authenticate_certificate(id, cert, fetched, now);
                }
                return Err(invalid_client(
                    "client_auth_missing",
                    format!(
                        "client authentication is required (HTTP Basic, {id_field} and \
                         {secret_field}, or client_assertion)"
                    ),
                ));
            }
        };
        if self.is_empty() {
            return Err(invalid_client(
                kind.none_configured(),
                format!("no {} are configured", kind.section()),
            ));
        }
        let presented = hex::encode(Sha256::digest(secret.as_bytes()));
        let known = self.find(&id);
        // Compare against something even for unknown ids and for entries without a secret, so
        // timing does not reveal which exist or how they authenticate.
        let expected = known
            .and_then(|a| a.secret_sha256.as_deref())
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
        let ok = constant_time_eq(presented.as_bytes(), expected.as_bytes());
        match known {
            Some(a) if ok && a.secret_sha256.is_some() => Ok(Authenticated {
                id: a.id.clone(),
                method: ClientMethod::Secret,
                replay: None,
                client_cert: None,
                cert_registered: None,
                spiffe_bundle: None,
            }),
            _ => Err(invalid_client(
                "client_authentication_failed",
                "unknown client or wrong secret",
            )),
        }
    }

    /// Authenticate client `id` by the TLS client certificate `cert` (RFC 8705 §2.2): its
    /// thumbprint is one of the entry's `tls_client_cert_sha256`, or, with
    /// `tls_client_cert_from_jwks`, it is the first certificate of the `x5c` of a key of the
    /// entry's `jwks` (the thumbprint, then the DER bytes) or of the key set `fetched` holds
    /// for its `jwks_url` ([`Clients::fetch_certificate`]); and it is usable at `now`
    /// ([`ClientCertificate::check_usable`]), the one check for both. The certificate's own
    /// check runs first, whatever `id` names, and the thumbprint is compared with
    /// [`MAX_CLIENT_CERTS`] values in constant time (the entry's, then
    /// [`DECOY_CERT_SHA256`]), so the work does not depend on the id. Every refusal is the
    /// same answer, `client_authentication_failed` with the same `detail`; the reason
    /// (`unknown_client`, `no_certificate_settings`, `thumbprint_mismatch`, `x5c_mismatch`,
    /// `jwks_unavailable`, `jwks_not_fetched`, `certificate_of_another_client`,
    /// `too_many_certificate_lookups`, `certificate_expired`, `certificate_not_yet_valid`,
    /// `certificate_not_usable`) goes to
    /// the debug log only (SR-110).
    ///
    /// A certificate a fetched set registers is still refused when the config gives it to
    /// another entry of the list (its pin, or an `x5c` of its `jwks`): one certificate never
    /// authenticates two clients that the config tells apart.
    ///
    /// An entry with `tls_client_ca_pem_path` is checked by
    /// [`authenticate_pki`](Self::authenticate_pki) instead. That check takes longer than a
    /// refusal here, so timing can tell an id with CA settings from other ids; ids are not
    /// secret, and the answer is the same. An entry with `jwks_url` and
    /// `tls_client_cert_from_jwks` may have made a fetch before this check; that too can be
    /// told by timing.
    fn authenticate_certificate(
        &self,
        id: &str,
        cert: &ClientCertificate,
        fetched: &FetchedKey,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        if self.is_empty() {
            return Err(invalid_client(
                self.kind.none_configured(),
                format!("no {} are configured", self.kind.section()),
            ));
        }
        let known = self.find(id);
        if let Some((c, pki)) = known.and_then(|c| c.pki.as_ref().map(|p| (c, p))) {
            return self.authenticate_pki(c, pki, cert, now);
        }
        if let Some((c, sp)) = known.and_then(|c| c.spiffe.as_ref().map(|s| (c, s))) {
            return self.authenticate_spiffe(c, sp, cert, fetched, now);
        }
        let usable = cert.check_usable(now);
        // An entry has pins or certificates in `jwks`, never both.
        let pins = known.map_or(&[][..], |c| {
            if c.cert_from_jwks {
                c.x5c_sha256.as_slice()
            } else {
                c.cert_sha256.as_slice()
            }
        });
        let mut matched = false;
        for i in 0..MAX_CLIENT_CERTS {
            let (pin, real) = match pins.get(i) {
                Some(p) => (p, true),
                None => (&DECOY_CERT_SHA256, false),
            };
            matched |= constant_time_eq(pin, cert.sha256()) & real;
        }
        // Where the certificate is registered, for the audit record: `jwks` or `jwks_url`.
        let mut registered = None;
        let found: Result<(), &'static str> = match known {
            None => Err("unknown_client"),
            Some(c) if !c.cert_from_jwks && c.cert_sha256.is_empty() => {
                Err("no_certificate_settings")
            }
            Some(c) if !c.cert_from_jwks => {
                if matched {
                    Ok(())
                } else {
                    Err("thumbprint_mismatch")
                }
            }
            Some(c) => match &c.remote {
                None => {
                    // The thumbprint, then the bytes: the certificate is the `x5c`'s, byte
                    // for byte.
                    let same = c
                        .keys
                        .iter()
                        .any(|k| k.x5c.as_ref().is_some_and(|x| x.is(cert)));
                    registered = Some("jwks");
                    if matched && same {
                        Ok(())
                    } else {
                        Err("x5c_mismatch")
                    }
                }
                Some(cache) => {
                    registered = Some("jwks_url");
                    match fetched.cert_for(&c.id, cache, cert.sha256()) {
                        None => {
                            // A caller that did not run `fetch_certificate` first: fail closed.
                            if let Some(suppressed) = self.unfetched_log.admit(now.unix_timestamp())
                            {
                                tracing::warn!(
                                    client = ?c.id,
                                    suppressed,
                                    "TLS client certificate checked without fetching the \
                                     client's keys"
                                );
                            }
                            Err("jwks_not_fetched")
                        }
                        Some(Err(why)) => Err(why),
                        Some(Ok(())) => match self.cert_index.get(cert.sha256()) {
                            Some(&i) if self.list[i].id != c.id => {
                                Err("certificate_of_another_client")
                            }
                            _ => Ok(()),
                        },
                    }
                }
            },
        };
        let refused = match (found, usable) {
            (Err(why), _) => Some(why),
            (Ok(()), Err(why)) => Some(why.reason()),
            (Ok(()), Ok(())) => None,
        };
        match (refused, known) {
            (None, Some(c)) => Ok(Authenticated {
                id: c.id.clone(),
                method: ClientMethod::SelfSignedTls,
                replay: None,
                client_cert: Some(cert.clone()),
                cert_registered: registered,
                spiffe_bundle: None,
            }),
            (why, _) => {
                tracing::debug!(
                    reason = why.unwrap_or("unknown_client"),
                    client = ?id,
                    list = self.kind.section(),
                    x5t_s256 = %cert.x5t_s256(),
                    source = cert.source().as_str(),
                    "TLS client certificate refused"
                );
                Err(invalid_client("client_authentication_failed", CERT_REFUSED))
            }
        }
    }

    /// Authenticate entry `c` by the TLS client certificate `cert` issued by one of its CAs
    /// (RFC 8705 §2.1, [`crate::client_pki::verify`]). A refusal is the answer of every other
    /// refused certificate; the reason (`too_many_intermediates`, `certificate_not_usable`,
    /// `certificate_expired`, `certificate_not_yet_valid`, `chain_invalid`, `uri_san_count`,
    /// `san_mismatch`, `certificate_names_several_clients`) and the certificate's names,
    /// escaped, go to the debug log only (SR-110, SR-18).
    ///
    /// A certificate whose path and name are good is still refused when it also carries the
    /// `tls_client_auth_san_uri` or `tls_client_auth_san_dns` of another entry of this list:
    /// one certificate never authenticates two clients of a list. (An agent and a PEP may
    /// share a name: they are told apart by the endpoint.) The work is one lookup per name of
    /// the certificate.
    fn authenticate_pki(
        &self,
        c: &Client,
        pki: &Pki,
        cert: &ClientCertificate,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        let outcome = crate::client_pki::verify_accepted(pki, cert, now).and_then(|accepted| {
            let names = crate::client_pki::names(cert);
            let keys = names
                .uris
                .iter()
                .map(|n| (false, n))
                .chain(names.dns.iter().map(|n| (true, n)));
            for (dns, name) in keys {
                if let Some(&i) = self.pki_names.get(&(dns, name.clone())) {
                    if self.list[i].id != c.id {
                        return Err(crate::client_pki::Refused {
                            reason: "certificate_names_several_clients",
                            names: vec![format!("{} is the name of {:?}", name, self.list[i].id)],
                            uncovered: Vec::new(),
                        });
                    }
                }
            }
            Ok(accepted)
        });
        match outcome {
            Ok(accepted) => {
                if !accepted.unchecked.is_empty() {
                    self.note_unchecked(c, cert, &accepted.unchecked, now);
                }
                Ok(Authenticated {
                    id: c.id.clone(),
                    method: ClientMethod::Tls,
                    replay: None,
                    client_cert: Some(cert.clone()),
                    cert_registered: None,
                    spiffe_bundle: None,
                })
            }
            // Told apart only for a certificate whose path and name are this entry's
            // (`crate::client_pki::verify`): the caller holds the key of this client's
            // certificate, so the answer tells it nothing about other clients.
            // At most one line per entry and reason per BOUND_REFUSAL_LOG_SECS: a client can
            // repeat a refused request at will.
            // A client-sent intermediate without a CRL under "refuse": a warning that names it
            // and says what to do, since the start could not.
            Err(why) if !why.uncovered.is_empty() => {
                for issuer in &why.uncovered {
                    let key = (c.id.clone(), issuer.clone());
                    let Some(suppressed) =
                        self.pki_admit(&self.pki_logs.missing, key, now, "crl_missing_issuer")
                    else {
                        continue;
                    };
                    tracing::warn!(
                        reason = why.reason,
                        client = ?c.id,
                        list = self.kind.section(),
                        issuer = %issuer,
                        issuers_without_crl = why.uncovered.len(),
                        x5t_s256 = %cert.x5t_s256(),
                        source = cert.source().as_str(),
                        suppressed,
                        "TLS client certificate refused: the intermediate CA the client sent has \
                         no CRL in tls_client_crl_paths, and tls_client_crl_missing = \"refuse\" \
                         (the default). List its CRL and add its certificate to \
                         tls_client_crl_issuer_pem_path, or set tls_client_crl_missing = \
                         \"allow\" to accept such certificates with no revocation check"
                    );
                }
                Err(crl_refusal(why.reason))
            }
            Err(why) if crate::client_crl::revocation_reason(why.reason) => {
                let key = (c.id.clone(), why.reason);
                if let Some(suppressed) =
                    self.pki_admit(&self.pki_logs.refused, key, now, "crl_refusal")
                {
                    tracing::info!(
                        reason = why.reason,
                        client = ?c.id,
                        list = self.kind.section(),
                        x5t_s256 = %cert.x5t_s256(),
                        source = cert.source().as_str(),
                        suppressed,
                        "TLS client certificate refused by its CRLs"
                    );
                }
                Err(crl_refusal(why.reason))
            }
            Err(why) => {
                tracing::debug!(
                    reason = why.reason,
                    client = ?c.id,
                    list = self.kind.section(),
                    x5t_s256 = %cert.x5t_s256(),
                    source = cert.source().as_str(),
                    names = ?why.names,
                    "TLS client certificate refused"
                );
                Err(invalid_client("client_authentication_failed", CERT_REFUSED))
            }
        }
    }

    /// Authenticate entry `c`, with `tls_client_spiffe_bundle_url`, by the TLS client
    /// certificate `cert`: [`authenticate_pki`](Self::authenticate_pki) with the roots of the
    /// bundle `fetched` holds for the entry ([`Clients::fetch_certificate`]) as its CAs, after
    /// one more name rule: the certificate's one URI name, when it is a SPIFFE ID, is in the
    /// bundle's trust domain. Without a bundle that may be used (none fetched yet, the last
    /// good one past its maximum age, or no lookup made) the certificate is refused, and so it
    /// is when no root of the bundle is within its dates. Every refusal is the one answer; the
    /// reason (`spiffe_bundle_unavailable`, `spiffe_bundle_expired`,
    /// `spiffe_bundle_roots_expired`, `spiffe_bundle_not_fetched`, `spiffe_trust_domain_mismatch`,
    /// and those of `authenticate_pki`) goes to the debug log only.
    fn authenticate_spiffe(
        &self,
        c: &Client,
        sp: &Spiffe,
        cert: &ClientCertificate,
        fetched: &FetchedKey,
        now: OffsetDateTime,
    ) -> Result<Authenticated, ApiError> {
        let td = &sp.source.inner.trust_domain;
        let bundle = match fetched.bundle_for(&c.id, &sp.source) {
            None => {
                // A caller that did not run `fetch_certificate` first: fail closed.
                if let Some(suppressed) = self.unfetched_log.admit(now.unix_timestamp()) {
                    tracing::warn!(
                        client = ?c.id,
                        suppressed,
                        "TLS client certificate checked without fetching the SPIFFE bundle"
                    );
                }
                Err("spiffe_bundle_not_fetched")
            }
            Some(Err(why)) => Err(*why),
            Some(Ok(b)) => {
                let uris = &crate::client_pki::names(cert).uris;
                match uris.as_slice() {
                    [one] if crate::actor::parse_spiffe_id(one).is_some_and(|(t, _)| t != *td) => {
                        Err("spiffe_trust_domain_mismatch")
                    }
                    _ => Ok(b.clone()),
                }
            }
        };
        let bundle = match bundle {
            Ok(b) => b,
            Err(why) => {
                tracing::debug!(
                    reason = why,
                    client = ?c.id,
                    list = self.kind.section(),
                    trust_domain = %td,
                    x5t_s256 = %cert.x5t_s256(),
                    source = cert.source().as_str(),
                    "TLS client certificate refused"
                );
                return Err(invalid_client("client_authentication_failed", CERT_REFUSED));
            }
        };
        // The roots within their dates now: rustls-webpki does not check a trust anchor's
        // dates. A new set is a new `Arc`, so no answer cached for the old one is used.
        let Some(ca) = bundle.roots.in_date(now.unix_timestamp()) else {
            tracing::debug!(
                reason = crate::client_spiffe::ROOTS_OUT_OF_DATE,
                client = ?c.id,
                list = self.kind.section(),
                trust_domain = %td,
                x5t_s256 = %cert.x5t_s256(),
                source = cert.source().as_str(),
                "TLS client certificate refused"
            );
            return Err(invalid_client("client_authentication_failed", CERT_REFUSED));
        };
        let pki = Pki {
            ca_path: std::path::PathBuf::from(format!("spiffe bundle of {td}")),
            ca,
            name: sp.name.clone(),
            crls: None,
        };
        let mut ok = self.authenticate_pki(c, &pki, cert, now)?;
        ok.spiffe_bundle = Some((bundle.roots.sha256().to_owned(), bundle.sequence));
        Ok(ok)
    }

    /// [`KeyedLogLimit::admit`] of `limit` for `key`: the number of the key's lines left out
    /// when its own line may be written. An overflow line, when one is due, is written here,
    /// naming no client: `what` says which lines it counts.
    fn pki_admit<K: std::hash::Hash + Eq>(
        &self,
        limit: &KeyedLogLimit<K>,
        key: K,
        now: OffsetDateTime,
        what: &'static str,
    ) -> Option<u64> {
        let a = limit.admit(key, now.unix_timestamp());
        if let Some(left_out) = a.overflow {
            tracing::warn!(
                list = self.kind.section(),
                lines = what,
                overflow = true,
                left_out,
                "TLS client certificate log lines of other clients left out: more clients or \
                 issuers than the log limit keeps apart"
            );
        }
        a.own
    }

    /// A certificate of entry `c` was accepted through `issuers`, intermediate CAs the client
    /// sent that have no CRL in the entry, under `tls_client_crl_missing = "allow"`: counted
    /// once in `client_certificate_crl_unchecked_total`, and logged at warning level for each
    /// issuer, at most once per [`BOUND_REFUSAL_LOG_SECS`] for the entry and that issuer.
    ///
    /// Only client authentication counts and warns. The check of a certificate-bound token
    /// ([`Clients::bound_certificate_refusal`]) runs again on each later use of the token and
    /// is not counted, so the metric counts authentications, not uses of their tokens.
    fn note_unchecked(
        &self,
        c: &Client,
        cert: &ClientCertificate,
        issuers: &[Arc<str>],
        now: OffsetDateTime,
    ) {
        if let Some(m) = &self.metrics {
            m.client_certificate_crl_unchecked(self.kind == ClientKind::Pep);
        }
        for issuer in issuers {
            let key = (c.id.clone(), issuer.clone());
            let Some(suppressed) =
                self.pki_admit(&self.pki_logs.unchecked, key, now, "crl_unchecked_issuer")
            else {
                continue;
            };
            tracing::warn!(
                client = ?c.id,
                list = self.kind.section(),
                issuer = %issuer,
                issuers_without_crl = issuers.len(),
                source = cert.source().as_str(),
                suppressed,
                "TLS client certificate accepted with no revocation check: the intermediate CA \
                 the client sent has no CRL in tls_client_crl_paths, and tls_client_crl_missing \
                 = \"allow\", so certificates of that issuer are not checked for revocation. \
                 List its CRL and add its certificate to tls_client_crl_issuer_pem_path"
            );
        }
    }

    /// Verify a `private_key_jwt` client assertion (RFC 7523 §3), in this order:
    ///
    /// 1. Three base64url JSON parts; a header with `crit` (RFC 7515 section 4.1.11: this
    ///    server understands no extension) and a header `typ` naming another kind of token (a
    ///    delegation token, an approval token, a DPoP proof, an ID-JAG, an access token, a
    ///    Workload Authorization Grant) are refused.
    /// 2. `iss` and `sub` are non-empty strings and equal, and equal the request's
    ///    `client_id` (`pep_id`) when it names one.
    /// 3. `alg` is in [`CLIENT_ASSERTION_ALGS`] (never `none` or an HMAC), and `kid`, when
    ///    present, is a string. These are server-wide, checked before the client is looked up.
    /// 4. `sub` names an entry with keys; the key is the one with the header's `kid`, or the
    ///    entry's only key when there is no `kid`; the key is for that `alg`; and the
    ///    signature verifies with it. For an entry with `jwks_url` the key is the one `fetched`
    ///    holds ([`Clients::fetch_key`]), chosen by the same rule from the fetched set; a set
    ///    that could not be fetched is a failure of this step too. Every failure of this step is the same answer,
    ///    `client_authentication_failed` as for a wrong secret, with the same `detail`, so a
    ///    caller that holds no key of the client cannot tell an unknown id, an id without
    ///    keys, an unknown `kid` or a key of another algorithm from a bad signature (SR-110);
    ///    the failures that have no key to verify with verify against a decoy key instead
    ///    ([`DECOY_JWKS`]). The reason is logged at debug level.
    /// 5. `aud` is the server's issuer identifier (`[issuer] issuer`): a string equal to it,
    ///    or a non-empty array whose every element equals it. The token endpoint URL and any
    ///    other value are refused.
    /// 6. `exp` is required, not past (with the skew), and at most
    ///    `client_assertion_max_lifetime_seconds` (plus the skew) ahead; `nbf` and `iat`, when
    ///    present, are numbers and not in the future (with the skew).
    /// 7. `jti` is a required non-empty string of at most 256 bytes.
    pub(crate) fn verify_assertion(
        &self,
        assertion: &str,
        body_id: Option<&str>,
        fetched: &FetchedKey,
        now: OffsetDateTime,
    ) -> Result<VerifiedAssertion, AssertionError> {
        let (header, payload) = peek(assertion)?;
        let Unverifiable { sub, alg, kid } = unverifiable(&header, &payload, body_id)?;

        // From here until the signature has verified, every refusal is the same answer
        // (`client_authentication_failed`, as for a wrong secret), and one that has no key of
        // the client to verify with verifies against a decoy key of the same algorithm, so that
        // an unknown id, an id without keys, an unknown `kid` and a key of another algorithm
        // cost a signature verification like a bad signature does (SR-110). The specific
        // reason goes to the debug log only.
        let refuse = |why: Unverified| {
            self.decoy_verify(alg, assertion);
            AssertionError::NotAuthenticated(why)
        };
        let Some(client) = self.find(sub) else {
            return Err(refuse(Unverified::UnknownClient));
        };
        if !client.has_keys() {
            return Err(refuse(Unverified::NoKeys));
        }
        let key = match &client.remote {
            None => match pick_key(&client.keys, kid, alg) {
                Ok(Some(k)) => k,
                Ok(None) => return Err(refuse(Unverified::UnknownKid)),
                Err(why) => return Err(refuse(why)),
            },
            Some(cache) => match fetched.for_client(&client.id, cache) {
                Some(Ok(k)) => k,
                Some(Err(why)) => return Err(refuse(*why)),
                None => {
                    // A caller that did not run `fetch_key` first: fail closed.
                    if let Some(suppressed) = self.unfetched_log.admit(now.unix_timestamp()) {
                        tracing::warn!(
                            client = ?client.id,
                            suppressed,
                            "client assertion checked without fetching the client's keys"
                        );
                    }
                    return Err(refuse(Unverified::KeysUnavailable));
                }
            },
        };

        let claims = jsonwebtoken::decode::<Map<String, Value>>(
            assertion,
            &key.key,
            &signature_only(key.alg),
        )
        .map_err(|_| AssertionError::NotAuthenticated(Unverified::BadSignature))?
        .claims;
        // The verified payload is the one peeked at; `iss` and `sub` were checked on it.

        let p = &self.policy;
        let aud_ok = match claims.get("aud") {
            Some(Value::String(a)) => *a == p.audience,
            Some(Value::Array(list)) => {
                !list.is_empty() && list.iter().all(|a| a.as_str() == Some(p.audience.as_str()))
            }
            _ => false,
        };
        if !aud_ok {
            return Err(AssertionError::AudienceMismatch);
        }
        let now = now.unix_timestamp();
        let skew = p.clock_skew_seconds;
        let exp =
            crate::idp::numeric_date(&claims, "exp").ok_or(AssertionError::MissingClaim("exp"))?;
        if now >= exp.saturating_add(skew) {
            return Err(AssertionError::Expired);
        }
        if exp
            > now
                .saturating_add(p.max_lifetime_seconds)
                .saturating_add(skew)
        {
            return Err(AssertionError::LifetimeTooLong);
        }
        for name in ["nbf", "iat"] {
            let at = crate::idp::optional_numeric_date(&claims, name)
                .map_err(|crate::idp::NotANumericDate| AssertionError::MissingClaim(name))?;
            if at.is_some_and(|t| t > now.saturating_add(skew)) {
                return Err(AssertionError::NotYetValid);
            }
        }
        let jti = match claims.get("jti").and_then(Value::as_str) {
            Some(j) if !j.is_empty() && j.len() <= MAX_JTI_BYTES => j,
            Some(j) if !j.is_empty() => return Err(AssertionError::Malformed("jti is too long")),
            _ => return Err(AssertionError::MissingClaim("jti")),
        };
        Ok(VerifiedAssertion {
            client: client.id.clone(),
            used: UsedAssertion {
                kind: self.kind,
                client: client.id.clone(),
                jti: jti.to_owned(),
            },
            replay_until: exp.saturating_add(skew),
        })
    }
}

/// `url` as the URL parser writes it, without a fragment: scheme and host in lower case, no
/// default port, `.` and `..` segments resolved. A URL that does not parse (refused elsewhere)
/// is kept as written.
pub(crate) fn normalised_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut u) => {
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => url.to_owned(),
    }
}

/// The rules of `tls_client_cert_from_jwks = true`: the entry has `jwks` or `jwks_url` (the
/// key set that registers its certificates), and neither `tls_client_cert_sha256` nor
/// `tls_client_ca_pem_path`, so that one place says which certificates are in force. Nothing
/// to check when it is off.
fn jwks_cert_settings(section: &str, a: &AgentConfig) -> anyhow::Result<()> {
    if !a.tls_client_cert_from_jwks {
        return Ok(());
    }
    let fail = |msg: &str| anyhow::anyhow!("{section} `{}`: {msg}", a.id);
    if a.jwks.is_none() && a.jwks_url.is_none() {
        return Err(fail(
            "tls_client_cert_from_jwks = true needs jwks or jwks_url: the key set whose x5c \
             certificates the client presents",
        ));
    }
    if a.tls_client_cert_sha256.is_some() {
        return Err(fail(
            "set tls_client_cert_sha256 or tls_client_cert_from_jwks, not both: an entry \
             checks client certificates one way",
        ));
    }
    if a.tls_client_ca_pem_path.is_some()
        || a.tls_client_auth_san_uri.is_some()
        || a.tls_client_auth_san_dns.is_some()
    {
        return Err(fail(
            "set tls_client_cert_from_jwks (self-signed certificates in the key set) or \
             tls_client_ca_pem_path (certificates from a CA), not both: an entry checks client \
             certificates one way",
        ));
    }
    // Removing a certificate from the set is how it is revoked, and the set is kept this long.
    if a.jwks_ttl_seconds
        .is_some_and(|t| t > MAX_CERT_JWKS_TTL_SECONDS)
    {
        return Err(fail(&format!(
            "jwks_ttl_seconds may be at most {MAX_CERT_JWKS_TTL_SECONDS} (one day) with \
             tls_client_cert_from_jwks = true: a certificate removed from the set works until \
             the set is fetched again"
        )));
    }
    Ok(())
}

/// The longest `jwks_ttl_seconds` of an entry with `tls_client_cert_from_jwks`: one day.
pub(crate) const MAX_CERT_JWKS_TTL_SECONDS: u64 = 86_400;

/// The entry's `tls_client_cert_sha256`, decoded: 1 to [`MAX_CLIENT_CERTS`] values, each
/// exactly 64 lowercase hex characters (the SHA-256 of a certificate's DER bytes, as
/// `secret_sha256` writes a digest), none listed twice. Empty when the entry has none. A
/// refusal names the entry and the problem, never a value.
fn client_cert_pins(section: &str, a: &AgentConfig) -> anyhow::Result<Vec<[u8; 32]>> {
    let Some(values) = &a.tls_client_cert_sha256 else {
        return Ok(Vec::new());
    };
    let fail = |msg: String| anyhow::anyhow!("{section} `{}`: tls_client_cert_sha256 {msg}", a.id);
    if values.is_empty() || values.len() > MAX_CLIENT_CERTS {
        return Err(fail(format!(
            "must list 1 to {MAX_CLIENT_CERTS} certificate thumbprints, not {}",
            values.len()
        )));
    }
    let mut out: Vec<[u8; 32]> = Vec::with_capacity(values.len());
    for (i, v) in values.iter().enumerate() {
        let lower_hex = v.len() == 64 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let decoded = lower_hex
            .then(|| hex::decode(v).ok())
            .flatten()
            .and_then(|d| <[u8; 32]>::try_from(d).ok());
        let Some(pin) = decoded else {
            return Err(fail(format!(
                "value {}: must be 64 lowercase hex characters, the SHA-256 of the certificate's \
                 DER bytes (openssl x509 -in cert.pem -outform DER | openssl dgst -sha256)",
                i + 1
            )));
        };
        if out.contains(&pin) {
            return Err(fail(format!(
                "value {}: lists the same thumbprint twice",
                i + 1
            )));
        }
        out.push(pin);
    }
    Ok(out)
}

/// The entry's `tls_client_auth` settings: `None` when it has none of
/// `tls_client_ca_pem_path`, `tls_client_auth_san_uri` and `tls_client_auth_san_dns`.
/// Otherwise the CA file and exactly one name are required ([`crate::client_pki::san_uri`],
/// [`crate::client_pki::san_dns`], [`crate::client_pki::read_ca_file`]), and
/// `tls_client_cert_sha256` is refused next to them. `ca_files` holds the files already read
/// for this start or reload, by path, so each is read once. A refusal names the entry, the key
/// and the problem, never a name's value or the file's content.
fn client_pki_settings(
    section: &str,
    a: &AgentConfig,
    ca_files: &mut crate::client_pki::CaFiles,
    crls: &mut crate::client_crl::Loading,
) -> anyhow::Result<Option<Pki>> {
    let fail = |msg: String| anyhow::anyhow!("{section} `{}`: {msg}", a.id);
    let crl_keys = a.tls_client_crl_paths.is_some()
        || a.tls_client_crl_issuer_pem_path.is_some()
        || a.tls_client_crl_stale.is_some()
        || a.tls_client_crl_missing.is_some();
    if crl_keys && a.tls_client_crl_paths.is_none() {
        return Err(fail(
            "tls_client_crl_issuer_pem_path, tls_client_crl_stale and tls_client_crl_missing \
             need tls_client_crl_paths"
                .into(),
        ));
    }
    if crl_keys && a.tls_client_ca_pem_path.is_none() {
        return Err(fail(
            "tls_client_crl_paths needs tls_client_ca_pem_path: CRLs apply to certificates \
             from a CA, never to pinned ones (tls_client_cert_sha256)"
                .into(),
        ));
    }
    let name = match (&a.tls_client_auth_san_uri, &a.tls_client_auth_san_dns) {
        (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(fail(
                "set tls_client_auth_san_uri or tls_client_auth_san_dns, not both: a client \
                 certificate is matched by one name"
                    .into(),
            ))
        }
        (Some(uri), None) => Some(
            crate::client_pki::san_uri(uri)
                .map_err(|e| fail(format!("tls_client_auth_san_uri {e}")))?,
        ),
        (None, Some(dns)) => Some(
            crate::client_pki::san_dns(dns)
                .map_err(|e| fail(format!("tls_client_auth_san_dns {e}")))?,
        ),
    };
    let (path, name) = match (&a.tls_client_ca_pem_path, name) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(fail(
                "tls_client_ca_pem_path needs tls_client_auth_san_uri or \
                 tls_client_auth_san_dns: the name the client's certificate must carry"
                    .into(),
            ))
        }
        (None, Some(name)) => {
            return Err(fail(format!(
                "{} needs tls_client_ca_pem_path: the CA certificates that issue the client's \
                 certificate",
                name.key()
            )))
        }
        (Some(path), Some(name)) => (path, name),
    };
    if a.tls_client_cert_sha256.is_some() {
        return Err(fail(
            "set tls_client_cert_sha256 (a self-signed certificate) or tls_client_ca_pem_path \
             (certificates from a CA), not both: an entry checks client certificates one way"
                .into(),
        ));
    }
    let ca = match ca_files.get(path) {
        Some(ca) => ca.clone(),
        None => {
            let ca = crate::client_pki::read_ca_file(path).map_err(|e| {
                fail(format!(
                    "tls_client_ca_pem_path {:?}: {e}",
                    path.display().to_string()
                ))
            })?;
            let ca = Arc::new(ca);
            ca_files.insert(path.clone(), ca.clone());
            ca
        }
    };
    let crls = match &a.tls_client_crl_paths {
        None => None,
        Some(paths) => Some(
            crate::client_crl::shared(
                &crate::client_crl::Settings {
                    paths,
                    issuers: a.tls_client_crl_issuer_pem_path.as_deref(),
                    stale: a.tls_client_crl_stale,
                    missing: a.tls_client_crl_missing,
                },
                &ca,
                crls,
            )
            .map_err(fail)?,
        ),
    };
    Ok(Some(Pki {
        ca_path: path.clone(),
        ca,
        name,
        crls,
    }))
}

/// The entry's `tls_client_spiffe_bundle_url` settings: `None` when it has neither that key
/// nor `tls_client_spiffe_bundle_ca_pem_path`. Otherwise the URL passes the key-fetch rules
/// ([`crate::idp::jwks::check_fetch_url`]), `tls_client_auth_san_uri` is a SPIFFE ID (its
/// trust domain is the bundle's), and none of `tls_client_ca_pem_path`,
/// `tls_client_auth_san_dns`, `tls_client_cert_sha256`, `tls_client_cert_from_jwks` and the
/// CRL keys is set: an entry checks certificates one way, and a SPIFFE bundle has no CRLs.
/// The source comes from `sources`, which gives one per URL and refuses a URL named for two
/// trust domains ([`crate::client_spiffe::Sources::source`]). A refusal names the entry and the
/// key, never the SAN's value.
/// The SPIFFE ID of an `https_spiffe` bundle endpoint is the bundle endpoint's (the SPIRE
/// server's) alone: no entry of `lists` (each with its section name) may name it as
/// `tls_client_auth_san_uri`, or the workload that holds that SVID could serve the bundle.
fn check_endpoint_ids(lists: &[(&str, &[AgentConfig])]) -> anyhow::Result<()> {
    let entries = || {
        lists
            .iter()
            .flat_map(|(s, l)| l.iter().map(move |a| (*s, a)))
    };
    // The first entry with each `tls_client_auth_san_uri`.
    let mut names: HashMap<&str, (&str, &AgentConfig)> = HashMap::new();
    for (section, a) in entries() {
        if let Some(uri) = a.tls_client_auth_san_uri.as_deref() {
            names.entry(uri).or_insert((section, a));
        }
    }
    for (section, a) in entries() {
        if a.tls_client_spiffe_bundle_profile
            != Some(crate::config::SpiffeBundleProfile::HttpsSpiffe)
        {
            continue;
        }
        let Some(id) = &a.tls_client_spiffe_bundle_endpoint_spiffe_id else {
            continue;
        };
        if let Some((other_section, b)) = names.get(id.as_str()) {
            anyhow::bail!(
                "{section} `{}`: tls_client_spiffe_bundle_endpoint_spiffe_id {id:?} is the \
                 tls_client_auth_san_uri of {other_section} `{}`; the SPIFFE ID of the bundle \
                 endpoint must be reserved for the bundle endpoint (the SPIRE server), never a \
                 client's",
                a.id,
                b.id
            );
        }
    }
    Ok(())
}

fn client_spiffe_settings(
    section: &str,
    a: &AgentConfig,
    sources: &mut crate::client_spiffe::Sources,
) -> anyhow::Result<Option<Spiffe>> {
    let fail = |msg: String| anyhow::anyhow!("{section} `{}`: {msg}", a.id);
    let Some(url) = &a.tls_client_spiffe_bundle_url else {
        for (set, key) in [
            (
                a.tls_client_spiffe_bundle_ca_pem_path.is_some(),
                "tls_client_spiffe_bundle_ca_pem_path",
            ),
            (
                a.tls_client_spiffe_bundle_profile.is_some(),
                "tls_client_spiffe_bundle_profile",
            ),
            (
                a.tls_client_spiffe_bundle_endpoint_spiffe_id.is_some(),
                "tls_client_spiffe_bundle_endpoint_spiffe_id",
            ),
            (
                a.tls_client_spiffe_bundle_bootstrap_path.is_some(),
                "tls_client_spiffe_bundle_bootstrap_path",
            ),
            (
                a.tls_client_spiffe_bundle_state_path.is_some(),
                "tls_client_spiffe_bundle_state_path",
            ),
        ] {
            if set {
                return Err(fail(format!("{key} needs tls_client_spiffe_bundle_url")));
            }
        }
        return Ok(None);
    };
    let one_way = "an entry checks client certificates one way";
    if a.tls_client_ca_pem_path.is_some() {
        return Err(fail(format!(
            "set tls_client_spiffe_bundle_url (the CAs of a SPIFFE bundle) or \
             tls_client_ca_pem_path (the CAs of a file), not both: {one_way}"
        )));
    }
    if a.tls_client_cert_sha256.is_some() || a.tls_client_cert_from_jwks {
        return Err(fail(format!(
            "tls_client_spiffe_bundle_url does not go with tls_client_cert_sha256 or \
             tls_client_cert_from_jwks (self-signed certificates): {one_way}"
        )));
    }
    if a.tls_client_crl_paths.is_some()
        || a.tls_client_crl_issuer_pem_path.is_some()
        || a.tls_client_crl_stale.is_some()
        || a.tls_client_crl_missing.is_some()
    {
        return Err(fail(
            "the tls_client_crl_* keys do not go with tls_client_spiffe_bundle_url: a SPIFFE \
             bundle has no CRLs. X.509-SVIDs are short-lived; to stop trusting a CA, remove its \
             root from the bundle"
                .into(),
        ));
    }
    if a.tls_client_auth_san_dns.is_some() {
        return Err(fail(
            "tls_client_spiffe_bundle_url needs tls_client_auth_san_uri (a SPIFFE ID), not \
             tls_client_auth_san_dns"
                .into(),
        ));
    }
    let Some(uri) = &a.tls_client_auth_san_uri else {
        return Err(fail(
            "tls_client_spiffe_bundle_url needs tls_client_auth_san_uri: the SPIFFE ID the \
             client's X.509-SVID must carry, whose trust domain is the bundle's"
                .into(),
        ));
    };
    let name = crate::client_pki::san_uri(uri)
        .map_err(|e| fail(format!("tls_client_auth_san_uri {e}")))?;
    let trust_domain =
        match (&name, crate::actor::parse_spiffe_id(uri)) {
            (crate::client_pki::SanName::Uri { spiffe: true, .. }, Some((td, _))) => td,
            _ => return Err(fail(
                "tls_client_spiffe_bundle_url needs a tls_client_auth_san_uri that is a SPIFFE \
                 ID (spiffe://<trust domain>/<path>): the bundle is that trust domain's"
                    .into(),
            )),
        };
    let spiffe_keys = [
        a.tls_client_spiffe_bundle_endpoint_spiffe_id.is_some(),
        a.tls_client_spiffe_bundle_bootstrap_path.is_some(),
        a.tls_client_spiffe_bundle_state_path.is_some(),
    ];
    let source = match a.tls_client_spiffe_bundle_profile.unwrap_or_default() {
        crate::config::SpiffeBundleProfile::HttpsWeb => {
            if spiffe_keys.contains(&true) {
                return Err(fail(
                    "tls_client_spiffe_bundle_endpoint_spiffe_id, \
                     tls_client_spiffe_bundle_bootstrap_path and \
                     tls_client_spiffe_bundle_state_path are for \
                     tls_client_spiffe_bundle_profile = \"https_spiffe\"; the profile is \
                     https_web when it is not set"
                        .into(),
                ));
            }
            let profile = crate::client_spiffe::Profile::Web {
                ca_pem_path: a.tls_client_spiffe_bundle_ca_pem_path.as_deref(),
            };
            sources.source(url, &trust_domain, profile).map_err(fail)?
        }
        crate::config::SpiffeBundleProfile::HttpsSpiffe => {
            if a.tls_client_spiffe_bundle_ca_pem_path.is_some() {
                return Err(fail(
                    "tls_client_spiffe_bundle_ca_pem_path is for the https_web profile; with \
                     tls_client_spiffe_bundle_profile = \"https_spiffe\" the endpoint's \
                     X.509-SVID is checked against the SPIFFE bundle held, and never against \
                     other CAs"
                        .into(),
                ));
            }
            let (Some(id), Some(bootstrap_path), Some(state_path)) = (
                &a.tls_client_spiffe_bundle_endpoint_spiffe_id,
                &a.tls_client_spiffe_bundle_bootstrap_path,
                &a.tls_client_spiffe_bundle_state_path,
            ) else {
                return Err(fail(
                    "tls_client_spiffe_bundle_profile = \"https_spiffe\" needs \
                     tls_client_spiffe_bundle_endpoint_spiffe_id (the SPIFFE ID of the bundle \
                     endpoint's X.509-SVID), tls_client_spiffe_bundle_bootstrap_path (the \
                     bundle that checks it first) and tls_client_spiffe_bundle_state_path \
                     (where the server keeps the last bundle it fetched)"
                        .into(),
                ));
            };
            let endpoint_td =
                match (
                    crate::client_pki::san_uri(id),
                    crate::actor::parse_spiffe_id(id),
                ) {
                    (Ok(crate::client_pki::SanName::Uri { spiffe: true, .. }), Some((td, _))) => td,
                    _ => return Err(fail(
                        "tls_client_spiffe_bundle_endpoint_spiffe_id is not a valid SPIFFE ID: \
                         spiffe://<trust domain>/<path>, with a lowercase trust domain, a \
                         non-empty path, and no port, query or fragment"
                            .into(),
                    )),
                };
            if endpoint_td != trust_domain {
                return Err(fail(format!(
                    "tls_client_spiffe_bundle_endpoint_spiffe_id is in trust domain \
                     {endpoint_td:?}, but tls_client_auth_san_uri is in {trust_domain:?}: the \
                     endpoint is checked against the bundle it serves, so it must be of the \
                     same trust domain"
                )));
            }
            let settings = crate::client_spiffe_endpoint::Settings {
                id,
                bootstrap_path,
                state_path,
            };
            sources
                .source(
                    url,
                    &trust_domain,
                    crate::client_spiffe::Profile::Spiffe(&settings),
                )
                .map_err(fail)?
        }
    };
    Ok(Some(Spiffe { source, name }))
}

/// The key cache of an entry with `jwks_url`, checked as the `[[idps]]` key URLs are: the
/// URL is `https://` (plain `http://` only to a loopback host), `jwks_ttl_seconds` is
/// positive, and `ca_pem_path` names a readable PEM file of CA certificates. `jwks_url` and
/// `jwks` together are refused, and so are `jwks_ttl_seconds` and `ca_pem_path` without
/// `jwks_url`. Nothing is fetched here. `shared` is the HTTP client of the entries without
/// `ca_pem_path`, made on first need. Returns the cache and the SHA-256 of the `ca_pem_path`
/// file as it was read.
fn remote_keys(
    section: &str,
    a: &AgentConfig,
    clients: &mut crate::idp::jwks::EntryClients,
) -> anyhow::Result<Option<(JwksCache<ClientKey>, Option<String>)>> {
    let fail = |msg: String| anyhow::anyhow!("{section} `{}`: {msg}", a.id);
    let Some(url) = &a.jwks_url else {
        if a.jwks_ttl_seconds.is_some() || a.ca_pem_path.is_some() {
            return Err(fail(
                "jwks_ttl_seconds and ca_pem_path are only for keys fetched from jwks_url".into(),
            ));
        }
        return Ok(None);
    };
    if a.jwks.is_some() {
        return Err(fail(
            "set jwks or jwks_url, not both: an entry takes its keys from one place, so that \
             it is clear which keys are in force"
                .into(),
        ));
    }
    crate::idp::jwks::check_fetch_url(url).map_err(|e| {
        fail(format!(
            "jwks_url {:?}: {e}",
            crate::idp::jwks::url_for_log(url)
        ))
    })?;
    let ttl = a
        .jwks_ttl_seconds
        .unwrap_or(DEFAULT_CLIENT_JWKS_TTL_SECONDS);
    if ttl == 0 {
        return Err(fail("jwks_ttl_seconds must be positive".into()));
    }
    let (client, ca_pem_sha256) = clients.client(a.ca_pem_path.as_deref()).map_err(fail)?;
    let cache = JwksCache::with_parser(
        client,
        format!("{section} `{}`", shown(&a.id)),
        Some(url.clone()),
        Duration::from_secs(ttl),
        FailurePolicy {
            backoff: CLIENT_JWKS_FAILURE_BACKOFF,
            keep_fresh_keys: true,
            warn: true,
        },
        if a.tls_client_cert_from_jwks {
            parse_fetched_client_jwks_x5c
        } else {
            parse_fetched_client_jwks
        },
    );
    Ok(Some((cache, ca_pem_sha256)))
}

/// The `[[agents]]` and `[[peps]]` in force, validated, with the entries they were built from
/// (so that a reload can tell what it changed). Built at startup and by
/// `POST /admin/agents/reload`, both through [`ClientRules::check`]; the set in force is a
/// [`SharedClients`].
pub struct ClientSets {
    /// `[[agents]]`.
    pub agents: Clients,
    /// `[[peps]]`.
    pub peps: Clients,
    agent_entries: Vec<AgentConfig>,
    pep_entries: Vec<AgentConfig>,
    agents_sha256: String,
    peps_sha256: String,
}

impl std::fmt::Debug for ClientSets {
    /// Ids and what each entry holds, never a digest or a key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSets")
            .field("agents", &self.agents)
            .field("peps", &self.peps)
            .finish_non_exhaustive()
    }
}

/// What an agents reload changed in one list, by id (never a digest or a key).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientChanges {
    /// Ids in the new list and not in the old one.
    pub added: Vec<String>,
    /// Ids in the old list and not in the new one: their credentials stop working.
    pub removed: Vec<String>,
    /// Ids in both whose `secret_sha256`, `jwks`, `jwks_url`, `jwks_ttl_seconds`,
    /// `ca_pem_path`, `tls_client_cert_sha256` (as a set), `tls_client_cert_from_jwks`,
    /// `tls_client_ca_pem_path` or certificate name differs, or whose `ca_pem_path` or
    /// `tls_client_ca_pem_path` file holds other bytes.
    pub changed: Vec<String>,
}

impl ClientSets {
    /// The tenant each key cache (`jwks_url`) and SPIFFE bundle source of these lists fetches
    /// under (`None`: the platform's).
    pub(crate) fn bound_to(&self) -> Vec<Option<&str>> {
        let mut out = Vec::new();
        for c in self.agents.iter().chain(self.peps.iter()) {
            if let Some(r) = &c.remote {
                out.push(r.bound_to());
            }
            if let Some(s) = &c.spiffe {
                out.push(s.source.bound_to());
            }
        }
        out
    }

    /// Give the SPIFFE bundle sources of these lists the bundles of `old`'s sources of the same
    /// URL, trust domain and endpoint CA file (and, for `https_spiffe`, the same endpoint
    /// SPIFFE ID, bootstrap file bytes and state file), right before these lists go in force
    /// by a reload ([`crate::client_spiffe::BundleSource::inherit`]): a reload does not drop
    /// a good bundle, and its age goes on. `old`'s `https_spiffe` sources are retired: they
    /// write their state files no more; then the stale state files of these lists are set
    /// aside ([`ClientSets::set_aside_stale_states`]).
    pub(crate) fn inherit_bundles(&self, old: &Self) {
        let sources = |sets: &Self| -> Vec<crate::client_spiffe::BundleSource> {
            sets.agents
                .iter()
                .chain(sets.peps.iter())
                .filter_map(|c| c.spiffe.as_ref().map(|s| s.source.clone()))
                .collect()
        };
        let old_sources = sources(old);
        for new in sources(self) {
            let n = &new.inner;
            if let Some(o) = old_sources.iter().find(|o| {
                let o = &o.inner;
                o.key == n.key
                    && o.trust_domain == n.trust_domain
                    && o.ca_pem_sha256 == n.ca_pem_sha256
                    && o.endpoint.as_ref().map(|e| e.reload_key())
                        == n.endpoint.as_ref().map(|e| e.reload_key())
            }) {
                new.inherit(o);
            }
        }
        // The old sources are replaced: only the new ones write the state files from now on
        // (ADR-0034), so a fetch of an old source still running never overwrites them.
        for o in &old_sources {
            if let Some(ep) = &o.inner.endpoint {
                ep.retire();
            }
        }
        self.set_aside_stale_states();
    }

    /// Set aside the state files that these lists' `https_spiffe` sources found stale at load
    /// ([`crate::client_spiffe_endpoint::Endpoint::set_aside_stale_state`]): called when the
    /// lists go in force, at start and by [`ClientSets::inherit_bundles`].
    pub(crate) fn set_aside_stale_states(&self) {
        for source in self.stale_states() {
            source.set_aside_stale_state();
        }
    }

    /// The sources of these lists whose state file was found stale at load and is not set aside
    /// yet: what [`set_aside_stale_states`](Self::set_aside_stale_states) sets aside, for a
    /// caller that gives it a time limit.
    pub(crate) fn stale_states(&self) -> Vec<crate::client_spiffe::BundleSource> {
        self.agents
            .iter()
            .chain(self.peps.iter())
            .filter_map(|c| Some(&c.spiffe.as_ref()?.source))
            .filter(|s| s.inner.endpoint.as_ref().is_some_and(|e| e.is_stale()))
            .cloned()
            .collect()
    }

    /// The bundle source of the agent `id`.
    #[cfg(test)]
    pub(crate) fn bundle_source_for_tests(&self, id: &str) -> crate::client_spiffe::BundleSource {
        let client = self.agents.find(id).unwrap();
        client.spiffe.as_ref().unwrap().source.clone()
    }

    /// The CRLs of every entry of both lists.
    pub(crate) fn crl_sets(&self) -> impl Iterator<Item = &crate::client_crl::CrlSet> + Clone {
        self.agents.crl_sets().chain(self.peps.crl_sets())
    }

    /// The [`list_sha256`] of `[[agents]]` and of `[[peps]]`.
    pub fn sha256(&self) -> (&str, &str) {
        (&self.agents_sha256, &self.peps_sha256)
    }

    /// Whether `new` only removes entries from `self`: every entry of `new` is, setting for
    /// setting as written, one of the same list of `self` (so none is added, and a setting
    /// written another way with the same effect still counts), and no entry kept reads a file
    /// whose content changed ([`ClientSets::changes_to`]: a CA file, a CRL). Anything else
    /// counts as widening. Such a reload is a defensive action (ADR-0035): it is applied even
    /// when its audit record must use the checkpoint slack.
    pub fn only_removes(&self, new: &Self) -> bool {
        let (agents, peps) = self.changes_to(new);
        let kept = |old: &[AgentConfig], new: &[AgentConfig]| {
            let old = entries_by_id(old);
            new.iter().all(|n| old.get(n.id.as_str()) == Some(&n))
        };
        kept(&self.agent_entries, &new.agent_entries)
            && kept(&self.pep_entries, &new.pep_entries)
            && agents.changed.is_empty()
            && peps.changed.is_empty()
    }

    /// What changed from `self` to `new`: `(agents, peps)`.
    pub fn changes_to(&self, new: &Self) -> (ClientChanges, ClientChanges) {
        (
            entry_changes(
                (&self.agent_entries, &self.agents),
                (&new.agent_entries, &new.agents),
            ),
            entry_changes(
                (&self.pep_entries, &self.peps),
                (&new.pep_entries, &new.peps),
            ),
        )
    }
}

/// The entries of a list that was built ([`Clients::from_config`] refuses an id listed twice),
/// by id.
fn entries_by_id(entries: &[AgentConfig]) -> HashMap<&str, &AgentConfig> {
    entries.iter().map(|a| (a.id.as_str(), a)).collect()
}

/// The changes from `old` to `new` (each the entries and the list built from them), each list
/// sorted. A digest is compared without regard to case and a `jwks` as JSON, so rewriting the
/// same value differently is not a change. The settings of a `jwks_url` are compared as
/// [`remote_row`] gives them, so a new content of the `ca_pem_path` file is a change. The
/// thumbprints of `tls_client_cert_sha256` are compared as a set ([`cert_row`]), so a new order
/// is not a change. The `tls_client_auth` settings are compared as [`pki_row`] gives them, so
/// a new content of the `tls_client_ca_pem_path` file is a change.
fn entry_changes(
    (old, old_built): (&[AgentConfig], &Clients),
    (new, new_built): (&[AgentConfig], &Clients),
) -> ClientChanges {
    let digest = |a: &AgentConfig| a.secret_sha256.as_deref().map(str::to_ascii_lowercase);
    let keys = |a: &AgentConfig| {
        a.jwks
            .as_deref()
            .map(|t| serde_json::from_str::<Value>(t).unwrap_or_else(|_| Value::from(t)))
    };
    let (old_by_id, new_by_id) = (entries_by_id(old), entries_by_id(new));
    let mut out = ClientChanges::default();
    for n in new {
        match old_by_id.get(n.id.as_str()) {
            None => out.added.push(n.id.clone()),
            Some(o)
                if digest(o) != digest(n)
                    || keys(o) != keys(n)
                    || remote_row(o, old_built) != remote_row(n, new_built)
                    || cert_row(o) != cert_row(n)
                    || pki_row(o, old_built) != pki_row(n, new_built)
                    || jwks_cert_row(o, old_built) != jwks_cert_row(n, new_built)
                    || spiffe_row(o, old_built) != spiffe_row(n, new_built) =>
            {
                out.changed.push(n.id.clone());
            }
            Some(_) => {}
        }
    }
    for o in old {
        if !new_by_id.contains_key(o.id.as_str()) {
            out.removed.push(o.id.clone());
        }
    }
    out.added.sort();
    out.removed.sort();
    out.changed.sort();
    out
}

/// What the check of `[[agents]]` and `[[peps]]` reads from the rest of the config: the
/// assertion policy and the settings it cross-checks the two lists against. Taken from the
/// config at startup and kept, so that `POST /admin/agents/reload` checks new lists against
/// the settings in force (which it does not reload), with the same rules as startup. A reload
/// also builds one from the file it read, to say whether the file as written would accept its
/// own lists after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientRules {
    policy: AssertionPolicy,
    /// `[[idps]]`: each issuer and the agent ids its `client_ids` names.
    idps: Vec<(String, BTreeSet<String>)>,
    actor_auth: ActorAuth,
    require_actor_auth: bool,
    /// What agent ids each `[[actor_trust]]` entry can turn a workload's `sub` into: `None`
    /// for an entry that maps `sub` (or a SPIFFE path) itself, so any id, else the ids of its
    /// table.
    actor_trust: Vec<Option<BTreeSet<String>>>,
    allow_unsigned_chain: bool,
    /// `[server.tls] client_certificates = "optional"` (the listener asks for client
    /// certificates) or `[server.forwarded_client_cert]` (a proxy forwards them), so
    /// `tls_client_cert_sha256` and `tls_client_ca_pem_path` can be used.
    client_certificates: bool,
    /// Where the lists [`check`](Self::check) builds count.
    metrics: CountInto,
    /// Each `[[actor_trust]]` SPIFFE bundle URL (normalised) and its trust domain: an entry's
    /// `tls_client_spiffe_bundle_url` that is one of them must be for the same trust domain.
    spiffe_bundles: Vec<(String, String)>,
    /// The clock the SPIFFE bundle sources of the lists read.
    clock: ClockInto,
    /// `[[wag_issuers]]`: each entry's `subject_prefix`, under which no `[[agents]]` id may
    /// start, and its `platform_client`, which must stay an `[[agents]]` id (ADR-0042). Empty
    /// without the feature.
    wag: Vec<WagRule>,
    /// What says that the server is reached from another host (`Config::exposed`), or `None`
    /// when it is reached on loopback only: an entry holding a published example
    /// secret is refused when it is `Some`, and only warned about otherwise
    /// ([`crate::config::check_client_secrets`]). Listeners are not reloaded, so the value
    /// taken at startup is the one in force.
    exposure: Option<crate::config::Exposure>,
    /// Whether [`check`](Self::check) logs nothing of the SPIFFE bundle sources it makes.
    quiet: bool,
}

/// What [`ClientRules`] checks the agents list against for one `[[wag_issuers]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WagRule {
    /// `subject_prefix`: no `[[agents]]` id may start with it.
    prefix: String,
    /// `platform_client`: it must stay an `[[agents]]` id.
    platform: Option<String>,
    /// `require_dpop` with `[token] tls_client_certificate_bound_access_tokens` on: the
    /// platform client must be able to authenticate with something other than a TLS client
    /// certificate, since a token bound to the certificate takes no DPoP proof as well.
    dpop_without_cert: bool,
}

/// The clock the lists read ([`ClientRules::with_clock`]). Not a rule: two are always equal.
#[derive(Debug, Clone)]
struct ClockInto(Arc<dyn attenuo_core::Clock>);

impl Default for ClockInto {
    fn default() -> Self {
        Self(attenuo_core::clock::system_clock())
    }
}

impl PartialEq for ClockInto {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ClockInto {}

/// The metrics a list counts into ([`ClientRules::with_metrics`]). Not a rule: two are
/// always equal, so a reload's comparison of rules ignores it.
#[derive(Debug, Clone, Default)]
struct CountInto(Option<Arc<crate::metrics::Metrics>>);

impl PartialEq for CountInto {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CountInto {}

/// The most characters of an id, or of an issuer, that [`shown`] gives.
const SHOWN_ID: usize = 200;

/// An id as it is written into a warning or a refusal: escaped, so that one with a newline or
/// another control character cannot forge a log line, and at most [`SHOWN_ID`] characters of
/// it, as one id can be in many warnings.
pub(crate) fn shown(id: &str) -> String {
    let mut chars = id.chars();
    let mut out: String = chars.by_ref().take(SHOWN_ID).collect();
    out = out.escape_debug().to_string();
    if chars.next().is_some() {
        out.push('\u{2026}');
    }
    out
}

/// The most agents [`ClientRules::check`] names in its warnings for the `[[idps]]` entries whose
/// `client_ids` leave them out, over all the entries. The rest are counted in one more warning
/// for each entry, so that the warnings do not grow with the agents times the identity
/// providers.
pub(crate) const CLIENT_ID_WARNINGS: usize = 16;

/// The most entries named in one warning about CAs without a CRL
/// ([`crate::client_crl::CrlSet::missing_warning`]). The entries that share their CRLs get one
/// warning, which counts the rest.
const CRL_WARNING_NAMES: usize = 16;

impl ClientRules {
    /// The rules of `config`. `[[actor_trust]]` is read from the config, as the registry
    /// startup builds from it holds one entry per config entry.
    pub(crate) fn from_config(config: &crate::config::Config) -> Self {
        use crate::config::SubjectToAgent;
        Self {
            policy: AssertionPolicy::from_config(config),
            idps: config
                .idps
                .iter()
                .map(|i| (i.issuer.clone(), i.client_ids.keys().cloned().collect()))
                .collect(),
            actor_auth: config.token.actor_auth,
            require_actor_auth: config.token.require_actor_auth,
            actor_trust: config
                .actor_trust
                .iter()
                .map(|t| match &t.subject_to_agent {
                    SubjectToAgent::Map(m) => Some(m.values().cloned().collect()),
                    SubjectToAgent::Sub | SubjectToAgent::SpiffePath => None,
                })
                .collect(),
            allow_unsigned_chain: config.authzen.allow_unsigned_chain,
            client_certificates: config.server.takes_client_certificates(),
            metrics: CountInto::default(),
            spiffe_bundles: config
                .actor_trust
                .iter()
                .filter_map(|t| match (&t.spiffe_bundle_url, &t.spiffe_trust_domain) {
                    (Some(u), Some(td)) => Some((normalised_url(u), td.to_ascii_lowercase())),
                    _ => None,
                })
                .collect(),
            clock: ClockInto::default(),
            wag: config
                .wag_issuers
                .iter()
                .map(|w| WagRule {
                    prefix: w.subject_prefix.clone(),
                    platform: w.platform_client.clone(),
                    dpop_without_cert: w.require_dpop
                        && config.token.tls_client_certificate_bound_access_tokens,
                })
                .collect(),
            exposure: config.exposed(),
            quiet: false,
        }
    }

    /// These rules, whose [`check`](Self::check) logs nothing when `quiet`: it still answers
    /// its warnings.
    pub(crate) fn quietly(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    /// `[[wag_issuers]]` against `agents`: no agent id starts with an entry's
    /// `subject_prefix` (a WIP could otherwise name that agent), each `platform_client` is an
    /// agent id, and, for an entry with `require_dpop` while certificate-bound tokens are on,
    /// the platform client has a secret or keys: with only TLS client certificates it could
    /// never meet `require_dpop` (its token would be bound to the certificate, which takes no
    /// DPoP proof as well).
    fn check_wag(&self, agents: &[AgentConfig]) -> anyhow::Result<()> {
        for rule in &self.wag {
            let prefix = rule.prefix.as_str();
            if let Some(a) = agents.iter().find(|a| a.id.starts_with(prefix)) {
                anyhow::bail!(
                    "[[agents]] `{}` starts with the subject_prefix {prefix:?} of a \
                     [[wag_issuers]] entry: that entry's WIP could name this agent",
                    shown(&a.id)
                );
            }
            if let Some(p) = &rule.platform {
                let Some(agent) = agents.iter().find(|a| a.id == *p) else {
                    anyhow::bail!(
                        "[[wag_issuers]] platform_client `{}` is not an [[agents]] id",
                        shown(p)
                    );
                };
                let other_method = agent.secret_sha256.is_some()
                    || agent.jwks.is_some()
                    || agent.jwks_url.is_some();
                if rule.dpop_without_cert && !other_method {
                    anyhow::bail!(
                        "[[wag_issuers]] require_dpop = true, but its platform_client `{}` can \
                         authenticate only with a TLS client certificate, and with [token] \
                         tls_client_certificate_bound_access_tokens on its token is bound to \
                         that certificate, which takes no DPoP proof as well: give the agent a \
                         secret or keys, or set require_dpop = false",
                        shown(p)
                    );
                }
            }
        }
        Ok(())
    }

    /// These rules, with the SPIFFE bundle sources of the lists [`check`](Self::check) builds
    /// reading the time from `clock`.
    pub(crate) fn with_clock(mut self, clock: Arc<dyn attenuo_core::Clock>) -> Self {
        self.clock = ClockInto(clock);
        self
    }

    /// These rules, with the lists [`check`](Self::check) builds counting into `metrics`.
    pub(crate) fn with_metrics(mut self, metrics: Arc<crate::metrics::Metrics>) -> Self {
        self.metrics = CountInto(Some(metrics));
        self
    }

    /// Check `agents` and `peps` as startup does and build them: the reserved id
    /// ([`crate::config::check_reserved_client_ids`]), each list ([`Clients::from_config`]),
    /// and the cross-checks with the other settings. Returns the lists and the warnings to log
    /// (startup logs them; a reload logs them and answers them too). Ids in a warning are
    /// escaped ([`shown`]).
    ///
    /// # Errors
    ///
    /// As [`crate::config::check_reserved_client_ids`], [`crate::config::check_client_secrets`]
    /// (a published example secret while the server is reachable from another host) and
    /// [`Clients::from_config`], when
    /// `[authzen] allow_unsigned_chain = true` and `peps` is empty, and when an entry has
    /// `tls_client_cert_sha256` or `tls_client_ca_pem_path` while no listener takes a client
    /// certificate (no `[server.tls]` with `client_certificates = "optional"`, and no
    /// `[server.forwarded_client_cert]`): such a setting could never be used. The message is
    /// the one startup fails with.
    pub(crate) fn check(
        &self,
        agents: &[AgentConfig],
        peps: &[AgentConfig],
        now: OffsetDateTime,
    ) -> anyhow::Result<(ClientSets, Vec<String>)> {
        crate::config::check_reserved_client_ids(agents, peps)?;
        check_endpoint_ids(&[("[[agents]]", agents), ("[[peps]]", peps)])?;
        self.check_wag(agents)?;
        let published = crate::config::check_client_secrets(agents, peps, self.exposure.as_ref())?;
        // One read of each CA file and each CRL file for both lists.
        let mut ca_files = HashMap::new();
        let mut crls = crate::client_crl::Loading::new(now);
        // One source per SPIFFE bundle URL for both lists.
        let mut sources = crate::client_spiffe::Sources::new(
            self.clock.0.clone(),
            self.metrics.0.clone(),
            self.spiffe_bundles.clone(),
        )
        .quietly(self.quiet);
        let mut agent_list = Clients::from_config(
            ClientKind::Agent,
            agents,
            self.policy.clone(),
            &mut ca_files,
            &mut crls,
            &mut sources,
        )?;
        let mut pep_list = Clients::from_config(
            ClientKind::Pep,
            peps,
            self.policy.clone(),
            &mut ca_files,
            &mut crls,
            &mut sources,
        )?;
        drop(crls);
        agent_list.metrics.clone_from(&self.metrics.0);
        pep_list.metrics.clone_from(&self.metrics.0);
        crate::client_crl::check_consistent(agent_list.crl_sets().chain(pep_list.crl_sets()))
            .map_err(|e| anyhow::anyhow!("[[agents]] and [[peps]]: {e}"))?;
        if !self.client_certificates {
            for list in [&agent_list, &pep_list] {
                if let Some(c) = list.iter().find(|c| c.has_certificates()) {
                    anyhow::bail!(
                        "{} `{}`: {} needs [server.tls] with client_certificates = \
                         \"optional\", or [server.forwarded_client_cert]; without either the \
                         server takes no client certificate, so this entry's certificates \
                         could never be used",
                        list.kind.section(),
                        c.id,
                        c.certificate_key()
                    );
                }
            }
        }
        let mut warnings: Vec<String> = published.into_iter().collect();
        // The entries of each set of CRLs, in the order of the lists.
        let mut sets: Vec<(&crate::client_crl::CrlSet, Vec<String>, usize)> = Vec::new();
        let mut at = HashMap::new();
        for list in [&agent_list, &pep_list] {
            for c in &list.list {
                let Some(set) = c.pki.as_ref().and_then(|p| p.crls.as_deref()) else {
                    continue;
                };
                let i = *at.entry(std::ptr::from_ref(set)).or_insert_with(|| {
                    sets.push((set, Vec::new(), 0));
                    sets.len() - 1
                });
                let (_, named, more) = &mut sets[i];
                if named.len() < CRL_WARNING_NAMES {
                    named.push(format!("{} `{}`", list.kind.section(), shown(&c.id)));
                } else {
                    *more += 1;
                }
            }
        }
        for (set, named, more) in sets {
            let mut entries = named.join(", ");
            if more > 0 {
                entries.push_str(&format!(" and {more} more entries"));
            }
            warnings.extend(set.missing_warning(&entries));
        }
        let mut may_name = CLIENT_ID_WARNINGS;
        for (issuer, client_ids) in &self.idps {
            let mut unnamed = agent_list
                .list
                .iter()
                .filter(|a| !client_ids.contains(&a.id));
            let may_name_here = may_name;
            for agent in unnamed.by_ref().take(may_name_here) {
                may_name -= 1;
                warnings.push(format!(
                    "[[idps]] `{}`: client_ids has no entry for the agent `{1}`: its ID \
                     tokens must carry aud = `{1}` (the agent id). Set client_ids.{1} = \
                     \"<client id at the IdP>\" to bind ID tokens to the agent explicitly (SR-37)",
                    shown(&crate::idp::jwks::url_for_log(issuer)),
                    shown(&agent.id)
                ));
            }
            let more = unnamed.count();
            if more > 0 {
                let other = if may_name_here == 0 { "" } else { "other " };
                warnings.push(format!(
                    "[[idps]] `{}`: client_ids has no entry for {more} {other}agent(s): the ID \
                     tokens of each must carry aud = the agent id (SR-37)",
                    shown(&crate::idp::jwks::url_for_log(issuer))
                ));
            }
        }
        if self.actor_auth == ActorAuth::ActorToken && agent_list.iter().any(Client::has_keys) {
            warnings.push(
                "[[agents]] entries have keys (jwks or jwks_url) but [token] actor_auth = \
                 \"actor_token\": client assertions, like client secrets, are refused"
                    .into(),
            );
        }
        if self.actor_auth == ActorAuth::ActorToken
            && agent_list.iter().any(Client::has_certificates)
        {
            warnings.push(
                "[[agents]] entries have tls_client_cert_sha256, tls_client_cert_from_jwks or \
                 tls_client_ca_pem_path but [token] actor_auth = \"actor_token\": TLS client \
                 certificates, like client secrets, are refused at POST /token"
                    .into(),
            );
        }
        if self.require_actor_auth && agent_list.is_empty() && self.actor_trust.is_empty() {
            warnings.push(
                "[[agents]] and [[actor_trust]] are empty and [token] require_actor_auth = \
                 true: every token exchange will be rejected"
                    .into(),
            );
        }
        if self.allow_unsigned_chain && pep_list.is_empty() {
            anyhow::bail!(
                "[authzen] allow_unsigned_chain = true needs at least one [[peps]] entry"
            );
        }
        if !self.idps.is_empty() && agent_list.is_empty() {
            warnings.push(
                "[[idps]] are configured but [[agents]] is empty; IdP intake rejects every \
                 request"
                    .into(),
            );
        }
        let agents_sha256 = list_sha256(agents, &agent_list);
        let peps_sha256 = list_sha256(peps, &pep_list);
        Ok((
            ClientSets {
                agents: agent_list,
                peps: pep_list,
                agent_entries: agents.to_vec(),
                pep_entries: peps.to_vec(),
                agents_sha256,
                peps_sha256,
            },
            warnings,
        ))
    }

    /// Warnings for agents a reload removed that can still be the agent of a new token under
    /// these settings: by name alone when `[token] require_actor_auth = false` (an exchange's
    /// `actor` is then not authenticated), and with a workload token when an `[[actor_trust]]`
    /// entry can map to the id and `[token] actor_auth` accepts actor tokens. Neither setting
    /// is reloaded.
    pub(crate) fn removed_agent_warnings(&self, removed: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let actor_tokens = self.actor_auth != ActorAuth::Secret;
        for id in removed {
            if !self.require_actor_auth {
                out.push(format!(
                    "the removed agent `{}` can still be named as the actor of an exchange: \
                     [token] require_actor_auth = false does not authenticate it (a restart \
                     with require_actor_auth = true stops that)",
                    shown(id)
                ));
            }
            let mapped = self
                .actor_trust
                .iter()
                .any(|ids| ids.as_ref().is_none_or(|ids| ids.contains(id)));
            if actor_tokens && mapped {
                out.push(format!(
                    "the removed agent `{}` may still authenticate with an actor_token: an \
                     [[actor_trust]] entry can map a workload to this id, and removing that \
                     takes a restart",
                    shown(id)
                ));
            }
        }
        out
    }
}

/// The SHA-256 (lowercase hex) of a list's canonical form: the compact JSON array of
/// `[id, secret_sha256, thumbprints]` per entry, sorted by id, where `secret_sha256` is the
/// lowercase digest or `null` and `thumbprints` the sorted RFC 7638 SHA-256 thumbprints
/// (base64url) of the entry's `jwks` keys. An entry with `jwks_url` has four more members,
/// [`remote_row`]: `[id, secret_sha256, [], jwks_url, jwks_ttl_seconds, ca_pem_path,
/// ca_pem_sha256]`; an entry without one keeps three, so a list without `jwks_url` has the
/// digest it had before the setting existed. An entry with `tls_client_cert_sha256` has one
/// more member after those, [`cert_row`]: `{"tls_client_cert_sha256": [sorted thumbprints]}`;
/// an entry without it has none, so a list without certificates keeps its digest too. An
/// entry with `tls_client_ca_pem_path` has one more member instead, [`pki_row`]; an entry
/// without it has none, so lists without it keep their digest as well. An entry with
/// `tls_client_cert_from_jwks` has one more member after those, [`jwks_cert_row`]; lists
/// without the setting keep their digest. An entry with `tls_client_spiffe_bundle_url` has one
/// more member after those, [`spiffe_row`]; lists without it keep their digest, and the
/// bundle's content is not in it: it changes without a reload. The keys
/// at a URL are not in it: they change without a reload. `built` is the list as built from `entries`, which holds the digest of
/// each `ca_pem_path` file as it was read. Recorded in the reload's audit record, so that a
/// config file can be shown to hold the lists that were put in force; no secret or key
/// material goes into it beyond digests and thumbprints.
pub(crate) fn list_sha256(entries: &[AgentConfig], built: &Clients) -> String {
    let mut rows: Vec<Value> = entries
        .iter()
        .map(|a| {
            let mut thumbprints: Vec<String> = a
                .jwks
                .as_deref()
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
                .and_then(|v| v.get("keys").and_then(Value::as_array).cloned())
                .unwrap_or_default()
                .iter()
                .map(jwk_thumbprint)
                .collect();
            thumbprints.sort();
            let mut row = vec![
                Value::from(a.id.clone()),
                a.secret_sha256
                    .as_deref()
                    .map_or(Value::Null, |d| Value::from(d.to_ascii_lowercase())),
                Value::from(thumbprints),
            ];
            row.extend(remote_row(a, built).into_iter().flatten());
            row.extend(cert_row(a));
            row.extend(pki_row(a, built));
            row.extend(jwks_cert_row(a, built));
            row.extend(spiffe_row(a, built));
            Value::Array(row)
        })
        .collect();
    rows.sort_by(|x, y| x[0].as_str().cmp(&y[0].as_str()));
    hex::encode(Sha256::digest(Value::Array(rows).to_string().as_bytes()))
}

/// The settings of an entry's `jwks_url`, `None` without one: `[jwks_url, jwks_ttl_seconds,
/// ca_pem_path, ca_pem_sha256]`, with the URL and the path as written, the TTL in force (the
/// default when unset) and the lowercase hex SHA-256 of the CA file's bytes as `built` read
/// them; the path and its digest are `null` without `ca_pem_path`.
fn remote_row(a: &AgentConfig, built: &Clients) -> Option<[Value; 4]> {
    let url = a.jwks_url.as_ref()?;
    Some([
        Value::from(url.clone()),
        Value::from(
            a.jwks_ttl_seconds
                .unwrap_or(DEFAULT_CLIENT_JWKS_TTL_SECONDS),
        ),
        a.ca_pem_path
            .as_ref()
            .map_or(Value::Null, |p| Value::from(p.display().to_string())),
        built
            .ca_pem_sha256(&a.id)
            .map_or(Value::Null, |d| Value::from(d.to_owned())),
    ])
}

/// The certificate settings of an entry, `None` without `tls_client_cert_sha256`: the object
/// `{"tls_client_cert_sha256": [...]}` with the thumbprints sorted, as written (the list check
/// accepts lowercase hex only).
fn cert_row(a: &AgentConfig) -> Option<Value> {
    let mut pins = a.tls_client_cert_sha256.clone()?;
    pins.sort();
    Some(serde_json::json!({ "tls_client_cert_sha256": pins }))
}

/// The `tls_client_auth` settings of an entry, `None` without them: the object
/// `{"tls_client_ca_pem_path": <path as written>, "tls_client_ca_pem_sha256": <the lowercase
/// hex SHA-256 of the file's bytes as built read them>, <name key>: <name>}`, where the name
/// key is `tls_client_auth_san_uri` (the URI as written) or `tls_client_auth_san_dns` (the
/// name in lowercase).
fn pki_row(a: &AgentConfig, built: &Clients) -> Option<Value> {
    let pki = built.find(&a.id)?.pki.as_ref()?;
    let mut row = Map::new();
    row.insert(
        "tls_client_ca_pem_path".into(),
        Value::from(pki.ca_path.display().to_string()),
    );
    row.insert(
        "tls_client_ca_pem_sha256".into(),
        Value::from(pki.ca.sha256().to_owned()),
    );
    row.insert(
        pki.name.key().into(),
        Value::from(pki.name.value().to_owned()),
    );
    // Only for an entry with CRLs, so lists without them keep their digest.
    if let Some(crls) = &pki.crls {
        row.insert("tls_client_crls".into(), crls.row());
    }
    Some(Value::Object(row))
}

/// The `tls_client_cert_from_jwks` setting of an entry, `None` without it: the object
/// `{"tls_client_cert_from_jwks": true}`, with, for an entry with `jwks`, the member
/// `"x5c_sha256"`: the sorted lowercase hex SHA-256 of each certificate its keys register (the
/// RFC 7638 thumbprints of the keys leave `x5c` out). The certificates of a `jwks_url` are not
/// in it: they change without a reload.
fn jwks_cert_row(a: &AgentConfig, built: &Clients) -> Option<Value> {
    if !a.tls_client_cert_from_jwks {
        return None;
    }
    let mut row = Map::new();
    row.insert("tls_client_cert_from_jwks".into(), Value::Bool(true));
    if a.jwks.is_some() {
        let mut certs: Vec<String> = built
            .find(&a.id)
            .map(|c| c.x5c_sha256.iter().map(hex::encode).collect())
            .unwrap_or_default();
        certs.sort();
        row.insert("x5c_sha256".into(), Value::from(certs));
    }
    Some(Value::Object(row))
}

/// The `tls_client_spiffe_bundle_url` settings of an entry, `None` without them: the object
/// `{"tls_client_spiffe_bundle_url": <URL as written>, "tls_client_spiffe_bundle_ca_pem_path":
/// <path as written, or null>, "tls_client_spiffe_bundle_ca_pem_sha256": <the lowercase hex
/// SHA-256 of that file's bytes as built read them, or null>, "tls_client_auth_san_uri":
/// <the SPIFFE ID as written>}`. With `tls_client_spiffe_bundle_profile = "https_spiffe"`
/// (ADR-0034) it also has `tls_client_spiffe_bundle_profile`, the endpoint SPIFFE ID, the
/// bootstrap path and the SHA-256 of its bytes, and the state path; an `https_web` entry has
/// none of them, so its digest is the one it had before.
fn spiffe_row(a: &AgentConfig, built: &Clients) -> Option<Value> {
    let sp = built.find(&a.id)?.spiffe.as_ref()?;
    let s = &sp.source.inner;
    let mut row = serde_json::json!({
        "tls_client_spiffe_bundle_url": a.tls_client_spiffe_bundle_url.clone(),
        "tls_client_spiffe_bundle_ca_pem_path": s
            .ca_pem_path
            .as_ref()
            .map(|p| p.display().to_string()),
        "tls_client_spiffe_bundle_ca_pem_sha256": s.ca_pem_sha256.clone(),
        "tls_client_auth_san_uri": sp.name.value(),
    });
    // https_spiffe only (ADR-0034): an https_web entry keeps its digest, whether or not it
    // writes the profile.
    if let Some(ep) = &s.endpoint {
        row["tls_client_spiffe_bundle_profile"] = "https_spiffe".into();
        row["tls_client_spiffe_bundle_endpoint_spiffe_id"] = ep.id.clone().into();
        row["tls_client_spiffe_bundle_bootstrap_path"] =
            ep.bootstrap_path.display().to_string().into();
        row["tls_client_spiffe_bundle_bootstrap_sha256"] = ep.bootstrap_sha256.clone().into();
        row["tls_client_spiffe_bundle_state_path"] = ep.state_path.display().to_string().into();
    }
    Some(row)
}

/// The RFC 7638 SHA-256 thumbprint (base64url) of a public JWK: the required members of its
/// `kty` (`RSA`: `e`, `kty`, `n`; `EC`: `crv`, `kty`, `x`, `y`; `OKP`: `crv`, `kty`, `x`), in
/// that order, as compact JSON. A key the list check accepted always has them; anything else
/// gives an empty string.
fn jwk_thumbprint(jwk: &Value) -> String {
    let member = |k: &str| jwk.get(k).and_then(Value::as_str);
    let members: &[&str] = match member("kty") {
        Some("RSA") => &["e", "kty", "n"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        _ => return String::new(),
    };
    let mut canonical = String::from("{");
    for (i, k) in members.iter().enumerate() {
        let Some(v) = member(k) else {
            return String::new();
        };
        if i > 0 {
            canonical.push(',');
        }
        canonical.push_str(&format!("{}:{}", Value::from(*k), Value::from(v)));
    }
    canonical.push('}');
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// The `[[agents]]` and `[[peps]]` in force, swapped whole by `POST /admin/agents/reload`, the
/// way [`crate::operators::SharedAdminCredentials`] holds the admin credentials. A request
/// takes one [`snapshot`](Self::snapshot) and authenticates against it; a reload builds the new
/// lists with no lock held and [`swap`](Self::swap)s them in. The lock is held only to copy or
/// replace the pointer, never across an `await`, so a request sees the old lists or the new
/// ones, never a mix, and agents and PEPs change together.
///
/// The lists are in an [`InForce`](crate::in_force::InForce) cell: only a change checked by
/// the node's term may swap them.
#[derive(Debug)]
pub struct SharedClients {
    current: crate::in_force::InForce<ClientSets>,
}

impl SharedClients {
    /// Put `sets` in force.
    pub fn new(sets: ClientSets) -> Self {
        Self {
            current: crate::in_force::InForce::new(Arc::new(sets)),
        }
    }

    /// The lists in force now. They stay usable, unchanged, after a later swap.
    pub fn snapshot(&self) -> Arc<ClientSets> {
        self.current.snapshot()
    }

    /// Put `sets` in force and return the lists they replace.
    pub(crate) fn swap(
        &self,
        sets: Arc<ClientSets>,
        changing: &crate::in_force::Changing<'_>,
    ) -> Arc<ClientSets> {
        self.current.replace(changing, sets)
    }
}

/// A validation that checks the signature with `alg` and nothing else: the claims are checked
/// by [`Clients::verify_assertion`] itself.
fn signature_only(alg: Algorithm) -> Validation {
    let mut validation = Validation::new(alg);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation
}

/// Public keys, one per algorithm of [`CLIENT_ASSERTION_ALGS`], whose private halves were
/// thrown away when they were made. A refused assertion that has no key of the client to be
/// verified with is verified against the one of its algorithm (and refused whatever the
/// outcome), so that an unknown client id costs about what a bad signature does (SR-110). The
/// RSA key is 2048 bits, the smallest a client's may be.
const DECOY_JWKS: &str = r#"{"keys":[
{"kty":"RSA","kid":"decoy-rs256","e":"AQAB","n":"pX1GfhnQTCVuVfVtWZ1IAtNx378l1QCdWk5c0XGyBUGYiWrkfrdduEmOImieB-SnUzqgiM14prYqbp6Sd-JNykZjBNqU73pACESFAvaOVqObNjZBZtiNivSUkm5XoSjkKo7HStGhOdodar9CkSa-aVyUgSOsPtAeOyoY7HmxGzV7NO49VhS4W_Qz3BpH8x_6Ioto3m4sp2ft6UTXk190pWaxX--OxGbbWfgi9R8RqGPr3KxYIep5f3BNKjKQRODmuj-BaFXI92JjrDYfqkcAym9-a9x13y2UCUfjCQC_U_HVTU_LSUwreZlOUEZoxqoaV0AwhhK6Z8636ngBdrCyZQ"},
{"kty":"EC","crv":"P-256","kid":"decoy-es256","x":"QJClA3Kr1c2kNzeXMdgXZoq_cEKBoS0sYKQOM5ZXq7I","y":"dHQ7FmzYT66EeSK6zSWjjE8uQqNhHF-f5xlm3NWXTg4"},
{"kty":"OKP","crv":"Ed25519","kid":"decoy-eddsa","x":"DJ5bniDYAmrmCNJd5wUssJlPcouDf48lma3i-3DZ9K8"}
]}"#;

/// Is `alg` one of [`CLIENT_ASSERTION_ALGS`]?
fn allowed_alg(alg: Algorithm) -> bool {
    CLIENT_ASSERTION_ALGS
        .iter()
        .any(|a| Algorithm::from_str(a).is_ok_and(|x| x == alg))
}

/// A client assertion whose signature and claims have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedAssertion {
    /// The client id (`sub`).
    pub(crate) client: String,
    /// What the assertion is used once by.
    pub(crate) used: UsedAssertion,
    /// `exp` plus the skew: the last instant the assertion could be accepted.
    pub(crate) replay_until: i64,
}

/// What a client assertion is used once by: the client's kind and id, and the `jti`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsedAssertion {
    kind: ClientKind,
    client: String,
    jti: String,
}

impl UsedAssertion {
    /// The replay store key of the assertion at `tenant`, whose client list verified it. The
    /// store keeps a key once for all tenants. The default tenant's key is `client-assertion`,
    /// the client's kind, its id and the `jti`, each after a line break, as before tenants, so
    /// that markers already stored keep counting. The key of any other tenant names the
    /// tenant, so that clients with the same id in two tenants may send the same `jti`.
    ///
    /// The assertion is still valid at one tenant only, and there it is used once for each list
    /// of clients, as before (the kind is part of the key). Its `aud` must be the issuer URL of the tenant: those of two tenants differ by the
    /// tenant's name, and with tenancy on a start refuses an `[issuer] issuer`, the default
    /// tenant's, that lies under the tenants' prefix
    /// ([`crate::config::TenancySection::check_enabled`]).
    ///
    /// No key of a tenant is a key of the default tenant or of another kind of credential,
    /// whatever the id and the `jti` hold. The first line of a key is a text of this server's
    /// own, and this one is used here only; an id or a `jti` with a line break comes after it.
    /// The rest is a JSON array, which writes a line break or a quote as an escape, so two keys
    /// are equal only when the tenant, the kind, the id and the `jti` all are.
    pub(crate) fn replay_key(&self, tenant: &attenuo_core::TenantId) -> String {
        let (kind, client, jti) = (self.kind.replay_namespace(), &self.client, &self.jti);
        if tenant.is_default() {
            format!("client-assertion\n{kind}\n{client}\n{jti}")
        } else {
            let of_tenant = serde_json::json!([tenant.as_str(), kind, client, jti]);
            format!("tenant-client-assertion\n{of_tenant}")
        }
    }
}

/// A client whose credential has been checked. An assertion is used up only by
/// [`Authenticated::commit`], which every caller must run before acting on the request.
#[must_use = "an assertion authenticates the request only once its use is recorded: call commit"]
#[derive(Debug)]
pub(crate) struct Authenticated {
    id: String,
    method: ClientMethod,
    /// The client assertion and the last instant it could be accepted; `None` for any other
    /// method.
    replay: Option<(UsedAssertion, i64)>,
    /// The TLS client certificate that authenticated the client, for
    /// [`ClientMethod::SelfSignedTls`] and [`ClientMethod::Tls`] only.
    client_cert: Option<ClientCertificate>,
    /// For a certificate registered in the entry's key set (`tls_client_cert_from_jwks`):
    /// `"jwks"` or `"jwks_url"`, the `x5c` member of the audit record's `client_cert`.
    cert_registered: Option<&'static str>,
    /// For a certificate checked against a SPIFFE bundle (`tls_client_spiffe_bundle_url`):
    /// the SHA-256 of the bundle's roots and its `spiffe_sequence`, the `spiffe_bundle` member
    /// of the audit record's `client_cert`.
    spiffe_bundle: Option<(String, Option<u64>)>,
}

impl Authenticated {
    /// The client id.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// How the client authenticated.
    pub(crate) fn method(&self) -> ClientMethod {
        self.method
    }

    /// The TLS client certificate that authenticated the client; `None` for any other method.
    pub(crate) fn client_cert(&self) -> Option<&ClientCertificate> {
        self.client_cert.as_ref()
    }

    /// For a client authenticated by its TLS client certificate, the `client_cert` member of
    /// the audit record's arguments ([`ClientCertificate::audit_value`]); `None` otherwise, so
    /// the records of other requests digest as before. For a certificate registered in the
    /// entry's key set it has one more member, `"x5c": "jwks"` or `"x5c": "jwks_url"`, so the
    /// records of pinned and CA-issued certificates digest as before too. For a certificate
    /// checked against a SPIFFE bundle it has the member `"spiffe_bundle": {"roots_sha256":
    /// <hex>, "sequence": <n>}` (`sequence` only when the bundle has one) instead.
    pub(crate) fn client_cert_audit(&self) -> Option<Value> {
        let mut value = self
            .client_cert
            .as_ref()
            .map(ClientCertificate::audit_value)?;
        if let (Some(from), Some(obj)) = (self.cert_registered, value.as_object_mut()) {
            obj.insert("x5c".into(), Value::from(from));
        }
        if let (Some((sha256, sequence)), Some(obj)) = (&self.spiffe_bundle, value.as_object_mut())
        {
            let mut b = Map::new();
            b.insert("roots_sha256".into(), Value::from(sha256.clone()));
            if let Some(n) = sequence {
                b.insert("sequence".into(), Value::from(*n));
            }
            obj.insert("spiffe_bundle".into(), Value::Object(b));
        }
        Some(value)
    }

    /// For an agent at `POST /token`, the refusals that come before any work and leave the
    /// request to be sent again unchanged, made before [`commit`](Self::commit) uses an
    /// assertion up: the agent's `[limits] token_requests_per_minute` (checked, not counted;
    /// SR-108) and, for an assertion, a `DPoP` header proof that will be refused, such as one
    /// without the current server nonce (SR-111). Without them, a rate-limited agent wrote a
    /// replay marker on every request, and a client that sent its request again as told
    /// (`Retry-After`, `use_dpop_nonce`) was refused as a replay.
    ///
    /// # Errors
    ///
    /// `429` `rate_limited`, and the DPoP refusals of [`crate::dpop::Dpop::check_header_first`].
    /// `token_path` is the path of the tenant's token route (`/token`, or `/t/<tenant>/token`),
    /// which the proof's `htu` must name.
    pub(crate) fn check_before_commit(
        &self,
        state: &crate::state::AppState,
        headers: &HeaderMap,
        tenant: &attenuo_core::TenantId,
        token_path: &str,
        mark: Option<&crate::limits::CallerMark>,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        state.limits.check_agent(mark, tenant, &self.id)?;
        if self.replay.is_some() {
            state.dpop.check_header_first(
                crate::dpop::header_proof(headers)?,
                &state.dpop.expected_url_for(headers, token_path),
                now,
            )?;
        }
        Ok(())
    }

    /// Whether the client authenticated with an assertion, which is used once.
    pub(crate) fn has_assertion(&self) -> bool {
        self.replay.is_some()
    }

    /// The replay-store key of the client's assertion at `tenant`
    /// ([`UsedAssertion::replay_key`]); `None` for any other method.
    pub(crate) fn replay_key(&self, tenant: &attenuo_core::TenantId) -> Option<String> {
        self.replay
            .as_ref()
            .map(|(used, _)| used.replay_key(tenant))
    }

    /// Record the assertion's `jti` as used (nothing for a secret) and return the client id.
    /// A store write: call it on the blocking pool.
    ///
    /// # Errors
    ///
    /// `client_assertion_replayed` (401 `invalid_client`) for an assertion already used;
    /// `replay_cache_full` and `replay_store_unavailable` (503) as for every single-use
    /// credential ([`ReplayCache::use_once`]).
    pub(crate) fn commit(
        self,
        replay: &ReplayCache,
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<String, ApiError> {
        if let Some((used, until)) = &self.replay {
            replay
                .use_once(tenant, &used.replay_key(tenant), *until, now)
                .map_err(|r| match r {
                    ReplayRefusal::Replayed => ApiError::from(AssertionError::Replayed),
                    ReplayRefusal::Full | ReplayRefusal::Unavailable => ApiError::from(r),
                })?;
        }
        Ok(self.id)
    }
}

/// The answer to a request of an authenticated client refused before
/// [`Authenticated::commit`], for a refusal the client can correct and send again with the
/// same assertion (a certificate binding at `POST /token`). `replay_key` is the client's
/// assertion's ([`Authenticated::replay_key`]).
///
/// An assertion that was already used is a replay, whatever else is wrong with the request:
/// it gets `client_assertion_replayed`, as [`Authenticated::commit`] would give it, and is not
/// counted by `[limits] token_requests_per_minute`, so a caller holding an old assertion
/// cannot spend the agent's budget. Otherwise the request is counted for `agent`
/// ([`crate::limits::Limits::admit_agent`]: 429 over the limit) and refused with `refused`.
/// Nothing is recorded in the replay store. A store read: call it on the blocking pool.
pub(crate) fn refuse_before_commit(
    state: &crate::state::AppState,
    replay_key: Option<&str>,
    tenant: &attenuo_core::TenantId,
    agent: &str,
    mark: Option<&crate::limits::CallerMark>,
    now: OffsetDateTime,
    refused: ApiError,
) -> ApiError {
    if let Some(key) = replay_key {
        match state.replay.is_used(tenant, key, now) {
            Ok(true) => return AssertionError::Replayed.into(),
            Ok(false) => {}
            Err(r) => return r.into(),
        }
    }
    match state.limits.admit_agent(mark, tenant, agent) {
        Ok(()) => refused,
        Err(limited) => limited,
    }
}

/// A refused client assertion. The texts are fixed: nothing from the assertion is echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AssertionError {
    #[error("client_assertion is not a well-formed JWT: {0}")]
    Malformed(&'static str),
    #[error("client_assertion iss and sub must both name the client, and match the request's client id: {0}")]
    SubjectMismatch(&'static str),
    /// `alg` is not one of [`CLIENT_ASSERTION_ALGS`]: a server-wide check, made before the
    /// client is looked up.
    #[error("client_assertion alg is not one this server accepts (RS256, ES256, EdDSA)")]
    UnsupportedAlg,
    /// No key of the named client verified the assertion; the reason is for the log only.
    #[error("unknown client, or the client_assertion is not signed by one of the client's keys")]
    NotAuthenticated(Unverified),
    #[error("client_assertion aud must be this server's issuer identifier, and nothing else")]
    AudienceMismatch,
    #[error("client_assertion claim `{0}` is missing or has the wrong type")]
    MissingClaim(&'static str),
    #[error("client_assertion expired")]
    Expired,
    #[error(
        "client_assertion exp is further ahead than [token] client_assertion_max_lifetime_seconds"
    )]
    LifetimeTooLong,
    #[error("client_assertion is not valid yet (iat or nbf in the future)")]
    NotYetValid,
    #[error("client_assertion was already used; sign a new one with a fresh jti")]
    Replayed,
}

impl AssertionError {
    /// The stable `error_description` sub-code.
    pub(crate) fn description(&self) -> &'static str {
        match self {
            AssertionError::Malformed(_) => "client_assertion_malformed",
            AssertionError::SubjectMismatch(_) => "client_assertion_subject_mismatch",
            AssertionError::UnsupportedAlg => "client_assertion_unsupported_alg",
            AssertionError::NotAuthenticated(_) => "client_authentication_failed",
            AssertionError::AudienceMismatch => "client_assertion_audience_mismatch",
            AssertionError::MissingClaim(_) => "client_assertion_missing_claim",
            AssertionError::Expired => "client_assertion_expired",
            AssertionError::LifetimeTooLong => "client_assertion_lifetime_too_long",
            AssertionError::NotYetValid => "client_assertion_not_yet_valid",
            AssertionError::Replayed => "client_assertion_replayed",
        }
    }
}

/// Why an assertion did not authenticate before its signature verified. Never sent: every
/// one is [`AssertionError::NotAuthenticated`], `client_authentication_failed` (SR-110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unverified {
    /// No entry has the assertion's `sub` as its id.
    UnknownClient,
    /// The entry has no `jwks`.
    NoKeys,
    /// The `kid` names none of the entry's keys, or there is none and the entry has several.
    UnknownKid,
    /// The key the `kid` names is for another algorithm than the header's `alg`.
    KeyAlgMismatch,
    /// The signature does not verify with the key.
    BadSignature,
    /// The entry's keys are at a `jwks_url` that could not be fetched, or whose key set was
    /// refused. Answered like the others, so it does not tell which ids exist (SR-110); the
    /// cause is logged at warn level.
    KeysUnavailable,
}

impl Unverified {
    /// The reason in the server's debug log.
    fn reason(self) -> &'static str {
        match self {
            Unverified::UnknownClient => "unknown_client",
            Unverified::NoKeys => "client_without_keys",
            Unverified::UnknownKid => "unknown_kid",
            Unverified::KeyAlgMismatch => "key_alg_mismatch",
            Unverified::BadSignature => "bad_signature",
            Unverified::KeysUnavailable => "jwks_unavailable",
        }
    }
}

impl From<AssertionError> for ApiError {
    fn from(e: AssertionError) -> Self {
        let d = e.description();
        match e {
            // The specific reason stays in the log (SR-110).
            AssertionError::NotAuthenticated(why) => {
                tracing::debug!(reason = why.reason(), "client assertion refused");
            }
            _ => tracing::debug!(reason = d, detail = %e, "client assertion refused"),
        }
        invalid_client(d, e.to_string())
    }
}

type JsonObject = Map<String, Value>;

/// Steps 1 (after the decoding) to 3 of [`Clients::verify_assertion`]: the checks that do not
/// depend on the client. They come before the lookup, so that their specific codes cannot
/// tell which ids exist (SR-110).
fn unverifiable<'a>(
    header: &'a JsonObject,
    payload: &'a JsonObject,
    body_id: Option<&str>,
) -> Result<Unverifiable<'a>, AssertionError> {
    attenuo_token::jose::check_crit(header).map_err(AssertionError::Malformed)?;
    if let Some(typ) = header.get("typ").and_then(Value::as_str) {
        if crate::idp::names_another_kind(typ, Some(CLIENT_ASSERTION_TYP)) {
            return Err(AssertionError::Malformed("typ names another kind of token"));
        }
    }
    let str_claim = |name: &str| {
        payload
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let (Some(iss), Some(sub)) = (str_claim("iss"), str_claim("sub")) else {
        return Err(AssertionError::SubjectMismatch("iss and sub are required"));
    };
    if iss != sub {
        return Err(AssertionError::SubjectMismatch("iss and sub differ"));
    }
    if body_id.is_some_and(|id| id != sub) {
        return Err(AssertionError::SubjectMismatch(
            "the request's client id is not the assertion's sub",
        ));
    }
    // The algorithms are server-wide.
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(|a| Algorithm::from_str(a).ok())
        .filter(|a| allowed_alg(*a))
        .ok_or(AssertionError::UnsupportedAlg)?;
    let kid = match header.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(kid)) => Some(kid.as_str()),
        Some(_) => return Err(AssertionError::Malformed("kid is not a string")),
    };
    Ok(Unverifiable { sub, alg, kid })
}

/// Decode header and payload without verifying anything.
fn peek(token: &str) -> Result<(JsonObject, JsonObject), AssertionError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AssertionError::Malformed(
            "expected three dot-separated parts",
        ));
    };
    let part = |s: &str, what: &'static str| -> Result<JsonObject, AssertionError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| AssertionError::Malformed(what))?;
        serde_json::from_slice(&bytes).map_err(|_| AssertionError::Malformed(what))
    };
    Ok((
        part(h, "header is not base64url JSON")?,
        part(p, "payload is not base64url JSON")?,
    ))
}

/// For the fuzz targets ([`crate::fuzzing`]): [`parse_client_jwks`], with the SHA-256 of the
/// certificate each key's `x5c` registers.
#[cfg(feature = "fuzzing")]
pub(crate) fn x5c_of_jwks(text: &str, certs: bool) -> Result<Vec<Option<[u8; 32]>>, String> {
    parse_client_jwks(text, certs).map(|keys| {
        keys.iter()
            .map(|k| k.x5c.as_ref().map(|x| *x.sha256()))
            .collect()
    })
}

/// Parse and check a client's `jwks` (a JWK Set as JSON text) at startup. Refused: text that
/// is not a JSON object with a `keys` array, an empty set, more than [`MAX_CLIENT_KEYS`] keys,
/// a key with a private or symmetric member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`; the
/// message names the member, never its value), a symmetric (`oct`) key, a key whose `use` is
/// not `sig`, a key of a type, curve or `alg` outside [`CLIENT_ASSERTION_ALGS`] (RSA with
/// RS256, P-256 with ES256, Ed25519 with EdDSA), an RSA modulus under 2048 bits, an Ed25519
/// key that is not 32 bytes, a `kid` listed twice, and a key without `kid` in a set of several.
///
/// With `certs` (`tls_client_cert_from_jwks`), each key's `x5c` is read as well
/// ([`crate::client_x5c::parse`]); a bad one, or a certificate two keys register, is refused.
/// Without it, `x5c` is ignored.
fn parse_client_jwks(text: &str, certs: bool) -> Result<Vec<ClientKey>, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("not JSON ({e})"))?;
    parse_client_jwk_set(&doc, None, certs)
}

/// The keys of an inline `[[wag_issuers]] jwks` (`crate::idp::wag`), read with the rules of
/// `[[agents]] jwks` ([`parse_client_jwks`]: public, asymmetric signing keys of
/// [`CLIENT_ASSERTION_ALGS`], no private member, at most [`MAX_CLIENT_KEYS`]), as the keys the
/// `[[idps]]` key cache keeps.
///
/// # Errors
///
/// As [`parse_client_jwks`]: the message says why, and never quotes a key.
pub(crate) fn inline_signing_keys(text: &str) -> Result<Vec<crate::idp::jwks::CachedKey>, String> {
    Ok(parse_client_jwks(text, false)?
        .into_iter()
        .map(|k| crate::idp::jwks::CachedKey::new(k.kid, Some(k.alg), k.key))
        .collect())
}

/// [`parse_client_jwks`] of a parsed document. `fetched` is the label of the cache of a key
/// set fetched from a `jwks_url`, which is held to the same rules but for one thing: a key the
/// server does not use (`use` other than `sig`, such as `enc`; a key type, curve or `alg`
/// outside [`CLIENT_ASSERTION_ALGS`]; an RSA modulus under 2048 bits; an Ed25519 key that is
/// not 32 bytes) is skipped, with one info line naming its `kid` and the reason, never the key.
/// A set published for several consumers may hold such keys. Still refused whole: a private or
/// symmetric member, a member that is not a JWK, more than [`MAX_CLIENT_KEYS`] keys, a `kid` listed twice among the keys
/// kept, and a set with no key left. With `certs`, also a bad `x5c` on a key that is kept and
/// a certificate registered by two keys; a key that is skipped is skipped with its `x5c`.
fn parse_client_jwk_set(
    doc: &Value,
    fetched: Option<&str>,
    certs: bool,
) -> Result<Vec<ClientKey>, String> {
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("must be a JWK Set: an object with a `keys` array")?;
    if keys.is_empty() {
        return Err("the key set is empty".into());
    }
    if keys.len() > MAX_CLIENT_KEYS {
        return Err(format!("at most {MAX_CLIENT_KEYS} keys"));
    }
    let mut out: Vec<ClientKey> = Vec::with_capacity(keys.len());
    // A key the server does not use: refused in an inline `jwks`, skipped in a fetched set.
    let foreign = |label: &str, kid: Option<&str>, why: String| -> Result<(), String> {
        match fetched {
            None => Err(format!("{label}{why}")),
            Some(cache) => {
                // Debug-formatted: the kid and the key type are the key host's text.
                tracing::info!(
                    client = %cache,
                    kid = ?kid,
                    reason = ?why.trim_start_matches([':', ' ']),
                    "skipping a key of the fetched client key set"
                );
                Ok(())
            }
        }
    };
    for (i, raw) in keys.iter().enumerate() {
        let obj = raw
            .as_object()
            .ok_or_else(|| format!("key {i} is not a JSON object"))?;
        let label = match obj.get("kid").and_then(Value::as_str) {
            Some(kid) => format!("key {i} (kid `{kid}`)"),
            None => format!("key {i}"),
        };
        if obj.get("kty").and_then(Value::as_str) == Some("oct") {
            return Err(format!(
                "{label} is a symmetric (oct) key; only public keys of {CLIENT_ASSERTION_ALGS:?} \
                 are accepted"
            ));
        }
        if let Some(m) = PRIVATE_MEMBERS.iter().find(|m| obj.contains_key(**m)) {
            return Err(format!(
                "{label} contains the private key member `{m}`: put only the public key in the \
                 config, and keep the private key with the client"
            ));
        }
        if obj
            .get("kid")
            .is_some_and(|k| !k.is_string() || k.as_str() == Some(""))
        {
            return Err(format!("{label}: kid must be a non-empty string"));
        }
        let kid = obj.get("kid").and_then(Value::as_str);
        let kty = obj.get("kty").and_then(Value::as_str);
        if kty.is_some_and(|t| !matches!(t, "RSA" | "EC" | "OKP")) {
            foreign(
                &label,
                kid,
                format!(
                    " has the key type `{}`, which is not accepted",
                    kty.unwrap_or_default()
                ),
            )?;
            continue;
        }
        // With `certs`, `x5c` and `x5t#S256` are read by `client_x5c::parse`, whose refusals
        // are fixed texts; the JWK parser would quote a member of the wrong type.
        let jwk_value = match (certs, raw) {
            (true, Value::Object(o)) => {
                let mut o = o.clone();
                o.remove("x5c");
                o.remove("x5t#S256");
                Value::Object(o)
            }
            _ => raw.clone(),
        };
        let jwk: Jwk =
            serde_json::from_value(jwk_value).map_err(|e| format!("{label} is not a JWK ({e})"))?;
        // What `jsonwebtoken` cannot read as a key of a type it knows, other types being out
        // already. A curve it has no name for is one the server does not use (`key_alg`); the
        // rest has no `kty`, lacks a member of its type, or has one that is not a string.
        if matches!(jwk.algorithm, AlgorithmParameters::Other(_)) && !unknown_curve(obj) {
            return Err(format!(
                "{label} is not a JWK (`kty`, or a member of its key type, is missing or is not a string)"
            ));
        }
        match obj.get("use") {
            None => {}
            Some(Value::String(u)) if u == "sig" => {}
            Some(Value::String(_)) => {
                foreign(&label, kid, ": use must be `sig`".into())?;
                continue;
            }
            Some(_) => return Err(format!("{label}: use must be a string")),
        }
        let alg = match key_alg(obj, &jwk) {
            Ok(alg) => alg,
            Err(KeyProblem::Foreign(e)) => {
                foreign(&label, kid, format!(": {e}"))?;
                continue;
            }
            Err(KeyProblem::Malformed(e)) => return Err(format!("{label}: {e}")),
        };
        let key = crate::idp::jwks::verifying_key(&jwk)
            .map_err(|e| format!("{label} is not usable ({e})"))?;
        let x5c = if certs {
            crate::client_x5c::parse(obj, &jwk).map_err(|e| format!("{label}: {e}"))?
        } else {
            None
        };
        let kid = jwk.common.key_id.clone();
        if let Some(kid) = &kid {
            if out.iter().any(|k| k.kid.as_deref() == Some(kid)) {
                return Err(format!("kid `{kid}` is listed twice"));
            }
        }
        if let Some(x) = &x5c {
            if out
                .iter()
                .any(|k| k.x5c.as_ref().is_some_and(|y| y.sha256() == x.sha256()))
            {
                return Err(format!(
                    "{label}: its x5c certificate is also another key's"
                ));
            }
        }
        out.push(ClientKey { kid, alg, key, x5c });
    }
    if out.is_empty() {
        return Err(format!(
            "no key of the set is usable: the server accepts public keys of \
             {CLIENT_ASSERTION_ALGS:?}, with use `sig` or no use"
        ));
    }
    if out.len() > 1 && out.iter().any(|k| k.kid.is_none()) {
        return Err("with more than one key, every key needs a kid".into());
    }
    Ok(out)
}

/// Why a JWK cannot be a client key.
enum KeyProblem {
    /// A key the server does not use: a type, curve, `alg` or size it does not accept.
    Foreign(String),
    /// A member that is not what a JWK holds.
    Malformed(String),
}

/// The one algorithm a client key verifies: from its type and curve, which its `alg`, when
/// present, must agree with.
fn key_alg(obj: &Map<String, Value>, jwk: &Jwk) -> Result<Algorithm, KeyProblem> {
    let by_type = match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            let n = URL_SAFE_NO_PAD
                .decode(&rsa.n)
                .map_err(|_| KeyProblem::Malformed("RSA n is not base64url".into()))?;
            if crate::idp::jwks::bit_length(&n) < MIN_RSA_MODULUS_BITS {
                return Err(KeyProblem::Foreign(
                    "RSA keys must be at least 2048 bits".into(),
                ));
            }
            Algorithm::RS256
        }
        AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {
            Algorithm::ES256
        }
        AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519 => {
            let x = URL_SAFE_NO_PAD
                .decode(&okp.x)
                .map_err(|_| KeyProblem::Malformed("Ed25519 x is not base64url".into()))?;
            if x.len() != crate::idp::jwks::ED25519_KEY_BYTES {
                return Err(KeyProblem::Foreign("Ed25519 x must be 32 bytes".into()));
            }
            Algorithm::EdDSA
        }
        _ => {
            return Err(KeyProblem::Foreign(format!(
                "unsupported key type or curve; accepted: RSA (RS256), EC P-256 (ES256), OKP \
                 Ed25519 (EdDSA), the server's algorithms {CLIENT_ASSERTION_ALGS:?}"
            )))
        }
    };
    match obj.get("alg") {
        None => Ok(by_type),
        Some(Value::String(a)) if Algorithm::from_str(a).is_ok_and(|x| x == by_type) => Ok(by_type),
        Some(Value::String(a)) => Err(KeyProblem::Foreign(format!(
            "alg `{a}` is not accepted for this key; the server accepts {CLIENT_ASSERTION_ALGS:?}, \
             each with its own key type"
        ))),
        Some(_) => Err(KeyProblem::Malformed("alg must be a string".into())),
    }
}

/// Whether the `crv` of a key names a curve `jsonwebtoken` has no name for (such as
/// `secp256k1`).
fn unknown_curve(obj: &Map<String, Value>) -> bool {
    matches!(obj.get("kty").and_then(Value::as_str), Some("EC" | "OKP"))
        && obj.get("crv").is_some_and(|c| {
            c.is_string() && serde_json::from_value::<EllipticCurve>(c.clone()).is_err()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use attenuo_audit::{MemoryLeaseStore, SqliteLeaseStore};
    use attenuo_token::DpopKey;
    use axum::http::HeaderValue;
    use serde_json::json;

    const AUD: &str = "https://attenuo.example";

    fn policy() -> AssertionPolicy {
        AssertionPolicy {
            audience: AUD.into(),
            max_lifetime_seconds: 300,
            clock_skew_seconds: 60,
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_000_000).unwrap()
    }

    fn sha(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    fn peps() -> Clients {
        Clients::peps(
            &[AgentConfig::with_secret_sha256(
                "gateway",
                sha("pep-s3cret"),
            )],
            policy(),
        )
        .unwrap()
    }

    fn code<T: std::fmt::Debug>(r: Result<T, ApiError>) -> &'static str {
        r.unwrap_err().description.unwrap()
    }

    /// Authenticate with a secret only, to the client id (no replay store needed).
    fn secret_auth(
        c: &Clients,
        h: &HeaderMap,
        id: Option<&str>,
        secret: Option<&str>,
    ) -> Result<String, ApiError> {
        c.authenticate(h, id, secret, None, None, now())
            .map(|a| a.id().to_owned())
    }

    fn basic(id: &str, secret: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Basic {}",
                STANDARD.encode(format!("{id}:{secret}"))
            ))
            .unwrap(),
        );
        h
    }

    #[test]
    fn pep_credentials_from_body_or_basic() {
        let h = HeaderMap::new();
        let auth = |id, secret| secret_auth(&peps(), &h, id, secret);
        assert_eq!(
            auth(Some("gateway"), Some("pep-s3cret")).unwrap(),
            "gateway"
        );
        assert_eq!(
            code(auth(Some("gateway"), Some("nope"))),
            "client_authentication_failed"
        );
        assert_eq!(code(auth(None, None)), "client_auth_missing");
        let none = Clients::peps(&[], policy()).unwrap();
        assert_eq!(
            code(secret_auth(&none, &h, Some("gateway"), Some("pep-s3cret"))),
            "no_peps_configured"
        );
        let b = basic("gateway", "pep-s3cret");
        assert_eq!(secret_auth(&peps(), &b, None, None).unwrap(), "gateway");
        assert_eq!(
            code(secret_auth(&peps(), &b, Some("other"), None)),
            "client_authentication_failed"
        );
    }

    /// Every refusal of `authenticate_with` carries what the failed sign-in counters and log
    /// read: the list, the kind of credential refused, the code, and the id the request named
    /// (from the body or the Basic credentials), marked known only when an entry has it.
    #[test]
    fn a_refusal_carries_the_failed_sign_in() {
        use crate::metrics::ClientAuthFailure as Why;
        let failed = |r: Result<Authenticated, ApiError>| *r.unwrap_err().failed_client.0.unwrap();
        let empty = HeaderMap::new();
        let wrong = format!("not-{}", "the-secret");
        let f =
            failed(peps().authenticate(&empty, Some("gateway"), Some(&wrong), None, None, now()));
        assert_eq!(
            (f.kind, f.reason, f.code, f.client.as_deref(), f.known),
            (
                ClientKind::Pep,
                Why::Secret,
                "client_authentication_failed",
                Some("gateway"),
                true
            )
        );
        let f =
            failed(peps().authenticate(&basic("nobody", &wrong), None, None, None, None, now()));
        assert_eq!(
            (f.reason, f.client.as_deref(), f.known),
            (Why::Secret, Some("nobody"), false)
        );
        let f = failed(peps().authenticate(&empty, None, None, None, None, now()));
        assert_eq!(
            (f.reason, f.code, f.client),
            (Why::Missing, "client_auth_missing", None)
        );
        let f =
            failed(peps().authenticate(&empty, Some("gateway"), None, Some("x.y.z"), None, now()));
        assert_eq!((f.reason, f.known), (Why::Assertion, true));
        let both = basic("gateway", &wrong);
        let f = failed(peps().authenticate(&both, None, Some(&wrong), None, None, now()));
        assert_eq!((f.reason, f.code), (Why::Malformed, "multiple_client_auth"));
        let mut bad = HeaderMap::new();
        bad.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic !!!"));
        let f = failed(peps().authenticate(&bad, None, None, None, None, now()));
        assert_eq!(
            (f.reason, f.code),
            (Why::Malformed, "malformed_client_auth")
        );
        let none = Clients::agents(&[], policy()).unwrap();
        let f = failed(none.authenticate(&empty, Some("coder"), Some(&wrong), None, None, now()));
        assert_eq!(
            (f.kind, f.reason, f.code),
            (
                ClientKind::Agent,
                Why::NotConfigured,
                "no_agents_configured"
            )
        );
        let (cert, _) = client_cert();
        let pinned_agents =
            Clients::agents(&[pinned("coder", &["00".repeat(32).as_str()])], policy()).unwrap();
        let f = failed(pinned_agents.authenticate(
            &empty,
            Some("coder"),
            None,
            None,
            Some(&cert),
            now(),
        ));
        assert_eq!(
            (f.kind, f.reason, f.known),
            (ClientKind::Agent, Why::Certificate, true)
        );
        // A long unknown id is kept only as far as a warning shows it.
        let long = "z".repeat(5000);
        let f = failed(peps().authenticate(&empty, Some(&long), Some(&wrong), None, None, now()));
        assert!(f.client.unwrap().len() <= crate::failed_auth::MAX_SHOWN_UNKNOWN_ID + 1);
        // A success carries nothing, and `authenticate` is `authenticate_with`.
        assert!(peps()
            .authenticate(
                &empty,
                Some("gateway"),
                Some("pep-s3cret"),
                None,
                None,
                now()
            )
            .is_ok());
    }

    // --- keys ---------------------------------------------------------------------------

    fn ed_key() -> DpopKey {
        DpopKey::generate().unwrap()
    }

    /// The public JWK of `key` with `kid`.
    fn public(key: &DpopKey, kid: Option<&str>) -> Value {
        let mut jwk = key.public_jwk().clone();
        if let Some(kid) = kid {
            jwk["kid"] = kid.into();
        }
        jwk
    }

    fn jwks(keys: &[Value]) -> String {
        json!({ "keys": keys }).to_string()
    }

    /// A 2048-bit RSA public key (the modulus need not be a real one to parse).
    fn rsa_jwk(kid: &str, bytes: usize) -> Value {
        let mut n = vec![0xC5u8; bytes];
        n[bytes - 1] = 0x01;
        json!({"kty": "RSA", "kid": kid, "n": URL_SAFE_NO_PAD.encode(n), "e": "AQAB"})
    }

    fn parse_err(keys: Value) -> String {
        match parse_client_jwks(&keys.to_string(), false) {
            Ok(_) => panic!("accepted {keys}"),
            Err(e) => e,
        }
    }

    #[test]
    fn jwks_accepts_public_keys_of_the_allowed_algorithms() {
        let ed = public(&ed_key(), Some("ed"));
        let ec = json!({"kty": "EC", "crv": "P-256", "kid": "ec", "alg": "ES256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let keys = parse_client_jwks(&jwks(&[ed, ec, rsa_jwk("rsa", 256)]), false).unwrap();
        let algs: Vec<_> = keys.iter().map(|k| k.alg).collect();
        assert_eq!(algs, [Algorithm::EdDSA, Algorithm::ES256, Algorithm::RS256]);
        // One key needs no kid.
        assert!(parse_client_jwks(&jwks(&[public(&ed_key(), None)]), false).is_ok());
    }

    #[test]
    fn jwks_refusals_name_the_problem_and_never_a_private_value() {
        let key = ed_key();
        let private = key.private_jwk();
        let d = private["d"].as_str().unwrap().to_owned();
        let e = parse_err(json!({"keys": [private]}));
        assert!(e.contains("private key member `d`"), "{e}");
        assert!(!e.contains(&d), "the private value is echoed: {e}");
        let mut rsa_private = rsa_jwk("r", 256);
        rsa_private["p"] = "AQAB".into();
        assert!(parse_err(json!({"keys": [rsa_private]})).contains("member `p`"));
        let e = parse_err(json!({"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}));
        assert!(e.contains("symmetric"), "{e}");
        assert!(!e.contains("c2VjcmV0"), "{e}");
        let mut hs = public(&key, None);
        hs["alg"] = "HS256".into();
        assert!(parse_err(json!({"keys": [hs]})).contains("not accepted"));
        let mut ps = rsa_jwk("r", 256);
        ps["alg"] = "PS256".into();
        assert!(parse_err(json!({"keys": [ps]})).contains("not accepted"));
        let p384 = json!({"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"});
        assert!(parse_err(json!({"keys": [p384]})).contains("unsupported key type"));
        assert!(parse_err(json!({"keys": [rsa_jwk("small", 128)]})).contains("2048"));
        let mut enc = public(&key, None);
        enc["use"] = "enc".into();
        assert!(parse_err(json!({"keys": [enc]})).contains("use must be `sig`"));
        let dup = public(&key, Some("same"));
        assert!(
            parse_err(json!({"keys": [dup.clone(), public(&ed_key(), Some("same"))]}))
                .contains("listed twice")
        );
        assert!(parse_err(json!({"keys": [dup, public(&ed_key(), None)]}))
            .contains("every key needs a kid"));
        assert!(parse_err(json!({"keys": []})).contains("empty"));
        assert!(parse_err(json!({"nokeys": []})).contains("JWK Set"));
        assert!(parse_client_jwks("not json", false)
            .unwrap_err()
            .contains("not JSON"));
        let many: Vec<Value> = (0..=MAX_CLIENT_KEYS)
            .map(|i| public(&ed_key(), Some(&format!("k{i}"))))
            .collect();
        assert!(parse_err(json!({ "keys": many })).contains("at most"));
    }

    /// A fetched set leaves out the keys the server does not use, where an inline `jwks`
    /// refuses them (above), and is still refused whole for anything else.
    #[test]
    fn a_fetched_set_skips_keys_the_server_does_not_use() {
        let fetched = |doc: Value| parse_fetched_client_jwks(&doc, "[[agents]] `coder`");
        let good = public(&ed_key(), Some("good"));
        let mut enc = public(&ed_key(), Some("enc"));
        enc["use"] = "enc".into();
        let p384 = json!({"kty": "EC", "crv": "P-384", "kid": "p384", "x": "AA", "y": "AA"});
        let mut ps = rsa_jwk("ps", 256);
        ps["alg"] = "PS256".into();
        let small = rsa_jwk("small", 128);
        let other_type = json!({"kty": "AKP", "kid": "pq", "alg": "ML-DSA-44", "pub": "AA"});
        // The same kid as a kept key, on a key that is skipped: not a duplicate.
        let mut enc_twin = public(&ed_key(), Some("good"));
        enc_twin["use"] = "enc".into();
        let keys = fetched(json!({"keys": [
            enc.clone(), p384, ps, small.clone(), other_type, good.clone(), enc_twin
        ]}))
        .unwrap();
        let kids: Vec<_> = keys.iter().map(|k| k.kid.as_deref()).collect();
        assert_eq!(kids, [Some("good")]);
        // An inline `jwks` names the type it refuses.
        for kty in ["AKP", "rsa"] {
            let mut key = rsa_jwk("k", 256);
            key["kty"] = kty.into();
            let e = parse_err(json!({ "keys": [key] }));
            assert!(
                e.contains(&format!("the key type `{kty}`, which is not")),
                "{e}"
            );
        }
        // A curve and an `alg` that `jsonwebtoken` has no name for, a modulus of 2047 bits, and
        // an Ed25519 `x` that is not the 32 bytes of a key.
        let mut es512 = json!({"kty": "EC", "crv": "P-521", "kid": "es512", "x": "AA", "y": "AA"});
        es512["alg"] = "ES512".into();
        let mut bits_2047 = rsa_jwk("2047", 256);
        bits_2047["n"] = URL_SAFE_NO_PAD.encode([0x7f; 256]).into();
        let mut long_x = public(&ed_key(), Some("long"));
        long_x["x"] = URL_SAFE_NO_PAD.encode([7; 44]).into();
        for (key, why) in [
            (
                json!({"kty": "EC", "crv": "secp256k1", "kid": "k1", "x": "AA", "y": "AA"}),
                "unsupported key type or curve",
            ),
            (
                json!({"kty": "OKP", "crv": "X448", "kid": "x448", "x": "AA"}),
                "unsupported key type or curve",
            ),
            (es512, "unsupported key type or curve"),
            (bits_2047, "2048 bits"),
            (long_x, "32 bytes"),
        ] {
            let set = json!({"keys": [key.clone(), good.clone()]});
            let kept = fetched(set.clone()).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(kept.len(), 1, "{key}");
            assert!(parse_err(set).contains(why), "{key}");
        }
        // Inline, each of those is still a refusal.
        assert!(parse_err(json!({"keys": [good.clone(), enc.clone()]})).contains("use must be"));
        assert!(parse_err(json!({"keys": [good.clone(), small.clone()]})).contains("2048"));

        let refused = |doc: Value, why: &str| {
            let e = match fetched(doc.clone()) {
                Ok(_) => panic!("accepted {doc}"),
                Err(e) => e,
            };
            assert!(e.contains(why), "{why}: {e}");
        };
        refused(json!({"keys": [enc, small]}), "no key of the set is usable");
        let private = ed_key().private_jwk();
        refused(
            json!({"keys": [good.clone(), private]}),
            "private key member",
        );
        refused(
            json!({"keys": [good.clone(), {"kty": "oct", "kid": "h", "k": "c2VjcmV0"}]}),
            "symmetric",
        );
        refused(
            json!({"keys": [good.clone(), "a string"]}),
            "not a JSON object",
        );
        for broken in [
            json!({"kty": "RSA", "kid": "r"}),
            json!({"kty": "RSA", "kid": "r", "n": 1, "e": "AQAB"}),
            json!({"kty": "EC", "kid": "e", "x": "AA", "y": "AA"}),
            json!({"kty": "EC", "kid": "e", "crv": 1, "x": "AA", "y": "AA"}),
            json!({"kty": "EC", "kid": "e", "crv": "P-256", "x": "AA"}),
            json!({"kty": "OKP", "kid": "o", "crv": "Ed25519"}),
            json!({"kid": "no-type"}),
            json!({"kty": "RSA", "kid": "r", "use": "enc"}),
        ] {
            refused(json!({"keys": [good.clone(), broken.clone()]}), "not a JWK");
            assert!(parse_err(json!({"keys": [good.clone(), broken]})).contains("not a JWK"));
        }
        let mut odd_use = public(&ed_key(), Some("odd"));
        odd_use["use"] = json!(1);
        refused(json!({"keys": [good.clone(), odd_use]}), "not a JWK");
        refused(
            json!({"keys": [good.clone(), public(&ed_key(), Some("good"))]}),
            "listed twice",
        );
        let many: Vec<Value> = (0..=MAX_CLIENT_KEYS)
            .map(|i| public(&ed_key(), Some(&format!("k{i}"))))
            .collect();
        refused(json!({ "keys": many }), "at most");
        refused(json!({"keys": []}), "empty");
        refused(json!({"nokeys": []}), "JWK Set");
    }

    /// `jwks_url` is checked as an `[[idps]] jwks_url` is, and is not combined with `jwks`.
    #[test]
    fn jwks_url_entries_are_checked() {
        let url = |u: &str| AgentConfig::with_jwks_url("coder", u);
        let refused = |a: AgentConfig| Clients::agents(&[a], policy()).unwrap_err().to_string();
        for ok in [
            "https://keys.example/jwks.json",
            "http://127.0.0.1:9/jwks",
            "http://localhost/jwks",
        ] {
            let c = Clients::agents(&[url(ok)], policy()).unwrap();
            assert!(c.fetches_keys());
            assert!(c.iter().next().unwrap().has_keys());
        }
        assert!(!Clients::agents(&[], policy()).unwrap().fetches_keys());
        let e = refused(url("http://keys.example/jwks"));
        assert!(
            e.starts_with(
                "[[agents]] `coder`: jwks_url \"http://keys.example/jwks\": must be https://"
            ),
            "{e}"
        );
        assert!(refused(url("ftp://keys.example/jwks")).contains("must be https://"));
        // No user info, and the message does not show it.
        assert!(
            refused(url("https://u:s3cret@keys.example/jwks")).starts_with(
                "[[agents]] `coder`: jwks_url \"https://***@keys.example/jwks\": carries user info"
            )
        );
        let both = AgentConfig {
            jwks: Some(jwks(&[public(&ed_key(), None)])),
            ..url("https://keys.example/jwks")
        };
        let e = Clients::peps(&[both], policy()).unwrap_err().to_string();
        assert!(
            e.starts_with("[[peps]] `coder`: set jwks or jwks_url, not both"),
            "{e}"
        );
        let zero = AgentConfig {
            jwks_ttl_seconds: Some(0),
            ..url("https://keys.example/jwks")
        };
        assert!(refused(zero).contains("jwks_ttl_seconds must be positive"));
        let stray = AgentConfig {
            jwks_ttl_seconds: Some(60),
            ..AgentConfig::with_secret_sha256("coder", sha("s"))
        };
        assert!(refused(stray).contains("only for keys fetched from jwks_url"));
        let stray = AgentConfig {
            ca_pem_path: Some("/nonexistent.pem".into()),
            ..AgentConfig::with_secret_sha256("coder", sha("s"))
        };
        assert!(refused(stray).contains("only for keys fetched from jwks_url"));
        let missing = AgentConfig {
            ca_pem_path: Some("/nonexistent/ca.pem".into()),
            ..url("https://keys.example/jwks")
        };
        let e = refused(missing);
        assert!(
            e.contains("ca_pem_path \"/nonexistent/ca.pem\": cannot read"),
            "{e}"
        );
    }

    /// A row of the canonical form gets the `jwks_url` as a fourth member; a row without one
    /// keeps three, so the digest of a list without `jwks_url` does not change. A change of the
    /// URL (or its settings) is a change of the entry.
    #[test]
    fn the_list_digest_and_the_changes_cover_jwks_url() {
        /// A self-signed CA certificate, as PEM.
        fn ca_pem(name: &str) -> String {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.self_signed(&key).unwrap().pem()
        }
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let sha256 = |list: &[AgentConfig]| list_sha256(list, &built(list));
        let changed = |old: &[AgentConfig], new: &[AgentConfig]| {
            entry_changes((old, &built(old)), (new, &built(new))).changed
        };
        let a = AgentConfig::with_jwks_url("coder", "https://keys.example/a");
        let b = AgentConfig::with_jwks_url("coder", "https://keys.example/b");
        let s = AgentConfig::with_secret_sha256("planner", sha("p"));
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        assert_eq!(
            sha256(&[s.clone(), a.clone()]),
            digest(json!([
                ["coder", null, [], "https://keys.example/a", 300, null, null],
                ["planner", sha("p"), []]
            ]))
        );
        // An entry without jwks_url keeps its three members.
        assert_eq!(
            sha256(std::slice::from_ref(&s)),
            digest(json!([["planner", sha("p"), []]]))
        );
        let one = std::slice::from_ref(&a);
        assert_ne!(sha256(one), sha256(std::slice::from_ref(&b)));
        assert_eq!(changed(&[a.clone(), s.clone()], &[b, s.clone()]), ["coder"]);
        // The TTL in force: written as the default, it is no change.
        let ttl = |t: u64| AgentConfig {
            jwks_ttl_seconds: Some(t),
            ..a.clone()
        };
        assert_eq!(changed(one, &[ttl(60)]), ["coder"]);
        assert_ne!(sha256(one), sha256(&[ttl(60)]));
        assert_eq!(sha256(one), sha256(&[ttl(300)]));
        assert!(changed(one, &[ttl(300)]).is_empty());
        assert_eq!(
            entry_changes((one, &built(one)), (one, &built(one))),
            ClientChanges::default()
        );
        // ca_pem_path: the path and the content of the file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, ca_pem("first")).unwrap();
        let with_ca = AgentConfig {
            ca_pem_path: Some(path.clone()),
            ..a.clone()
        };
        let ca = std::slice::from_ref(&with_ca);
        let before = built(ca);
        let file_sha = hex::encode(Sha256::digest(std::fs::read(&path).unwrap()));
        assert_eq!(
            list_sha256(ca, &before),
            digest(json!([[
                "coder",
                null,
                [],
                "https://keys.example/a",
                300,
                path.display().to_string(),
                file_sha
            ]]))
        );
        assert_eq!(changed(one, ca), ["coder"]);
        std::fs::write(&path, ca_pem("second")).unwrap();
        let after = built(ca);
        assert_ne!(list_sha256(ca, &before), list_sha256(ca, &after));
        assert_eq!(
            entry_changes((ca, &before), (ca, &after)).changed,
            ["coder"]
        );
    }

    #[test]
    fn entries_need_a_secret_or_keys() {
        let only_keys = AgentConfig::with_jwks("coder", jwks(&[public(&ed_key(), None)]));
        let c = Clients::agents(&[only_keys], policy()).unwrap();
        assert!(c.iter().next().unwrap().has_keys());
        assert!(!c.iter().next().unwrap().has_secret());
        let neither = AgentConfig {
            id: "coder".into(),
            secret_sha256: None,
            jwks: None,
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        };
        let e = Clients::agents(&[neither], policy())
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("[[agents]] `coder`") && e.contains("jwks"),
            "{e}"
        );
        let bad = AgentConfig::with_jwks("coder", jwks(&[ed_key().private_jwk()]));
        let e = Clients::peps(&[bad], policy()).unwrap_err().to_string();
        assert!(e.starts_with("[[peps]] `coder`: jwks:"), "{e}");
    }

    // --- TLS client certificates (RFC 8705 self_signed_tls_client_auth) -----------------

    /// A self-signed client certificate valid around [`now`], and its lowercase hex SHA-256.
    fn client_cert() -> (ClientCertificate, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client".to_string()]).unwrap();
        params.not_before = now() - time::Duration::days(1);
        params.not_after = now() + time::Duration::days(1);
        let der = params.self_signed(&key).unwrap().der().clone();
        let hex = hex::encode(Sha256::digest(der.as_ref()));
        (ClientCertificate::new(der), hex)
    }

    fn pinned(id: &str, pins: &[&str]) -> AgentConfig {
        AgentConfig::with_tls_client_cert_sha256(id, pins.iter().copied())
    }

    #[test]
    fn tls_client_cert_sha256_is_checked() {
        let refused = |a: AgentConfig| Clients::agents(&[a], policy()).unwrap_err().to_string();
        let good = "ab".repeat(32);
        let other = "cd".repeat(32);
        // 1 to 8 values; a certificate alone is a credential.
        let c = Clients::agents(&[pinned("coder", &[&good])], policy()).unwrap();
        let entry = c.iter().next().unwrap();
        assert!(entry.has_certificates() && !entry.has_secret() && !entry.has_keys());
        let eight: Vec<String> = (0..8).map(|i| format!("{i:064x}")).collect();
        let eight_refs: Vec<&str> = eight.iter().map(String::as_str).collect();
        Clients::agents(&[pinned("coder", &eight_refs)], policy()).unwrap();
        let nine: Vec<String> = (0..9).map(|i| format!("{i:064x}")).collect();
        let nine_refs: Vec<&str> = nine.iter().map(String::as_str).collect();
        let e = refused(pinned("coder", &nine_refs));
        assert!(e.contains("1 to 8") && e.contains("not 9"), "{e}");
        let e = refused(pinned("coder", &[]));
        assert!(e.contains("1 to 8") && e.contains("not 0"), "{e}");
        // Exactly 64 lowercase hex characters; the message never quotes the value.
        for bad in [
            good.to_ascii_uppercase(),
            good[..63].to_string(),
            format!("{good}0"),
            format!("{}zz", &good[..62]),
            format!("sha256:{good}"),
            URL_SAFE_NO_PAD.encode([0xabu8; 32]),
            String::new(),
        ] {
            let e = refused(pinned("coder", &[&other, &bad]));
            assert!(
                e.starts_with(
                    "[[agents]] `coder`: tls_client_cert_sha256 value 2: must be 64 lowercase hex"
                ),
                "{bad}: {e}"
            );
            assert!(bad.is_empty() || !e.contains(&bad), "{e}");
        }
        let e = refused(pinned("coder", &[&good, &other, &good]));
        assert!(
            e.contains("value 3: lists the same thumbprint twice"),
            "{e}"
        );
        // The same certificate on two entries of one list: one certificate, one client.
        let e = Clients::peps(
            &[pinned("a", &[&good]), pinned("b", &[&other, &good])],
            policy(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.starts_with("[[peps]] `b`: a tls_client_cert_sha256 value is also listed by `a`"),
            "{e}"
        );
        // With a secret and keys too.
        let mixed = AgentConfig {
            tls_client_cert_sha256: Some(vec![good.clone()]),
            ..AgentConfig::with_jwks("coder", jwks(&[public(&ed_key(), None)]))
        };
        let mixed = AgentConfig {
            secret_sha256: Some(sha("s")),
            ..mixed
        };
        let c = Clients::agents(&[mixed], policy()).unwrap();
        let e = c.iter().next().unwrap();
        assert!(e.has_certificates() && e.has_secret() && e.has_keys());
        // The TOML key parses into the field, and unknown spellings are refused.
        let cfg = crate::config::Config::from_toml(&format!(
            "[[agents]]\nid = \"coder\"\ntls_client_cert_sha256 = [\"{good}\"]\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.agents[0].tls_client_cert_sha256,
            Some(vec![good.clone()])
        );
        assert!(crate::config::Config::from_toml(&format!(
            "[[agents]]\nid = \"coder\"\ntls_client_cert_sha256 = \"{good}\"\n"
        ))
        .is_err());
    }

    #[test]
    fn a_pinned_certificate_authenticates_its_client() {
        let (cert, hex) = client_cert();
        let (other_cert, other_hex) = client_cert();
        let c = Clients::agents(
            &[
                pinned("coder", &[&"00".repeat(32), &hex]),
                AgentConfig::with_secret_sha256("planner", sha("p")),
                pinned("reviewer", &[&other_hex]),
            ],
            policy(),
        )
        .unwrap();
        let h = HeaderMap::new();
        let auth = c
            .authenticate(&h, Some("coder"), None, None, Some(&cert), now())
            .unwrap();
        assert_eq!(auth.id(), "coder");
        assert_eq!(auth.method(), ClientMethod::SelfSignedTls);
        assert_eq!(
            auth.client_cert_audit(),
            Some(json!({"x5t#S256": cert.x5t_s256(), "source": "tls"}))
        );
        assert!(auth.replay.is_none());
        assert_eq!(
            auth.commit(
                &ReplayCache::new(Arc::new(MemoryLeaseStore::new()), 10),
                &attenuo_core::TenantId::default_tenant(),
                now()
            )
            .unwrap(),
            "coder"
        );

        // Every refusal is the same answer: status, error, sub-code, detail and headers.
        let refusals = [
            // Unknown id.
            c.authenticate(&h, Some("nobody"), None, None, Some(&cert), now()),
            // An entry without certificates.
            c.authenticate(&h, Some("planner"), None, None, Some(&cert), now()),
            // The certificate of another entry.
            c.authenticate(&h, Some("reviewer"), None, None, Some(&cert), now()),
            c.authenticate(&h, Some("coder"), None, None, Some(&other_cert), now()),
            // Expired and not yet valid, though pinned.
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&cert),
                now() + time::Duration::days(2),
            ),
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&cert),
                now() - time::Duration::days(2),
            ),
        ];
        let answers: Vec<_> = refusals
            .into_iter()
            .map(|r| {
                let e = r.unwrap_err();
                let resp = axum::response::IntoResponse::into_response(e.clone());
                (
                    e.status,
                    e.code.clone(),
                    e.description,
                    e.detail.clone(),
                    resp.headers().clone(),
                )
            })
            .collect();
        assert_eq!(answers[0].0, StatusCode::UNAUTHORIZED);
        assert_eq!(answers[0].1, "invalid_client");
        assert_eq!(answers[0].2, Some("client_authentication_failed"));
        assert_eq!(answers[0].3, CERT_REFUSED);
        for a in &answers {
            assert_eq!(a, &answers[0]);
        }
        // Without a client id the certificate authenticates nobody: no credential at all.
        assert_eq!(
            code(c.authenticate(&h, None, None, None, Some(&cert), now())),
            "client_auth_missing"
        );
        // A list with no entries.
        let none = Clients::agents(&[], policy()).unwrap();
        assert_eq!(
            code(none.authenticate(&h, Some("coder"), None, None, Some(&cert), now())),
            "no_agents_configured"
        );
        // Rotation: either of two pinned certificates.
        let both = Clients::peps(&[pinned("gw", &[&hex, &other_hex])], policy()).unwrap();
        for crt in [&cert, &other_cert] {
            assert_eq!(
                both.authenticate(&h, Some("gw"), None, None, Some(crt), now())
                    .unwrap()
                    .id(),
                "gw"
            );
        }
    }

    /// A body credential decides; the certificate is then ignored, even when it is pinned.
    #[test]
    fn a_body_credential_wins_over_the_certificate() {
        let (cert, hex) = client_cert();
        let mut entry = pinned("coder", &[&hex]);
        entry.secret_sha256 = Some(sha("s3cret"));
        let c = Clients::agents(&[entry, pinned("solo", &[&"11".repeat(32)])], policy()).unwrap();
        let h = HeaderMap::new();
        let auth = c
            .authenticate(&h, Some("coder"), Some("s3cret"), None, Some(&cert), now())
            .unwrap();
        assert_eq!(auth.method(), ClientMethod::Secret);
        assert_eq!(auth.client_cert_audit(), None);
        // A wrong secret is refused though the certificate would have authenticated.
        assert_eq!(
            code(c.authenticate(&h, Some("coder"), Some("nope"), None, Some(&cert), now())),
            "client_authentication_failed"
        );
        let b = basic("coder", "nope");
        assert_eq!(
            code(c.authenticate(&b, None, None, None, Some(&cert), now())),
            "client_authentication_failed"
        );
        let b = basic("coder", "s3cret");
        assert_eq!(
            c.authenticate(&b, Some("coder"), None, None, Some(&cert), now())
                .unwrap()
                .method(),
            ClientMethod::Secret
        );
        // An entry with certificates only and a secret in the request: the secret path refuses.
        assert_eq!(
            code(c.authenticate(&h, Some("solo"), Some("x"), None, Some(&cert), now())),
            "client_authentication_failed"
        );
    }

    #[test]
    fn a_client_id_with_a_certificate_counts_as_presented() {
        let (cert, _) = client_cert();
        let h = HeaderMap::new();
        assert!(presented(&h, Some("coder"), None, None, Some(&cert)).unwrap());
        assert!(!presented(&h, Some("coder"), None, None, None).unwrap());
        assert!(!presented(&h, None, None, None, Some(&cert)).unwrap());
        assert!(presented(&h, None, Some("s"), None, None).unwrap());
        assert!(presented(&h, None, None, Some("a.b.c"), None).unwrap());
        assert!(presented(&basic("a", "b"), None, None, None, None).unwrap());
        assert!(!presented(&h, None, None, None, None).unwrap());
    }

    #[test]
    fn the_keyed_log_limit_stays_bounded_past_its_key_cap() {
        let limit = KeyedLogLimit::<usize>::default();
        let keys = LOG_LIMIT_KEYS + 1;
        let lines = |a: &Admitted| usize::from(a.own.is_some()) + usize::from(a.overflow.is_some());
        // Ten rounds over 257 keys in one window: one own line per key that has a slot, and
        // one overflow line, owned by no key, for the key past the cap.
        let (mut own, mut over) = (0, Vec::new());
        for _ in 0..10 {
            for k in 0..keys {
                let a = limit.admit(k, 100);
                own += usize::from(a.own.is_some());
                over.extend(a.overflow);
            }
        }
        assert_eq!(own, LOG_LIMIT_KEYS);
        assert_eq!(over, [1], "the overflow line counts the call that made it");
        assert!(
            limit.admit(keys - 1, 100).own.is_none(),
            "never an own line past the cap"
        );
        // Many more keys, still in the window: nothing more is written.
        for k in keys..keys * 10 {
            assert_eq!(limit.admit(k, 105), Admitted::default());
        }
        // The next window: key 0's own line with its 9, and on the same call, though key 0 has
        // a slot, the overflow's count of the other lines (9 + 1 + 2313).
        let a = limit.admit(0, 110);
        assert_eq!(a.own, Some(9));
        assert_eq!(a.overflow, Some(9 + 1 + (keys * 10 - keys) as u64));
        let mut logged = 0;
        for k in 1..keys * 10 {
            logged += lines(&limit.admit(k, 110));
        }
        assert!(logged <= LOG_LIMIT_KEYS + 1, "{logged}");
    }

    /// A count carried into the overflow slot from a dropped slot is given later, also when
    /// the map has room again and no key overflows any more.
    #[test]
    fn a_carried_overflow_count_is_given_with_room_in_the_map() {
        let limit = KeyedLogLimit::<usize>::default();
        for k in 0..LOG_LIMIT_KEYS {
            assert_eq!(limit.admit(k, 100).own, Some(0));
            assert_eq!(limit.admit(k, 101).own, None);
        }
        // A new key after the window drops every slot (each had 1 left out) and takes one.
        let a = limit.admit(LOG_LIMIT_KEYS, 120);
        assert_eq!(a.own, Some(0));
        assert_eq!(a.overflow, Some(LOG_LIMIT_KEYS as u64));
        // Nothing is left to give.
        assert_eq!(limit.admit(LOG_LIMIT_KEYS, 140).overflow, None);
    }

    #[test]
    fn the_bound_refusal_log_is_limited() {
        let limit = LogLimit::default();
        assert_eq!(limit.admit(100), Some(0));
        assert_eq!(limit.admit(100), None);
        assert_eq!(limit.admit(109), None);
        assert_eq!(limit.admit(110), Some(2));
        assert_eq!(limit.admit(111), None);
        // A clock set back logs again.
        assert_eq!(limit.admit(50), Some(1));
    }

    #[test]
    fn client_method_strings() {
        assert_eq!(ClientMethod::Secret.as_str(), "client_secret");
        assert_eq!(ClientMethod::PrivateKeyJwt.as_str(), "private_key_jwt");
        assert_eq!(
            ClientMethod::SelfSignedTls.as_str(),
            "self_signed_tls_client_auth"
        );
        assert_eq!(
            ClientMethod::SelfSignedTls.with_actor_token(),
            "actor_token+self_signed_tls_client_auth"
        );
        assert_eq!(
            ClientMethod::Secret.with_actor_token(),
            "actor_token+client_secret"
        );
    }

    /// The digest of a list without certificates is the one the code gave before they
    /// existed (a fixed value); an entry with certificates gets one more member; the order of
    /// the thumbprints is no change, a new set is.
    #[test]
    fn the_list_digest_and_the_changes_cover_certificates() {
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let sha256 = |list: &[AgentConfig]| list_sha256(list, &built(list));
        let changed = |old: &[AgentConfig], new: &[AgentConfig]| {
            entry_changes((old, &built(old)), (new, &built(new))).changed
        };
        let s = AgentConfig::with_secret_sha256("planner", sha("p"));
        assert_eq!(
            sha256(std::slice::from_ref(&s)),
            "2344eebf03579c4299b82a1cbadce9f3e3c2dbc0fa2758e713d38b3353821746"
        );
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let ab = pinned("coder", &[&a, &b]);
        let ba = pinned("coder", &[&b, &a]);
        let only_a = pinned("coder", &[&a]);
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        assert_eq!(
            sha256(&[s.clone(), ab.clone()]),
            digest(json!([
                ["coder", null, [], {"tls_client_cert_sha256": [a, b]}],
                ["planner", sha("p"), []]
            ]))
        );
        assert_eq!(
            sha256(std::slice::from_ref(&ab)),
            sha256(std::slice::from_ref(&ba))
        );
        assert!(changed(std::slice::from_ref(&ab), std::slice::from_ref(&ba)).is_empty());
        assert_eq!(
            changed(std::slice::from_ref(&ab), std::slice::from_ref(&only_a)),
            ["coder"]
        );
        assert_ne!(
            sha256(std::slice::from_ref(&ab)),
            sha256(std::slice::from_ref(&only_a))
        );
        // Adding certificates to an entry that had a secret is a change.
        let mut with = s.clone();
        with.tls_client_cert_sha256 = Some(vec![a.clone()]);
        assert_eq!(
            changed(std::slice::from_ref(&s), std::slice::from_ref(&with)),
            ["planner"]
        );
        assert_ne!(sha256(std::slice::from_ref(&s)), sha256(&[with]));
        // With jwks_url as well: the certificate member comes after its four.
        let url = AgentConfig {
            tls_client_cert_sha256: Some(vec![a.clone()]),
            ..AgentConfig::with_jwks_url("coder", "https://keys.example/a")
        };
        assert_eq!(
            sha256(&[url]),
            digest(json!([[
                "coder",
                null,
                [],
                "https://keys.example/a",
                300,
                null,
                null,
                {"tls_client_cert_sha256": [a]}
            ]]))
        );
    }

    /// `tls_client_cert_sha256` is refused at startup and at reload unless the listener asks
    /// for client certificates; with actor_auth = "actor_token" it is a warning.
    #[test]
    fn certificates_need_a_listener_that_asks_for_them() {
        let pin = "ab".repeat(32);
        let mut config = crate::config::Config::default();
        let off = ClientRules::from_config(&config);
        let agent = [pinned("coder", &[&pin])];
        let secret = [AgentConfig::with_secret_sha256("gw", sha("g"))];
        for (agents, peps, section) in [
            (&agent[..], &secret[..], "[[agents]] `coder`"),
            (&secret[..], &[pinned("gw2", &[&pin])][..], "[[peps]] `gw2`"),
        ] {
            let e = off
                .check(agents, peps, OffsetDateTime::now_utc())
                .err()
                .unwrap()
                .to_string();
            assert!(
                e.starts_with(&format!(
                    "{section}: tls_client_cert_sha256 needs [server.tls]"
                )),
                "{e}"
            );
        }
        config.server.public_url = Some("https://localhost:8443".into());
        config.server.tls = Some(crate::config::ServerTlsSection {
            cert_pem_path: "c".into(),
            key_pem_path: "k".into(),
            client_certificates: crate::config::ClientCertificates::Off,
            key_exchange: crate::config::KeyExchange::default(),
        });
        let tls_off = ClientRules::from_config(&config);
        assert!(tls_off
            .check(&agent, &secret, OffsetDateTime::now_utc())
            .is_err());
        config.server.tls.as_mut().unwrap().client_certificates =
            crate::config::ClientCertificates::Optional;
        let on = ClientRules::from_config(&config);
        let (sets, warnings) = on
            .check(&agent, &secret, OffsetDateTime::now_utc())
            .unwrap();
        assert!(sets.agents.iter().next().unwrap().has_certificates());
        assert!(warnings.is_empty(), "{warnings:?}");
        // The same thumbprint on an agent and a PEP is allowed: different lists.
        on.check(&agent, &[pinned("gw", &[&pin])], OffsetDateTime::now_utc())
            .unwrap();
        config.token.actor_auth = ActorAuth::ActorToken;
        let (_, warnings) = ClientRules::from_config(&config)
            .check(&agent, &secret, OffsetDateTime::now_utc())
            .unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("tls_client_cert_sha256")
                && w.contains("actor_auth = \"actor_token\"")),
            "{warnings:?}"
        );
    }

    /// The warnings name the first agents an identity provider's `client_ids` leaves out and
    /// count the others, so that they do not grow with both lists.
    #[test]
    fn the_client_id_warnings_name_some_agents_and_count_the_rest() {
        let idp = |i: usize, ids: &str| {
            let idp = serde_json::json!({
                "issuer": format!("https://idp{i}.example"),
                "jwks_url": format!("https://idp{i}.example/jwks"),
                "client_ids": if ids.is_empty() { json!({}) } else { json!({ids: "app"}) },
            });
            serde_json::from_value(idp).unwrap()
        };
        let config = crate::config::Config {
            idps: vec![idp(0, ""), idp(1, "a03")],
            ..Default::default()
        };
        let warned = |agents: usize| {
            let agents: Vec<_> = (0..agents)
                .map(|i| AgentConfig::with_secret_sha256(format!("a{i:02}"), sha("c")))
                .collect();
            let (_, mut warnings) = ClientRules::from_config(&config)
                .check(&agents, &[], OffsetDateTime::now_utc())
                .unwrap();
            warnings.retain(|w| w.contains("client_ids has no entry"));
            warnings
        };
        // The first provider's agents take the 16 names, so those of the second, all but `a03`,
        // are counted only.
        let few = warned(16);
        assert_eq!(few.len(), 17, "{few:?}");
        assert!(few[..16]
            .iter()
            .all(|w| w.contains("idp0") && w.contains("for the agent `a")));
        assert!(
            few[16].contains("idp1") && few[16].contains("no entry for 15 agent(s)"),
            "{few:?}"
        );
        let many = warned(40);
        assert_eq!(many.len(), 18, "{many:?}");
        assert!(
            many[16].contains("idp0") && many[16].contains("no entry for 24 other agent(s)"),
            "{many:?}"
        );
        assert!(
            many[17].contains("idp1") && many[17].contains("no entry for 39 agent(s)"),
            "{many:?}"
        );
        // What the first provider leaves of the 16 is the second's.
        let both = warned(7);
        assert_eq!(both.len(), 13, "{both:?}");
        assert!(both.iter().all(|w| w.contains("for the agent `a")));
        assert!(!both
            .iter()
            .any(|w| w.contains("idp1") && w.contains("`a03`")));
    }

    /// An id in a warning is escaped and at most 200 characters of it are there.
    #[test]
    fn a_warning_shows_a_long_id_cut() {
        assert_eq!(shown("a\nb"), "a\\nb");
        assert_eq!(shown(&"x".repeat(200)), "x".repeat(200));
        let cut = format!("{}\u{2026}", "\\n".repeat(200));
        assert_eq!(shown(&"\n".repeat(1_000)), cut);
    }

    /// A long list is checked, searched and compared with its successor in time that grows with
    /// its length. Each step here walks the list once; one that walked it for each entry would
    /// take far longer than the bound.
    #[test]
    fn a_long_list_of_clients_is_checked_and_searched_in_bounded_time() {
        const N: usize = 60_000;
        let id = |i: usize| format!("agent-with-a-name-{i:06}");
        let agents: Vec<_> = (0..N)
            .map(|i| AgentConfig::with_secret_sha256(id(i), sha("c")))
            .collect();
        let rules = ClientRules::from_config(&crate::config::Config::default());
        let started = std::time::Instant::now();
        let (clients, _) = rules
            .check(&agents, &[], OffsetDateTime::now_utc())
            .unwrap();
        for i in 0..N {
            assert_eq!(clients.agents.find(&id(i)).unwrap().id, id(i));
        }
        assert!(clients.agents.find("agent-with-a-name").is_none());

        // The reload of the platform's list: one entry changed, one removed, one added.
        let mut next = agents.clone();
        next[7] = AgentConfig::with_secret_sha256(id(7), sha("d"));
        next[8] = AgentConfig::with_secret_sha256(id(N), sha("c"));
        let (next, _) = rules.check(&next, &[], OffsetDateTime::now_utc()).unwrap();
        let (changes, _) = clients.changes_to(&next);
        assert_eq!(changes.added, [id(N)]);
        assert_eq!(changes.removed, [id(8)]);
        assert_eq!(changes.changed.len(), 1);
        assert!(!clients.only_removes(&next));
        let (fewer, _) = rules
            .check(&agents[..N - 1], &[], OffsetDateTime::now_utc())
            .unwrap();
        assert!(clients.only_removes(&fewer));

        // Each entry names an endpoint, and no entry has its SPIFFE ID.
        let mut endpoints = agents;
        for (i, a) in endpoints.iter_mut().enumerate() {
            a.tls_client_auth_san_uri = Some(format!("spiffe://t{i}.example/client"));
            a.tls_client_spiffe_bundle_profile =
                Some(crate::config::SpiffeBundleProfile::HttpsSpiffe);
            a.tls_client_spiffe_bundle_endpoint_spiffe_id =
                Some(format!("spiffe://t{i}.example/spire"));
        }
        check_endpoint_ids(&[("[[agents]]", &endpoints), ("[[peps]]", &[])]).unwrap();
        // The last one names the first one's: refused, with the first entry that has it.
        endpoints[N - 1].tls_client_spiffe_bundle_endpoint_spiffe_id =
            Some("spiffe://t0.example/client".to_owned());
        let e = check_endpoint_ids(&[("[[agents]]", &endpoints), ("[[peps]]", &[])]).unwrap_err();
        assert!(
            e.to_string()
                .contains(&format!("of [[agents]] `{}`", id(0))),
            "{e}"
        );

        let took = started.elapsed();
        assert!(took < Duration::from_secs(30), "{took:?}");
        eprintln!("checked in {took:?}");
    }

    /// The warning about an agent with no client id at an identity provider names the provider's
    /// issuer without the user info of a URL.
    #[test]
    fn the_client_id_warning_shows_no_user_info() {
        let idp = serde_json::json!({
            "issuer": "https://u:s3cret@idp.example",
            "jwks_url": "https://idp.example/jwks",
        });
        let config = crate::config::Config {
            idps: vec![serde_json::from_value(idp).unwrap()],
            ..Default::default()
        };
        let agent = [AgentConfig::with_secret_sha256("coder", sha("c"))];
        let (_, warnings) = ClientRules::from_config(&config)
            .check(&agent, &[], OffsetDateTime::now_utc())
            .unwrap();
        let w = warnings
            .iter()
            .find(|w| w.contains("client_ids has no entry"))
            .unwrap();
        assert!(
            w.contains("`https://***@idp.example/`") && !w.contains("s3cret"),
            "{w}"
        );
    }

    // --- TLS client certificates from a CA (RFC 8705 tls_client_auth) ---------------------

    const CODER_ID: &str = "spiffe://example.org/ns/agents/sa/coder";
    const REVIEWER_ID: &str = "spiffe://example.org/ns/agents/sa/reviewer";

    /// A CA for the `tls_client_auth` tests, its certificate written to a file.
    struct TestCa {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        pem: String,
        der: Vec<u8>,
    }

    impl TestCa {
        fn new(name: &str) -> Self {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            // Valid at [`now`] too, where the SPIFFE bundle tests read it as a root.
            params.not_before = now() - time::Duration::days(1);
            Self::with_dates(name, params.not_before, params.not_after)
        }

        /// A CA valid from `not_before` to `not_after`.
        fn with_dates(name: &str, not_before: OffsetDateTime, not_after: OffsetDateTime) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.not_before = not_before;
            params.not_after = not_after;
            let cert = params.self_signed(&key).unwrap();
            let (pem, der) = (cert.pem(), cert.der().to_vec());
            Self {
                params,
                key,
                pem,
                der,
            }
        }

        fn write(&self, dir: &std::path::Path, name: &str) -> std::path::PathBuf {
            let path = dir.join(name);
            std::fs::write(&path, &self.pem).unwrap();
            path
        }

        /// A client certificate with these names, valid around [`now`].
        fn client(&self, names: Vec<rcgen::SanType>) -> ClientCertificate {
            self.client_dated(
                names,
                now() - time::Duration::days(1),
                now() + time::Duration::days(1),
            )
        }

        /// A client certificate with these names and dates.
        fn client_dated(
            &self,
            names: Vec<rcgen::SanType>,
            not_before: OffsetDateTime,
            not_after: OffsetDateTime,
        ) -> ClientCertificate {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.subject_alt_names = names;
            params.not_before = not_before;
            params.not_after = not_after;
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            ClientCertificate::new(params.signed_by(&key, &issuer).unwrap().der().clone())
        }
    }

    // --- tls_client_cert_from_jwks (x5c in the client's JWK Set) ----------------------------

    /// A self-signed client certificate of a new P-256 key, valid around [`now`] with `edit`
    /// applied, and the key's public JWK with `kid` and the certificate as its `x5c`.
    fn x5c_key(
        kid: &str,
        edit: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> (ClientCertificate, Value) {
        // Named, not rcgen's default: the JWK below is written for this curve.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client".to_string()]).unwrap();
        params.not_before = now() - time::Duration::days(1);
        params.not_after = now() + time::Duration::days(1);
        edit(&mut params);
        let der = params.self_signed(&key).unwrap().der().clone();
        let raw = key.public_key_raw();
        let jwk = json!({"kty": "EC", "crv": "P-256", "kid": kid,
                         "x": URL_SAFE_NO_PAD.encode(&raw[1..33]),
                         "y": URL_SAFE_NO_PAD.encode(&raw[33..]),
                         "x5c": [STANDARD.encode(der.as_ref())]});
        (ClientCertificate::new(der), jwk)
    }

    /// An entry with `jwks` and `tls_client_cert_from_jwks = true`.
    fn from_jwks(id: &str, keys: &[Value]) -> AgentConfig {
        AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_jwks(id, jwks(keys))
        }
    }

    #[test]
    fn tls_client_cert_from_jwks_is_checked() {
        let refused =
            |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap_err().to_string();
        let (_, k1) = x5c_key("k1", |_| {});
        let (other_cert, k2) = x5c_key("k2", |_| {});
        // A certificate in jwks is a credential.
        let c =
            Clients::agents(&[from_jwks("coder", std::slice::from_ref(&k1))], policy()).unwrap();
        let e = c.iter().next().unwrap();
        assert!(e.has_certificates() && e.has_keys() && !e.has_secret());
        // Off: the same key is a key only, as before.
        let c = Clients::agents(
            &[AgentConfig::with_jwks(
                "coder",
                jwks(std::slice::from_ref(&k1)),
            )],
            policy(),
        )
        .unwrap();
        assert!(!c.iter().next().unwrap().has_certificates());
        // An x5c or x5t#S256 of the wrong type is a fixed text that quotes nothing.
        for (member, value) in [
            ("x5c", json!("SECRET-LOOKING-TEXT")),
            ("x5c", json!(["SECRET-LOOKING-TEXT"])),
            ("x5t#S256", json!(["SECRET-LOOKING-TEXT"])),
        ] {
            let mut key = k1.clone();
            key[member] = value;
            let e = refused(&[from_jwks("coder", &[key])]);
            assert!(
                e.starts_with("[[agents]] `coder`: jwks: key 0 (kid `k1`): "),
                "{e}"
            );
            assert!(!e.contains("SECRET"), "{e}");
        }
        // Needs jwks or jwks_url.
        let bare = AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_secret_sha256("coder", sha("s"))
        };
        let e = refused(&[bare]);
        assert!(
            e.starts_with(
                "[[agents]] `coder`: tls_client_cert_from_jwks = true needs jwks or jwks_url"
            ),
            "{e}"
        );
        // Not with pins, not with a CA.
        let e = refused(&[AgentConfig {
            tls_client_cert_sha256: Some(vec!["ab".repeat(32)]),
            ..from_jwks("coder", std::slice::from_ref(&k1))
        }]);
        assert!(
            e.contains("tls_client_cert_sha256 or tls_client_cert_from_jwks, not both"),
            "{e}"
        );
        for edit in [
            |a: &mut AgentConfig| a.tls_client_ca_pem_path = Some("/no/such/ca.pem".into()),
            |a: &mut AgentConfig| a.tls_client_auth_san_dns = Some("coder.example".into()),
        ] {
            let mut a = from_jwks("coder", std::slice::from_ref(&k1));
            edit(&mut a);
            let e = refused(&[a]);
            assert!(
                e.contains("tls_client_ca_pem_path (certificates from a CA), not both"),
                "{e}"
            );
        }
        // CRLs never apply here.
        let e = refused(&[AgentConfig {
            tls_client_crl_paths: Some(vec!["/no/such.crl".into()]),
            ..from_jwks("coder", std::slice::from_ref(&k1))
        }]);
        assert!(e.contains("CRLs apply to certificates from a CA"), "{e}");
        // Inline: at least one key with x5c.
        let mut plain = k1.clone();
        plain.as_object_mut().unwrap().remove("x5c");
        let e = refused(&[from_jwks("coder", std::slice::from_ref(&plain))]);
        assert!(e.contains("needs a key with x5c in jwks"), "{e}");
        // A key without x5c next to one with it is fine: a key for assertions only.
        Clients::agents(&[from_jwks("coder", &[plain, k2.clone()])], policy()).unwrap();
        // A bad x5c stops the start, with the entry named and nothing of the file shown.
        let mut swapped = k1.clone();
        swapped["x5c"] = k2["x5c"].clone();
        let e = refused(&[from_jwks("coder", std::slice::from_ref(&swapped))]);
        assert!(
            e.starts_with("[[agents]] `coder`: jwks: key 0 (kid `k1`): the public key of x5c certificate 0 is not this JWK's key"),
            "{e}"
        );
        assert!(!e.contains(&k2["x5c"][0].as_str().unwrap()[..16]), "{e}");
        let mut url_safe = k1.clone();
        url_safe["x5c"] = json!([URL_SAFE_NO_PAD.encode(other_cert.der().as_ref())]);
        let e = refused(&[from_jwks("coder", std::slice::from_ref(&url_safe))]);
        assert!(e.contains("not standard base64"), "{e}");
        // Off, the same bad x5c is ignored, as it always was.
        for k in [swapped, url_safe] {
            Clients::agents(&[AgentConfig::with_jwks("coder", jwks(&[k]))], policy()).unwrap();
        }
        // One certificate, one client: two keys, two entries, a pin and an x5c.
        let mut k1_again = k1.clone();
        k1_again["kid"] = "k1b".into();
        let e = refused(&[from_jwks("coder", &[k1.clone(), k1_again.clone()])]);
        assert!(
            e.contains("its x5c certificate is also another key's"),
            "{e}"
        );
        let e = refused(&[
            from_jwks("a", std::slice::from_ref(&k1)),
            from_jwks("b", &[k1_again]),
        ]);
        assert!(
            e.starts_with("[[agents]] `b`: a certificate in its jwks (x5c) is also one of `a`"),
            "{e}"
        );
        let cert1: [u8; 32] =
            Clients::agents(&[from_jwks("a", std::slice::from_ref(&k1))], policy())
                .unwrap()
                .iter()
                .next()
                .unwrap()
                .x5c_sha256[0];
        let e = refused(&[
            from_jwks("a", std::slice::from_ref(&k1)),
            pinned("b", &[&hex::encode(cert1)]),
        ]);
        assert!(
            e.starts_with("[[agents]] `b`: a tls_client_cert_sha256 value is also listed by `a`"),
            "{e}"
        );
        // An agent and a PEP may share one: different lists.
        let rules = ClientRules::from_config(&tls_config());
        rules
            .check(
                &[from_jwks("a", std::slice::from_ref(&k1))],
                &[from_jwks("a-pep", std::slice::from_ref(&k1))],
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        // The TOML key parses, defaults to false, and is not written when false.
        let cfg = crate::config::Config::from_toml(
            "[[agents]]\nid = \"coder\"\njwks_url = \"https://keys.example/a\"\n\
             tls_client_cert_from_jwks = true\n",
        )
        .unwrap();
        assert!(cfg.agents[0].tls_client_cert_from_jwks);
        let cfg = crate::config::Config::from_toml(
            "[[agents]]\nid = \"coder\"\njwks_url = \"https://keys.example/a\"\n",
        )
        .unwrap();
        assert!(!cfg.agents[0].tls_client_cert_from_jwks);
        assert!(!serde_json::to_string(&cfg.agents[0])
            .unwrap()
            .contains("tls_client_cert_from_jwks"));
        assert!(crate::config::Config::from_toml(
            "[[agents]]\nid = \"coder\"\njwks_url = \"https://keys.example/a\"\n\
             tls_client_cert_from_jwks = \"yes\"\n",
        )
        .is_err());
    }

    /// A config whose listener asks for client certificates.
    fn tls_config() -> crate::config::Config {
        let mut config = crate::config::Config::default();
        config.server.public_url = Some("https://localhost:8443".into());
        config.server.tls = Some(crate::config::ServerTlsSection {
            cert_pem_path: "c".into(),
            key_pem_path: "k".into(),
            client_certificates: crate::config::ClientCertificates::Optional,
            key_exchange: crate::config::KeyExchange::default(),
        });
        config
    }

    /// Without a listener that takes client certificates the setting is refused, as pins are.
    #[test]
    fn tls_client_cert_from_jwks_needs_a_listener_that_asks_for_certificates() {
        let (_, k) = x5c_key("k", |_| {});
        let off = ClientRules::from_config(&crate::config::Config::default());
        let url = AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_jwks_url("coder", "https://keys.example/a")
        };
        for agents in [
            vec![from_jwks("coder", std::slice::from_ref(&k))],
            vec![url],
        ] {
            let e = off
                .check(&agents, &[], OffsetDateTime::now_utc())
                .err()
                .unwrap()
                .to_string();
            assert!(
                e.starts_with("[[agents]] `coder`: tls_client_cert_from_jwks needs [server.tls]"),
                "{e}"
            );
            ClientRules::from_config(&tls_config())
                .check(&agents, &[], OffsetDateTime::now_utc())
                .unwrap();
        }
    }

    #[test]
    fn a_certificate_in_jwks_authenticates_its_client() {
        let (cert, k1) = x5c_key("k1", |_| {});
        let (next, k2) = x5c_key("k2", |_| {});
        let (expired, k3) = x5c_key("k3", |p| {
            p.not_after = now() - time::Duration::hours(1);
        });
        let (server_only, k4) = x5c_key("k4", |p| {
            p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        });
        let (stranger, _) = x5c_key("x", |_| {});
        let (pin_cert, pin_hex) = client_cert();
        let c = Clients::agents(
            &[
                from_jwks("coder", &[k1.clone(), k2, k3.clone(), k4]),
                // Its keys carry x5c, but the setting is off.
                AgentConfig::with_jwks("planner", jwks(&[k3])),
                pinned("reviewer", &[&pin_hex]),
            ],
            policy(),
        )
        .unwrap();
        let h = HeaderMap::new();
        let none = FetchedKey::none();
        let auth = |id: &str, crt: &ClientCertificate| {
            c.authenticate_with(&h, Some(id), None, None, &none, Some(crt), now())
        };
        // Either registered certificate authenticates: a rotation.
        for crt in [&cert, &next] {
            let a = auth("coder", crt).unwrap();
            assert_eq!(a.id(), "coder");
            assert_eq!(a.method(), ClientMethod::SelfSignedTls);
            assert_eq!(
                a.client_cert_audit(),
                Some(json!({"x5t#S256": crt.x5t_s256(), "source": "tls", "x5c": "jwks"}))
            );
            assert!(a.replay.is_none());
        }
        // A pinned certificate's record is as before: no `x5c` member.
        assert_eq!(
            auth("reviewer", &pin_cert).unwrap().client_cert_audit(),
            Some(json!({"x5t#S256": pin_cert.x5t_s256(), "source": "tls"}))
        );
        // Every refusal is the one answer (SR-110): a certificate no key registers, an expired
        // or a server-only one that a key registers, the certificate of another entry, a key's
        // certificate while the setting is off, an unknown id.
        let reference = auth("coder", &stranger).unwrap_err();
        for refused in [
            auth("coder", &expired),
            auth("coder", &server_only),
            auth("coder", &pin_cert),
            auth("reviewer", &cert),
            auth("planner", &expired),
            auth("nobody", &cert),
        ] {
            let e = refused.unwrap_err();
            assert_eq!(e.status, StatusCode::UNAUTHORIZED);
            assert_eq!(e.description, Some("client_authentication_failed"));
            assert_eq!(e.detail, reference.detail);
            assert_eq!(e.code, reference.code);
        }
        // The thumbprint alone is not enough: the bytes must be the x5c's. (A different
        // certificate with the same SHA-256 cannot be made; the check is the DER compare.)
        let coder = c.find("coder").unwrap();
        assert!(coder.keys[0].x5c.as_ref().unwrap().is(&cert));
        assert!(!coder.keys[0].x5c.as_ref().unwrap().is(&next));
        // A body secret or an assertion decides instead of the certificate.
        assert_eq!(
            code(c.authenticate_with(
                &h,
                Some("coder"),
                Some("x"),
                None,
                &none,
                Some(&cert),
                now()
            )),
            "client_authentication_failed"
        );
        // The key with x5c still verifies assertions: it is a key of the entry.
        assert!(coder.keys.iter().all(|k| k.alg == Algorithm::ES256));
    }

    /// For an entry with `jwks_url`, the certificate is decided by what
    /// [`Clients::fetch_certificate`] found; without that lookup it is refused (fail closed).
    #[test]
    fn a_certificate_in_a_fetched_set_is_decided_by_the_lookup() {
        let (cert, k1) = x5c_key("k1", |_| {});
        let (expired, _) = x5c_key("k3", |p| {
            p.not_after = now() - time::Duration::hours(1);
        });
        let url = AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_jwks_url("coder", "https://keys.example/a")
        };
        let url_off = AgentConfig::with_jwks_url("planner", "https://keys.example/b");
        let c = Clients::agents(
            &[url.clone(), url_off, from_jwks("reviewer", &[k1])],
            policy(),
        )
        .unwrap();
        let coder = c.find("coder").unwrap();
        let cache = coder.remote.clone().unwrap();
        let planner_cache = c.find("planner").unwrap().remote.clone().unwrap();
        let h = HeaderMap::new();
        let with =
            |client: &str, cache: &Arc<JwksCache<ClientKey>>, crt: &ClientCertificate, outcome| {
                FetchedKey {
                    assertion: None,
                    certs: vec![FetchedCert {
                        client: client.into(),
                        cache: Arc::clone(cache),
                        sha256: *crt.sha256(),
                        outcome,
                    }],
                    bundles: Vec::new(),
                }
            };
        let auth = |id: &str, f: &FetchedKey, crt: &ClientCertificate| {
            c.authenticate_with(&h, Some(id), None, None, f, Some(crt), now())
        };
        // Not looked up: refused.
        assert_eq!(
            code(auth("coder", &FetchedKey::none(), &expired)),
            "client_authentication_failed"
        );
        // Found: accepted, and the record says where.
        let (fresh, _) = x5c_key("k9", |_| {});
        let found = with("coder", &cache, &fresh, Ok(()));
        let a = auth("coder", &found, &fresh).unwrap();
        assert_eq!(a.method(), ClientMethod::SelfSignedTls);
        assert_eq!(
            a.client_cert_audit(),
            Some(json!({"x5t#S256": fresh.x5t_s256(), "source": "tls", "x5c": "jwks_url"}))
        );
        // Found, but for another certificate, another entry or another cache: refused.
        assert_eq!(
            code(auth("coder", &found, &cert)),
            "client_authentication_failed"
        );
        assert_eq!(
            code(auth(
                "coder",
                &with("coder", &planner_cache, &fresh, Ok(())),
                &fresh
            )),
            "client_authentication_failed"
        );
        assert_eq!(
            code(auth(
                "planner",
                &with("planner", &planner_cache, &fresh, Ok(())),
                &fresh
            )),
            "client_authentication_failed"
        );
        // Not found, or the set unavailable: refused.
        for why in ["x5c_mismatch", "jwks_unavailable"] {
            assert_eq!(
                code(auth(
                    "coder",
                    &with("coder", &cache, &fresh, Err(why)),
                    &fresh
                )),
                "client_authentication_failed"
            );
        }
        // Found, but expired: the dates are checked as for a pin.
        assert_eq!(
            code(auth(
                "coder",
                &with("coder", &cache, &expired, Ok(())),
                &expired
            )),
            "client_authentication_failed"
        );
        // Found, but the config gives the certificate to another entry: refused.
        assert_eq!(
            code(auth("coder", &with("coder", &cache, &cert, Ok(())), &cert)),
            "client_authentication_failed"
        );
        // That entry itself is fine.
        assert!(auth("reviewer", &FetchedKey::none(), &cert).is_ok());
    }

    /// The lookup goes through the entry's cache, so it fetches nothing for a request without
    /// a certificate, for an entry without the setting, or twice for one id.
    #[tokio::test]
    async fn fetch_certificate_only_looks_where_it_may() {
        let (cert, _) = x5c_key("k1", |_| {});
        let c = Clients::agents(
            &[
                // Loopback, port 9: nothing answers, the lookup fails at once.
                AgentConfig {
                    tls_client_cert_from_jwks: true,
                    ..AgentConfig::with_jwks_url("coder", "http://127.0.0.1:9/jwks")
                },
                AgentConfig::with_jwks_url("planner", "http://127.0.0.1:9/jwks"),
            ],
            policy(),
        )
        .unwrap();
        assert!(c.fetches_certificates_of("coder"));
        assert!(!c.fetches_certificates_of("planner"));
        assert!(!c.fetches_certificates_of("nobody"));
        let mut f = FetchedKey::none();
        c.fetch_certificate(&mut f, &["coder"], None, now()).await;
        assert!(f.certs.is_empty());
        c.fetch_certificate(&mut f, &["planner", "nobody"], Some(&cert), now())
            .await;
        assert!(f.certs.is_empty());
        c.fetch_certificate(&mut f, &["coder", "coder"], Some(&cert), now())
            .await;
        assert_eq!(f.certs.len(), 1);
        assert_eq!(f.certs[0].outcome, Err("jwks_unavailable"));
        // Asked again with the same certificate: nothing new.
        c.fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert_eq!(f.certs.len(), 1);
    }

    /// A certificate that is not usable is never looked up, and one request makes at most
    /// `MAX_CERTIFICATE_LOOKUPS` lookups: the others are refused without one.
    #[tokio::test]
    async fn fetch_certificate_is_bounded() {
        let entry = |id: &str| AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_jwks_url(id, format!("http://127.0.0.1:9/{id}"))
        };
        let c = Clients::agents(&[entry("a"), entry("b"), entry("c")], policy()).unwrap();
        let (expired, _) = x5c_key("k1", |p| {
            p.not_before = now() - time::Duration::days(2);
            p.not_after = now() - time::Duration::days(1);
        });
        let mut f = FetchedKey::none();
        c.fetch_certificate(&mut f, &["a", "b", "c"], Some(&expired), now())
            .await;
        let outcomes: Vec<_> = f.certs.iter().map(|c| c.outcome).collect();
        assert_eq!(outcomes, [Err("certificate_expired"); 3]);
        // No lookup was made, so none failed: nothing started a backoff either.
        let (cert, _) = x5c_key("k1", |_| {});
        let mut f = FetchedKey::none();
        c.fetch_certificate(&mut f, &["a", "b", "c"], Some(&cert), now())
            .await;
        let outcomes: Vec<_> = f.certs.iter().map(|c| c.outcome).collect();
        assert_eq!(MAX_CERTIFICATE_LOOKUPS, 2);
        assert_eq!(
            outcomes,
            [
                Err("jwks_unavailable"),
                Err("jwks_unavailable"),
                Err("too_many_certificate_lookups")
            ]
        );
        // The check refuses the third with the one answer.
        let refused = c.authenticate_with(
            &HeaderMap::new(),
            Some("c"),
            None,
            None,
            &f,
            Some(&cert),
            now(),
        );
        assert_eq!(code(refused), "client_authentication_failed");
    }

    /// Two entries that read their certificates from one key set are refused, also when the
    /// URLs differ only in how they are written; without the setting on both they are not.
    #[test]
    fn one_key_set_url_per_certificate_entry() {
        let entry = |id: &str, url: &str, on: bool| AgentConfig {
            tls_client_cert_from_jwks: on,
            ..AgentConfig::with_jwks_url(id, url)
        };
        let e = Clients::agents(
            &[
                entry("a", "https://keys.example/a/jwks.json", true),
                entry("b", "HTTPS://Keys.Example:443/a/./x/../jwks.json#k", true),
            ],
            policy(),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            e,
            "[[agents]] `b`: its jwks_url is also the jwks_url of `a`, and both have \
             tls_client_cert_from_jwks; use one key set per entry"
        );
        for (on_a, on_b) in [(true, false), (false, true), (false, false)] {
            Clients::agents(
                &[
                    entry("a", "https://keys.example/jwks.json", on_a),
                    entry("b", "https://keys.example/jwks.json", on_b),
                ],
                policy(),
            )
            .unwrap();
        }
        Clients::agents(
            &[
                entry("a", "https://keys.example/a.json", true),
                entry("b", "https://keys.example/b.json", true),
            ],
            policy(),
        )
        .unwrap();
    }

    /// With the setting, `jwks_ttl_seconds` is at most a day.
    #[test]
    fn the_key_set_ttl_of_a_certificate_entry_is_bounded() {
        let entry = |ttl: u64, on: bool| AgentConfig {
            tls_client_cert_from_jwks: on,
            jwks_ttl_seconds: Some(ttl),
            ..AgentConfig::with_jwks_url("a", "https://keys.example/jwks.json")
        };
        Clients::agents(&[entry(MAX_CERT_JWKS_TTL_SECONDS, true)], policy()).unwrap();
        Clients::agents(&[entry(MAX_CERT_JWKS_TTL_SECONDS + 1, false)], policy()).unwrap();
        let e = Clients::agents(&[entry(MAX_CERT_JWKS_TTL_SECONDS + 1, true)], policy())
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("[[agents]] `a`: jwks_ttl_seconds may be at most 86400 (one day)"),
            "{e}"
        );
    }

    /// The certificate path is taken only for a client id and a certificate with nothing else.
    #[test]
    fn the_certificate_client_is_the_one_authenticate_would_use() {
        let (cert, _) = client_cert();
        let h = HeaderMap::new();
        assert_eq!(
            certificate_client(&h, Some("coder"), None, None, Some(&cert)),
            Some("coder")
        );
        assert_eq!(
            certificate_client(&h, Some("coder"), None, None, None),
            None
        );
        assert_eq!(certificate_client(&h, None, None, None, Some(&cert)), None);
        assert_eq!(
            certificate_client(&h, Some("coder"), Some("s"), None, Some(&cert)),
            None
        );
        assert_eq!(
            certificate_client(&h, Some("coder"), None, Some("a.b.c"), Some(&cert)),
            None
        );
        assert_eq!(
            certificate_client(&basic("coder", "s"), Some("coder"), None, None, Some(&cert)),
            None
        );
        let mut bad = HeaderMap::new();
        bad.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic !!!"));
        assert_eq!(
            certificate_client(&bad, Some("coder"), None, None, Some(&cert)),
            None
        );
    }

    #[test]
    fn the_list_digest_and_the_changes_cover_tls_client_cert_from_jwks() {
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let sha256 = |list: &[AgentConfig]| list_sha256(list, &built(list));
        let changed = |old: &[AgentConfig], new: &[AgentConfig]| {
            entry_changes((old, &built(old)), (new, &built(new))).changed
        };
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        let (c1, k1) = x5c_key("k1", |_| {});
        let (_, k2) = x5c_key("k2", |_| {});
        let off = AgentConfig::with_jwks("coder", jwks(std::slice::from_ref(&k1)));
        let on = from_jwks("coder", std::slice::from_ref(&k1));
        // Off: the row of before, the keys' RFC 7638 thumbprints (which leave x5c out).
        assert_eq!(
            sha256(std::slice::from_ref(&off)),
            digest(json!([["coder", null, [jwk_thumbprint(&k1)]]]))
        );
        assert_eq!(
            sha256(std::slice::from_ref(&on)),
            digest(json!([[
                "coder", null, [jwk_thumbprint(&k1)],
                {"tls_client_cert_from_jwks": true, "x5c_sha256": [hex::encode(c1.sha256())]}
            ]]))
        );
        assert_eq!(
            changed(std::slice::from_ref(&off), std::slice::from_ref(&on)),
            ["coder"]
        );
        // Another certificate in the set is a change, in the digest too.
        let on2 = from_jwks("coder", &[k1.clone(), k2.clone()]);
        assert_eq!(
            changed(std::slice::from_ref(&on), std::slice::from_ref(&on2)),
            ["coder"]
        );
        assert_ne!(
            sha256(std::slice::from_ref(&on)),
            sha256(std::slice::from_ref(&on2))
        );
        // jwks_url: only the flag, the certificates change without a reload.
        let url = AgentConfig {
            tls_client_cert_from_jwks: true,
            ..AgentConfig::with_jwks_url("coder", "https://keys.example/a")
        };
        assert_eq!(
            sha256(std::slice::from_ref(&url)),
            digest(json!([[
                "coder", null, [], "https://keys.example/a", 300, null, null,
                {"tls_client_cert_from_jwks": true}
            ]]))
        );
        let url_off = AgentConfig::with_jwks_url("coder", "https://keys.example/a");
        assert_eq!(
            changed(std::slice::from_ref(&url_off), std::slice::from_ref(&url)),
            ["coder"]
        );
        assert!(changed(std::slice::from_ref(&url), std::slice::from_ref(&url)).is_empty());
    }

    fn uri(s: &str) -> rcgen::SanType {
        rcgen::SanType::URI(s.try_into().unwrap())
    }

    fn dns(s: &str) -> rcgen::SanType {
        rcgen::SanType::DnsName(s.try_into().unwrap())
    }

    #[test]
    fn tls_client_auth_settings_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let ca = TestCa::new("agents CA").write(dir.path(), "ca.pem");
        let refused = |a: AgentConfig| Clients::agents(&[a], policy()).unwrap_err().to_string();
        let entry = AgentConfig::with_tls_client_auth_san_uri("coder", &ca, CODER_ID);
        let c = Clients::agents(std::slice::from_ref(&entry), policy()).unwrap();
        let built = c.iter().next().unwrap();
        assert!(built.has_certificates() && !built.has_secret() && !built.has_keys());
        assert_eq!(built.certificate_key(), "tls_client_ca_pem_path");
        let by_dns = AgentConfig::with_tls_client_auth_san_dns("coder", &ca, "Coder.Agents");
        Clients::peps(std::slice::from_ref(&by_dns), policy()).unwrap();

        // A CA file without a name, a name without a CA file, two names.
        let e = refused(AgentConfig {
            tls_client_auth_san_uri: None,
            ..entry.clone()
        });
        assert!(
            e.starts_with(
                "[[agents]] `coder`: tls_client_ca_pem_path needs tls_client_auth_san_uri or \
                 tls_client_auth_san_dns"
            ),
            "{e}"
        );
        for name in [
            AgentConfig {
                tls_client_ca_pem_path: None,
                ..entry.clone()
            },
            AgentConfig {
                tls_client_ca_pem_path: None,
                ..by_dns.clone()
            },
        ] {
            let e = refused(name);
            assert!(e.contains("needs tls_client_ca_pem_path"), "{e}");
        }
        let e = refused(AgentConfig {
            tls_client_auth_san_dns: Some("coder.agents".into()),
            ..entry.clone()
        });
        assert!(
            e.contains("set tls_client_auth_san_uri or tls_client_auth_san_dns, not both"),
            "{e}"
        );
        // Not with pins; with a secret, fine.
        let e = refused(AgentConfig {
            tls_client_cert_sha256: Some(vec!["ab".repeat(32)]),
            ..entry.clone()
        });
        assert!(
            e.contains(
                "set tls_client_cert_sha256 (a self-signed certificate) or \
                        tls_client_ca_pem_path (certificates from a CA), not both"
            ),
            "{e}"
        );
        Clients::agents(
            &[AgentConfig {
                secret_sha256: Some(sha("s")),
                ..entry.clone()
            }],
            policy(),
        )
        .unwrap();
        // Bad names: the message names the key, never the value.
        for (uri_value, dns_value) in [
            (Some("spiffe://Example.org/x"), None),
            (Some("not a uri"), None),
            (None, Some("*.agents.internal")),
            (None, Some("10.0.0.1")),
        ] {
            let e = refused(AgentConfig {
                tls_client_auth_san_uri: uri_value.map(Into::into),
                tls_client_auth_san_dns: dns_value.map(Into::into),
                ..entry.clone()
            });
            let (key, value) = match (uri_value, dns_value) {
                (Some(v), _) => ("tls_client_auth_san_uri", v),
                (_, Some(v)) => ("tls_client_auth_san_dns", v),
                _ => unreachable!(),
            };
            assert!(e.starts_with(&format!("[[agents]] `coder`: {key} ")), "{e}");
            assert!(!e.contains(value), "{e}");
        }
        // A file that is not a CA file.
        let bad = dir.path().join("leaf.pem");
        std::fs::write(
            &bad,
            "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let e = refused(AgentConfig::with_tls_client_auth_san_uri(
            "coder", &bad, CODER_ID,
        ));
        assert!(
            e.contains("tls_client_ca_pem_path") && e.contains("holds a private key"),
            "{e}"
        );
        assert!(!e.contains("c2VjcmV0"), "{e}");
        let e = refused(AgentConfig::with_tls_client_auth_san_uri(
            "coder",
            dir.path().join("missing.pem"),
            CODER_ID,
        ));
        assert!(e.contains("cannot read the file"), "{e}");
        // One name, one client: the same name on two entries of a list is refused (a DNS name
        // without regard to case), on an agent and a PEP it is not.
        let e = Clients::agents(
            &[
                entry.clone(),
                AgentConfig::with_tls_client_auth_san_uri("other", &ca, CODER_ID),
            ],
            policy(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.starts_with(
                "[[agents]] `other`: its tls_client_auth_san_uri is also the name of `coder`"
            ),
            "{e}"
        );
        let e = Clients::peps(
            &[
                by_dns.clone(),
                AgentConfig::with_tls_client_auth_san_dns("gw", &ca, "coder.AGENTS"),
            ],
            policy(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("tls_client_auth_san_dns is also the name of `coder`"),
            "{e}"
        );
        Clients::agents(
            &[
                entry.clone(),
                AgentConfig::with_tls_client_auth_san_uri("reviewer", &ca, REVIEWER_ID),
                AgentConfig::with_tls_client_auth_san_dns("dns", &ca, "coder.agents"),
            ],
            policy(),
        )
        .unwrap();
        // The TOML keys parse into the fields.
        let cfg = crate::config::Config::from_toml(&format!(
            "[[agents]]\nid = \"coder\"\ntls_client_ca_pem_path = \"{}\"\n\
             tls_client_auth_san_uri = \"{CODER_ID}\"\n\n\
             [[peps]]\nid = \"gw\"\ntls_client_ca_pem_path = \"ca.pem\"\n\
             tls_client_auth_san_dns = \"gw.peps\"\n",
            ca.display()
        ))
        .unwrap();
        assert_eq!(cfg.agents[0], entry);
        assert_eq!(
            cfg.peps[0].tls_client_auth_san_dns.as_deref(),
            Some("gw.peps")
        );
    }

    #[test]
    fn a_certificate_from_the_ca_authenticates_its_client_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let agents_ca = TestCa::new("agents CA");
        let ca = agents_ca.write(dir.path(), "ca.pem");
        let other_ca = TestCa::new("other CA");
        let (pinned_cert, pinned_hex) = client_cert();
        let c = Clients::agents(
            &[
                AgentConfig::with_tls_client_auth_san_uri("coder", &ca, CODER_ID),
                AgentConfig::with_tls_client_auth_san_uri("reviewer", &ca, REVIEWER_ID),
                AgentConfig::with_tls_client_auth_san_dns("builder", &ca, "builder.agents"),
                pinned("pinned", &[&pinned_hex]),
                AgentConfig::with_secret_sha256("planner", sha("p")),
            ],
            policy(),
        )
        .unwrap();
        let h = HeaderMap::new();
        let coder = agents_ca.client(vec![uri(CODER_ID)]);
        let auth = c
            .authenticate(&h, Some("coder"), None, None, Some(&coder), now())
            .unwrap();
        assert_eq!((auth.id(), auth.method()), ("coder", ClientMethod::Tls));
        assert_eq!(
            auth.client_cert_audit(),
            Some(json!({"x5t#S256": coder.x5t_s256(), "source": "tls"}))
        );
        assert!(auth.replay.is_none());
        let builder = agents_ca.client(vec![dns("BUILDER.agents")]);
        assert_eq!(
            c.authenticate(&h, Some("builder"), None, None, Some(&builder), now())
                .unwrap()
                .method(),
            ClientMethod::Tls
        );
        // Both methods in one list.
        assert_eq!(
            c.authenticate(&h, Some("pinned"), None, None, Some(&pinned_cert), now())
                .unwrap()
                .method(),
            ClientMethod::SelfSignedTls
        );

        // Every refusal is the answer of any refused certificate.
        let pin_refusal = c
            .authenticate(&h, Some("pinned"), None, None, Some(&coder), now())
            .unwrap_err();
        let refusals = [
            // Another agent's certificate from the same CA, both ways.
            c.authenticate(&h, Some("reviewer"), None, None, Some(&coder), now()),
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&agents_ca.client(vec![uri(REVIEWER_ID)])),
                now(),
            ),
            // The right name from another CA.
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&other_ca.client(vec![uri(CODER_ID)])),
                now(),
            ),
            // Expired, and not yet valid.
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&coder),
                now() + time::Duration::days(2),
            ),
            c.authenticate(
                &h,
                Some("coder"),
                None,
                None,
                Some(&coder),
                now() - time::Duration::days(2),
            ),
            // A wildcard name for an exact one.
            c.authenticate(
                &h,
                Some("builder"),
                None,
                None,
                Some(&agents_ca.client(vec![dns("*.agents")])),
                now(),
            ),
            // A self-signed certificate pinned for another entry, sent for a CA entry.
            c.authenticate(&h, Some("coder"), None, None, Some(&pinned_cert), now()),
            // A CA-issued certificate for an entry with a secret only, or for nobody.
            c.authenticate(&h, Some("planner"), None, None, Some(&coder), now()),
            c.authenticate(&h, Some("nobody"), None, None, Some(&coder), now()),
        ];
        for r in refusals {
            assert_eq!(r.unwrap_err(), pin_refusal);
        }
        assert_eq!(pin_refusal.code, "invalid_client");
        assert_eq!(
            pin_refusal.description,
            Some("client_authentication_failed")
        );
        assert_eq!(pin_refusal.detail, CERT_REFUSED);
    }

    #[test]
    fn a_body_credential_wins_over_a_certificate_from_the_ca() {
        let dir = tempfile::tempdir().unwrap();
        let agents_ca = TestCa::new("agents CA");
        let ca = agents_ca.write(dir.path(), "ca.pem");
        let entry = AgentConfig {
            secret_sha256: Some(sha("s3cret")),
            ..AgentConfig::with_tls_client_auth_san_uri("coder", &ca, CODER_ID)
        };
        let c = Clients::agents(&[entry], policy()).unwrap();
        let h = HeaderMap::new();
        let cert = agents_ca.client(vec![uri(CODER_ID)]);
        let a = c
            .authenticate(&h, Some("coder"), Some("s3cret"), None, Some(&cert), now())
            .unwrap();
        assert_eq!(a.method(), ClientMethod::Secret);
        assert_eq!(a.client_cert_audit(), None);
        assert_eq!(
            code(c.authenticate(&h, Some("coder"), Some("nope"), None, Some(&cert), now())),
            "client_authentication_failed"
        );
        assert_eq!(
            c.authenticate(&h, Some("coder"), None, None, Some(&cert), now())
                .unwrap()
                .method(),
            ClientMethod::Tls
        );
    }

    /// A certificate that carries the configured name of another entry of the same list is
    /// refused for every entry, with the answer of any refused certificate. A name no entry
    /// uses is fine, and an agent and a PEP may share a name.
    #[test]
    fn one_certificate_never_authenticates_two_clients_of_a_list() {
        let dir = tempfile::tempdir().unwrap();
        let agents_ca = TestCa::new("agents CA");
        let ca = agents_ca.write(dir.path(), "ca.pem");
        let entries = [
            AgentConfig::with_tls_client_auth_san_dns("builder", &ca, "builder.agents"),
            AgentConfig::with_tls_client_auth_san_dns("tester", &ca, "tester.agents"),
            AgentConfig::with_tls_client_auth_san_uri("coder", &ca, CODER_ID),
            AgentConfig::with_tls_client_auth_san_uri("web", &ca, "https://agents.example/web"),
            AgentConfig::with_secret_sha256("planner", sha("p")),
        ];
        let c = Clients::agents(&entries, policy()).unwrap();
        let h = HeaderMap::new();
        let auth = |id: &str, cert: &ClientCertificate| {
            c.authenticate(&h, Some(id), None, None, Some(cert), now())
        };
        let refusal = auth("builder", &agents_ca.client(vec![dns("tester.agents")])).unwrap_err();
        assert_eq!(refusal.description, Some("client_authentication_failed"));
        assert_eq!(refusal.detail, CERT_REFUSED);
        let refused = |id: &str, cert: &ClientCertificate| {
            assert_eq!(auth(id, cert).unwrap_err(), refusal, "{id}");
        };

        // Two DNS names, each another agent's: refused for both.
        let both = agents_ca.client(vec![dns("builder.agents"), dns("TESTER.agents")]);
        refused("builder", &both);
        refused("tester", &both);
        // A SPIFFE ID and the DNS name of another entry.
        let spiffe_and_dns = agents_ca.client(vec![uri(CODER_ID), dns("builder.agents")]);
        refused("coder", &spiffe_and_dns);
        refused("builder", &spiffe_and_dns);
        // Two URI names, the second another entry's.
        let two_uris = agents_ca.client(vec![uri("https://agents.example/web"), uri(CODER_ID)]);
        refused("web", &two_uris);
        // A wildcard name never stands for an entry, so it does not refuse either.
        let wildcard = agents_ca.client(vec![dns("builder.agents"), dns("*.agents")]);
        assert_eq!(auth("builder", &wildcard).unwrap().id(), "builder");
        // Extra names that no entry uses are fine.
        let extra = agents_ca.client(vec![
            dns("builder.agents"),
            dns("builder.internal"),
            uri("https://agents.example/other"),
        ]);
        assert_eq!(auth("builder", &extra).unwrap().id(), "builder");
        let extra = agents_ca.client(vec![uri(CODER_ID), dns("coder.internal")]);
        assert_eq!(auth("coder", &extra).unwrap().id(), "coder");
        // The same again on that connection (the cached answer) still checks the other names.
        refused("builder", &both);
        refused("builder", &both);

        // The rule is per list: a PEP may carry an agent's name.
        let peps = Clients::peps(
            &[AgentConfig::with_tls_client_auth_san_dns(
                "gateway",
                &ca,
                "gateway.peps",
            )],
            policy(),
        )
        .unwrap();
        let shared = agents_ca.client(vec![dns("gateway.peps"), dns("builder.agents")]);
        assert_eq!(
            peps.authenticate(&h, Some("gateway"), None, None, Some(&shared), now())
                .unwrap()
                .id(),
            "gateway"
        );
        let builder_peps = Clients::peps(
            &[AgentConfig::with_tls_client_auth_san_dns(
                "builder",
                &ca,
                "builder.agents",
            )],
            policy(),
        )
        .unwrap();
        let builder = agents_ca.client(vec![dns("builder.agents")]);
        assert_eq!(auth("builder", &builder).unwrap().id(), "builder");
        assert_eq!(
            builder_peps
                .authenticate(&h, Some("builder"), None, None, Some(&builder), now())
                .unwrap()
                .id(),
            "builder"
        );
    }

    #[test]
    fn tls_client_auth_method_strings() {
        assert_eq!(ClientMethod::Tls.as_str(), "tls_client_auth");
        assert_eq!(
            ClientMethod::Tls.with_actor_token(),
            "actor_token+tls_client_auth"
        );
    }

    /// The digest of lists without `tls_client_auth` settings does not change (the fixed
    /// value of the test above); an entry with them gets one more member, with the CA file's
    /// digest; a new file content, a new name or a new path is a change, rewriting the same
    /// DNS name in another case is not.
    #[test]
    fn the_list_digest_and_the_changes_cover_tls_client_auth() {
        let dir = tempfile::tempdir().unwrap();
        let first = TestCa::new("first");
        let ca = first.write(dir.path(), "ca.pem");
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let s = AgentConfig::with_secret_sha256("planner", sha("p"));
        assert_eq!(
            list_sha256(std::slice::from_ref(&s), &built(std::slice::from_ref(&s))),
            "2344eebf03579c4299b82a1cbadce9f3e3c2dbc0fa2758e713d38b3353821746"
        );
        let coder = AgentConfig::with_tls_client_auth_san_uri("coder", &ca, CODER_ID);
        let list = [s.clone(), coder.clone()];
        let old = built(&list);
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        let file_sha = hex::encode(Sha256::digest(first.pem.as_bytes()));
        assert_eq!(
            list_sha256(&list, &old),
            digest(json!([
                ["coder", null, [], {
                    "tls_client_ca_pem_path": ca.display().to_string(),
                    "tls_client_ca_pem_sha256": file_sha,
                    "tls_client_auth_san_uri": CODER_ID,
                }],
                ["planner", sha("p"), []]
            ]))
        );
        let changed = |old: (&[AgentConfig], &Clients), new: (&[AgentConfig], &Clients)| {
            entry_changes(old, new).changed
        };
        // The same file: no change.
        let again = built(&list);
        assert!(changed((&list, &old), (&list, &again)).is_empty());
        assert_eq!(list_sha256(&list, &old), list_sha256(&list, &again));
        // Another CA in the same file: a change, and another digest.
        std::fs::write(&ca, TestCa::new("second").pem).unwrap();
        let rotated = built(&list);
        assert_eq!(changed((&list, &old), (&list, &rotated)), ["coder"]);
        assert_ne!(list_sha256(&list, &old), list_sha256(&list, &rotated));
        // Another name.
        let renamed = [
            s.clone(),
            AgentConfig::with_tls_client_auth_san_uri("coder", &ca, REVIEWER_ID),
        ];
        assert_eq!(
            changed((&list, &rotated), (&renamed, &built(&renamed))),
            ["coder"]
        );
        // A DNS name in another case is the same name.
        let lower = [AgentConfig::with_tls_client_auth_san_dns(
            "coder",
            &ca,
            "coder.agents",
        )];
        let upper = [AgentConfig::with_tls_client_auth_san_dns(
            "coder",
            &ca,
            "CODER.Agents",
        )];
        assert!(changed((&lower, &built(&lower)), (&upper, &built(&upper))).is_empty());
        assert_eq!(
            list_sha256(&lower, &built(&lower)),
            list_sha256(&upper, &built(&upper))
        );
        // From a secret to CA settings, and back.
        assert_eq!(
            changed(
                (std::slice::from_ref(&s), &built(std::slice::from_ref(&s))),
                (
                    &[AgentConfig::with_tls_client_auth_san_uri(
                        "planner", &ca, CODER_ID
                    )],
                    &built(&[AgentConfig::with_tls_client_auth_san_uri(
                        "planner", &ca, CODER_ID
                    )])
                )
            ),
            ["planner"]
        );
    }

    /// `tls_client_ca_pem_path` needs a listener that asks for client certificates, at start
    /// and at reload, like `tls_client_cert_sha256`; with actor_auth = "actor_token" it is a
    /// warning.
    #[test]
    fn tls_client_auth_needs_a_listener_that_asks_for_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let ca = TestCa::new("agents CA").write(dir.path(), "ca.pem");
        let mut config = crate::config::Config::default();
        let agent = [AgentConfig::with_tls_client_auth_san_uri(
            "coder", &ca, CODER_ID,
        )];
        let pep = [AgentConfig::with_tls_client_auth_san_dns(
            "gw", &ca, "gw.peps",
        )];
        let e = ClientRules::from_config(&config)
            .check(&agent, &[], OffsetDateTime::now_utc())
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.starts_with(
                "[[agents]] `coder`: tls_client_ca_pem_path needs [server.tls] with \
                 client_certificates = \"optional\""
            ),
            "{e}"
        );
        let e = ClientRules::from_config(&config)
            .check(&[], &pep, OffsetDateTime::now_utc())
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.starts_with("[[peps]] `gw`: tls_client_ca_pem_path needs"),
            "{e}"
        );
        config.server.public_url = Some("https://localhost:8443".into());
        config.server.tls = Some(crate::config::ServerTlsSection {
            cert_pem_path: "c".into(),
            key_pem_path: "k".into(),
            client_certificates: crate::config::ClientCertificates::Off,
            key_exchange: crate::config::KeyExchange::default(),
        });
        assert!(ClientRules::from_config(&config)
            .check(&agent, &pep, OffsetDateTime::now_utc())
            .is_err());
        config.server.tls.as_mut().unwrap().client_certificates =
            crate::config::ClientCertificates::Optional;
        let (sets, warnings) = ClientRules::from_config(&config)
            .check(&agent, &pep, OffsetDateTime::now_utc())
            .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        // The agents and the PEPs of one start or reload read a shared CA file once: both
        // lists hold the same file.
        let ca_of = |c: &Clients| c.iter().next().unwrap().pki.as_ref().unwrap().ca.clone();
        assert!(Arc::ptr_eq(&ca_of(&sets.agents), &ca_of(&sets.peps)));
        config.token.actor_auth = ActorAuth::ActorToken;
        let (_, warnings) = ClientRules::from_config(&config)
            .check(&agent, &pep, OffsetDateTime::now_utc())
            .unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("tls_client_ca_pem_path") && w.contains("actor_token")),
            "{warnings:?}"
        );
    }

    // --- assertions ---------------------------------------------------------------------

    struct Signer {
        key: DpopKey,
        kid: Option<&'static str>,
    }

    impl Signer {
        fn sign(&self, claims: &Value) -> String {
            let mut header = json!({"alg": self.key.alg(), "typ": "client-authentication+jwt"});
            if let Some(kid) = self.kid {
                header["kid"] = kid.into();
            }
            self.key.sign_jws(&header, claims)
        }
    }

    fn claims(client: &str) -> Value {
        json!({"iss": client, "sub": client, "aud": AUD, "jti": "j-1",
               "iat": 1_000_000, "exp": 1_000_060})
    }

    fn patched(client: &str, patch: &[(&str, Value)], drop: &[&str]) -> Value {
        let mut c = claims(client);
        for (k, v) in patch {
            c[*k] = v.clone();
        }
        for k in drop {
            c.as_object_mut().unwrap().remove(*k);
        }
        c
    }

    /// `coder` with two keys (rotation), `solo` with one key and no kid, `secretive` with a
    /// secret only, `both` with a secret and a key.
    fn setup() -> (Clients, Signer, Signer, Signer, Signer) {
        let (old, new, solo, both) = (ed_key(), ed_key(), ed_key(), ed_key());
        let clients = Clients::agents(
            &[
                AgentConfig::with_jwks(
                    "coder",
                    jwks(&[public(&old, Some("2026-10")), public(&new, Some("2026-11"))]),
                ),
                AgentConfig::with_jwks("solo", jwks(&[public(&solo, None)])),
                AgentConfig::with_secret_sha256("secretive", sha("s3cret")),
                AgentConfig {
                    id: "both".into(),
                    secret_sha256: Some(sha("b0th")),
                    jwks: Some(jwks(&[public(&both, Some("b"))])),
                    jwks_url: None,
                    jwks_ttl_seconds: None,
                    ca_pem_path: None,
                    tls_client_cert_sha256: None,
                    tls_client_ca_pem_path: None,
                    tls_client_auth_san_uri: None,
                    tls_client_auth_san_dns: None,
                    tls_client_crl_paths: None,
                    tls_client_crl_issuer_pem_path: None,
                    tls_client_crl_stale: None,
                    tls_client_crl_missing: None,
                    tls_client_cert_from_jwks: false,
                    tls_client_spiffe_bundle_url: None,
                    tls_client_spiffe_bundle_ca_pem_path: None,
                    tls_client_spiffe_bundle_profile: None,
                    tls_client_spiffe_bundle_endpoint_spiffe_id: None,
                    tls_client_spiffe_bundle_bootstrap_path: None,
                    tls_client_spiffe_bundle_state_path: None,
                },
            ],
            policy(),
        )
        .unwrap();
        (
            clients,
            Signer {
                key: old,
                kid: Some("2026-10"),
            },
            Signer {
                key: new,
                kid: Some("2026-11"),
            },
            Signer {
                key: solo,
                kid: None,
            },
            Signer {
                key: both,
                kid: Some("b"),
            },
        )
    }

    fn verify(
        c: &Clients,
        a: &str,
        body_id: Option<&str>,
    ) -> Result<VerifiedAssertion, &'static str> {
        c.verify_assertion(a, body_id, &FetchedKey::none(), now())
            .map_err(|e| e.description())
    }

    /// The logged reason of a refusal that is `client_authentication_failed` (SR-110).
    fn unverified(c: &Clients, a: &str) -> Unverified {
        match c.verify_assertion(a, None, &FetchedKey::none(), now()) {
            Err(AssertionError::NotAuthenticated(why)) => why,
            other => panic!("expected NotAuthenticated, got {other:?}"),
        }
    }

    #[test]
    fn a_valid_assertion_authenticates_with_either_rotated_key() {
        let (c, old, new, solo, both) = setup();
        for s in [&old, &new] {
            let v = verify(&c, &s.sign(&claims("coder")), Some("coder")).unwrap();
            assert_eq!(v.client, "coder");
            assert_eq!(
                v.used.replay_key(&attenuo_core::TenantId::default_tenant()),
                "client-assertion\nagent\ncoder\nj-1"
            );
            assert_eq!(v.replay_until, 1_000_120);
        }
        // No kid: tried only because the entry has exactly one key.
        assert_eq!(
            verify(&c, &solo.sign(&claims("solo")), None)
                .unwrap()
                .client,
            "solo"
        );
        // An `aud` array holding only the issuer identifier.
        let arr = patched("coder", &[("aud", json!([AUD]))], &[]);
        assert!(verify(&c, &new.sign(&arr), None).is_ok());
        // `nbf`, `iat` and `exp` within the skew; float dates.
        let skewed = patched(
            "coder",
            &[
                ("iat", 1_000_050.into()),
                ("nbf", json!(1_000_030.5)),
                ("exp", 1_000_350.into()),
            ],
            &[],
        );
        assert!(verify(&c, &new.sign(&skewed), None).is_ok());
        // `iat` is optional.
        assert!(verify(&c, &new.sign(&patched("coder", &[], &["iat"])), None).is_ok());
        let h = HeaderMap::new();
        let a = both.sign(&claims("both"));
        let auth = c
            .authenticate(&h, None, None, Some(&a), None, now())
            .unwrap();
        assert_eq!(
            (auth.id(), auth.method()),
            ("both", ClientMethod::PrivateKeyJwt)
        );
        let auth = c
            .authenticate(&h, Some("both"), Some("b0th"), None, None, now())
            .unwrap();
        assert_eq!((auth.id(), auth.method()), ("both", ClientMethod::Secret));
    }

    /// RFC 7515 section 4.1.11: an assertion with `crit` is malformed, whatever `crit` holds,
    /// and for a client that does not exist too, since the check comes before the lookup.
    #[test]
    fn an_assertion_with_crit_is_malformed() {
        let (c, _, new, _, _) = setup();
        let signed = |client: &str, crit: Option<Value>| {
            let mut h =
                json!({"alg": "EdDSA", "kid": "2026-11", "typ": "client-authentication+jwt"});
            if let Some(crit) = crit {
                h["crit"] = crit;
            }
            new.key.sign_jws(&h, &claims(client))
        };
        assert!(verify(&c, &signed("coder", None), None).is_ok());
        for crit in [json!(["exp"]), json!([]), json!("exp"), json!(null)] {
            for client in ["coder", "ghost"] {
                assert_eq!(
                    verify(&c, &signed(client, Some(crit.clone())), None).unwrap_err(),
                    "client_assertion_malformed",
                    "{client} {crit}"
                );
            }
        }
    }

    #[test]
    fn every_refusal_has_its_code() {
        let (c, old, new, solo, _) = setup();
        let sign = |cl: Value| new.sign(&cl);
        let v = |a: &str| verify(&c, a, None).unwrap_err();
        // Malformed.
        assert_eq!(v("a.b"), "client_assertion_malformed");
        assert_eq!(v("!!.!!.!!"), "client_assertion_malformed");
        let foreign = new.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "2026-11", "typ": "attenuo+jwt"}),
            &claims("coder"),
        );
        assert_eq!(v(&foreign), "client_assertion_malformed");
        // iss / sub.
        assert_eq!(
            v(&sign(patched("coder", &[("iss", "solo".into())], &[]))),
            "client_assertion_subject_mismatch"
        );
        assert_eq!(
            v(&sign(patched("coder", &[], &["iss"]))),
            "client_assertion_subject_mismatch"
        );
        assert_eq!(
            v(&sign(patched("coder", &[], &["sub"]))),
            "client_assertion_subject_mismatch"
        );
        assert_eq!(
            verify(&c, &sign(claims("coder")), Some("solo")).unwrap_err(),
            "client_assertion_subject_mismatch"
        );
        // A kid that is not a string, checked before the lookup: the same for any client id.
        for id in ["coder", "ghost"] {
            let bad_kid = new
                .key
                .sign_jws(&json!({"alg": "EdDSA", "kid": 7}), &claims(id));
            assert_eq!(v(&bad_kid), "client_assertion_malformed", "{id}");
        }
        // Everything before the signature has verified is one answer, as for a wrong secret
        // (SR-110), with the specific reason kept for the log. Unknown client, and a client
        // without keys.
        let fail = "client_authentication_failed";
        let ghost = sign(claims("ghost"));
        assert_eq!(
            (v(&ghost), unverified(&c, &ghost)),
            (fail, Unverified::UnknownClient)
        );
        let secretive = sign(claims("secretive"));
        assert_eq!(
            (v(&secretive), unverified(&c, &secretive)),
            (fail, Unverified::NoKeys)
        );
        // kid.
        let other_kid = new
            .key
            .sign_jws(&json!({"alg": "EdDSA", "kid": "nope"}), &claims("coder"));
        assert_eq!(
            (v(&other_kid), unverified(&c, &other_kid)),
            (fail, Unverified::UnknownKid)
        );
        let no_kid = new.key.sign_jws(&json!({"alg": "EdDSA"}), &claims("coder"));
        assert_eq!(
            (v(&no_kid), unverified(&c, &no_kid)),
            (fail, Unverified::UnknownKid)
        );
        // Signature: the other rotated key's kid, signed by the new key; another client's key.
        let swapped = new
            .key
            .sign_jws(&json!({"alg": "EdDSA", "kid": "2026-10"}), &claims("coder"));
        let by_solo = solo
            .key
            .sign_jws(&json!({"alg": "EdDSA", "kid": "2026-11"}), &claims("coder"));
        let mut tampered = old.sign(&claims("coder"));
        tampered.push('A');
        for a in [&swapped, &by_solo, &tampered] {
            assert_eq!((v(a), unverified(&c, a)), (fail, Unverified::BadSignature));
        }
        // And all of them are the same ApiError: status, error, code, detail.
        let h = HeaderMap::new();
        let answers: Vec<ApiError> = [&ghost, &secretive, &other_kid, &no_kid, &swapped]
            .into_iter()
            .map(|a| {
                c.authenticate(&h, None, None, Some(a), None, now())
                    .unwrap_err()
            })
            .collect();
        assert!(answers.iter().all(|e| *e == answers[0]), "{answers:?}");
        // Audience: the token endpoint URL, another server, an extra value, an empty array.
        for aud in [
            json!(format!("{AUD}/token")),
            json!("https://other.example"),
            json!([AUD, "https://other.example"]),
            json!([]),
            json!(null),
        ] {
            assert_eq!(
                v(&sign(patched("coder", &[("aud", aud.clone())], &[]))),
                "client_assertion_audience_mismatch",
                "{aud}"
            );
        }
        // Time.
        assert_eq!(
            v(&sign(patched("coder", &[], &["exp"]))),
            "client_assertion_missing_claim"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("exp", "soon".into())], &[]))),
            "client_assertion_missing_claim"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("exp", 999_940.into())], &[]))),
            "client_assertion_expired"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("exp", 1_000_361.into())], &[]))),
            "client_assertion_lifetime_too_long"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("nbf", 1_000_061.into())], &[]))),
            "client_assertion_not_yet_valid"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("iat", 1_000_061.into())], &[]))),
            "client_assertion_not_yet_valid"
        );
        // `nbf` and `iat` are optional. One that is present must be a number.
        for name in ["nbf", "iat"] {
            for bad in crate::idp::not_numeric_dates() {
                // The JWT library does not decode claims whose `nbf` is an object or an array
                // with a member.
                let want = if name == "nbf" && crate::idp::stops_the_decoding(&bad) {
                    "client_authentication_failed"
                } else {
                    "client_assertion_missing_claim"
                };
                assert_eq!(
                    v(&sign(patched("coder", &[(name, bad.clone())], &[]))),
                    want,
                    "{name} {bad}"
                );
            }
            for ok in [
                patched("coder", &[], &[name]),
                patched("coder", &[(name, 999_000.into())], &[]),
                patched("coder", &[(name, 1_000_060.into())], &[]),
            ] {
                assert!(verify(&c, &sign(ok.clone()), None).is_ok(), "{ok}");
            }
        }
        // jti.
        assert_eq!(
            v(&sign(patched("coder", &[], &["jti"]))),
            "client_assertion_missing_claim"
        );
        assert_eq!(
            v(&sign(patched("coder", &[("jti", "".into())], &[]))),
            "client_assertion_missing_claim"
        );
        assert_eq!(
            v(&sign(patched(
                "coder",
                &[("jti", "x".repeat(257).into())],
                &[]
            ))),
            "client_assertion_malformed"
        );
    }

    /// Algorithm confusion: `alg: none`, an HMAC keyed with the public key's bytes, and an
    /// allowed algorithm the key is not for.
    #[test]
    fn algorithm_confusion_is_refused() {
        let (c, _, new, _, _) = setup();
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let none = format!(
            "{}.{}.",
            enc(&json!({"alg": "none", "kid": "2026-11"})),
            enc(&claims("coder"))
        );
        assert_eq!(
            verify(&c, &none, None).unwrap_err(),
            "client_assertion_unsupported_alg"
        );
        let x = URL_SAFE_NO_PAD
            .decode(new.key.public_jwk()["x"].as_str().unwrap())
            .unwrap();
        for secret in [x.clone(), new.key.public_jwk().to_string().into_bytes()] {
            let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
            header.kid = Some("2026-11".into());
            let hs = jsonwebtoken::encode(
                &header,
                &claims("coder"),
                &jsonwebtoken::EncodingKey::from_secret(&secret).unwrap(),
            )
            .unwrap();
            assert_eq!(
                verify(&c, &hs, None).unwrap_err(),
                "client_assertion_unsupported_alg"
            );
        }
        // ES256 is allowed, but not for an Ed25519 key: refused like a bad signature, since
        // the answer would tell the key's algorithm (SR-110).
        let es = new
            .key
            .sign_jws(&json!({"alg": "ES256", "kid": "2026-11"}), &claims("coder"));
        assert_eq!(
            verify(&c, &es, None).unwrap_err(),
            "client_authentication_failed"
        );
        assert_eq!(unverified(&c, &es), Unverified::KeyAlgMismatch);
        // `none` and HMAC are refused before the lookup, so the same for an unknown id.
        let ghost_none = format!(
            "{}.{}.",
            enc(&json!({"alg": "none"})),
            enc(&claims("ghost"))
        );
        assert_eq!(
            verify(&c, &ghost_none, None).unwrap_err(),
            "client_assertion_unsupported_alg"
        );
        let ps = new
            .key
            .sign_jws(&json!({"alg": "PS256", "kid": "2026-11"}), &claims("coder"));
        assert_eq!(
            verify(&c, &ps, None).unwrap_err(),
            "client_assertion_unsupported_alg"
        );
    }

    /// There is a decoy key for every accepted algorithm, so that every refusal without a key
    /// of the client verifies a signature (SR-110), and none has a private member.
    #[test]
    fn a_decoy_key_for_every_algorithm() {
        let (c, ..) = setup();
        for alg in CLIENT_ASSERTION_ALGS {
            let alg = Algorithm::from_str(alg).unwrap();
            assert_eq!(
                c.decoys.iter().filter(|k| k.alg == alg).count(),
                1,
                "{alg:?}"
            );
        }
        assert_eq!(c.decoys.len(), CLIENT_ASSERTION_ALGS.len());
    }

    /// A fresh P-256 key in the token crate's `DpopKey`, which signs ES256. `aws-lc-rs` makes the
    /// key; its private scalar is read out of the PKCS#8 document (the RFC 5915 ECPrivateKey:
    /// version 1, then the 32-byte key as an OCTET STRING) and `from_jwk` checks that it
    /// matches the public point.
    fn ec_key() -> DpopKey {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let der = pkcs8.as_ref();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der).unwrap();
        let point = pair.public_key().as_ref();
        let at = der
            .windows(5)
            .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
            .unwrap()
            + 5;
        DpopKey::from_jwk(&json!({
            "kty": "EC", "crv": "P-256",
            "d": URL_SAFE_NO_PAD.encode(&der[at..at + 32]),
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        }))
        .unwrap()
    }

    /// Both elliptic-curve algorithms authenticate end to end, from one entry whose JWKS
    /// holds a P-256 and an Ed25519 key: an ES256 assertion and an EdDSA one. An assertion
    /// really signed with ES256 (by the P-256 key) but naming the Ed25519 key's `kid` is
    /// refused, not tried against the other key, with the answer of a bad signature (SR-110).
    #[test]
    fn es256_and_eddsa_assertions_authenticate() {
        let (ec, ed) = (ec_key(), ed_key());
        assert_eq!((ec.alg(), ed.alg()), ("ES256", "EdDSA"));
        let c = Clients::agents(
            &[AgentConfig::with_jwks(
                "coder",
                jwks(&[public(&ec, Some("p256")), public(&ed, Some("ed25519"))]),
            )],
            policy(),
        )
        .unwrap();
        let ec = Signer {
            key: ec,
            kid: Some("p256"),
        };
        let ed = Signer {
            key: ed,
            kid: Some("ed25519"),
        };
        let h = HeaderMap::new();
        for s in [&ec, &ed] {
            let a = s.sign(&claims("coder"));
            let header: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(a.split('.').next().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(header["alg"], s.key.alg());
            let auth = c
                .authenticate(&h, None, None, Some(&a), None, now())
                .unwrap();
            assert_eq!(
                (auth.id(), auth.method()),
                ("coder", ClientMethod::PrivateKeyJwt)
            );
            assert_eq!(verify(&c, &a, Some("coder")).unwrap().client, "coder");
        }
        let crossed = Signer {
            key: ec.key,
            kid: Some("ed25519"),
        }
        .sign(&claims("coder"));
        assert_eq!(unverified(&c, &crossed), Unverified::KeyAlgMismatch);
        assert_eq!(
            code(c.authenticate(&h, None, None, Some(&crossed), None, now())),
            "client_authentication_failed"
        );
    }

    /// One method per request; and an entry is authenticated only by what it holds.
    #[test]
    fn methods_do_not_mix_or_substitute() {
        let (c, _, new, _, both) = setup();
        let a = new.sign(&claims("coder"));
        let h = HeaderMap::new();
        assert_eq!(
            code(c.authenticate(&h, None, Some("x"), Some(&a), None, now())),
            "multiple_client_auth"
        );
        assert_eq!(
            code(c.authenticate(&basic("coder", "x"), None, None, Some(&a), None, now())),
            "multiple_client_auth"
        );
        let b = both.sign(&claims("both"));
        assert_eq!(
            code(c.authenticate(&h, Some("both"), Some("b0th"), Some(&b), None, now())),
            "multiple_client_auth"
        );
        // A key-only entry has no secret, whatever is sent; an empty secret neither.
        for secret in [
            "",
            "x",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert_eq!(
                code(secret_auth(&c, &h, Some("coder"), Some(secret))),
                "client_authentication_failed"
            );
        }
        // A secret-only entry cannot be authenticated by an assertion.
        let fake = new.sign(&claims("secretive"));
        assert_eq!(
            code(c.authenticate(&h, None, None, Some(&fake), None, now())),
            "client_authentication_failed"
        );
        let none = Clients::agents(&[], policy()).unwrap();
        assert_eq!(
            code(none.authenticate(&h, None, None, Some(&a), None, now())),
            "no_agents_configured"
        );
    }

    #[test]
    fn an_assertion_is_used_once_and_store_faults_fail_closed() {
        let (c, _, new, _, _) = setup();
        let h = HeaderMap::new();
        let a = new.sign(&claims("coder"));
        let replay = ReplayCache::new(Arc::new(MemoryLeaseStore::new()), 10);
        let auth = |a: &str| {
            c.authenticate(&h, None, None, Some(a), None, now())
                .unwrap()
        };
        assert_eq!(
            auth(&a)
                .commit(&replay, &attenuo_core::TenantId::default_tenant(), now())
                .unwrap(),
            "coder"
        );
        // The whole refusal, as it was when the replay was recognised by its sub-code.
        let e = auth(&a)
            .commit(&replay, &attenuo_core::TenantId::default_tenant(), now())
            .unwrap_err();
        assert_eq!(
            e,
            ApiError {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_client".into(),
                detail: "client_assertion was already used; sign a new one with a fresh jti".into(),
                description: Some("client_assertion_replayed"),
                code_only: false,
                decision_id: None,
                retry_after: None,
                extra: None,
                failed_client: Default::default(),
            }
        );
        // Another jti is fine; the same jti for a PEP of the same name is another key.
        let fresh = new.sign(&patched("coder", &[("jti", "j-2".into())], &[]));
        assert_eq!(
            auth(&fresh)
                .commit(&replay, &attenuo_core::TenantId::default_tenant(), now())
                .unwrap(),
            "coder"
        );
        // A secret writes nothing.
        let s = Clients::agents(
            &[AgentConfig::with_secret_sha256("secretive", sha("s3cret"))],
            policy(),
        )
        .unwrap();
        let before = replay.len();
        s.authenticate(&h, Some("secretive"), Some("s3cret"), None, None, now())
            .unwrap()
            .commit(&replay, &attenuo_core::TenantId::default_tenant(), now())
            .unwrap();
        assert_eq!(replay.len(), before);
        // Full: 503 replay_cache_full, as for every single-use credential.
        let full = ReplayCache::new(Arc::new(MemoryLeaseStore::new()), 1);
        auth(&fresh)
            .commit(&full, &attenuo_core::TenantId::default_tenant(), now())
            .unwrap();
        let e = auth(&a)
            .commit(&full, &attenuo_core::TenantId::default_tenant(), now())
            .unwrap_err();
        assert_eq!(
            e,
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many credentials in flight; retry later",
            )
            .with_description("replay_cache_full")
        );
        // A store that cannot record it: 503 replay_store_unavailable.
        let store = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
        store
            .with_connection(|c| Ok(c.execute_batch("DROP TABLE used_credentials")?))
            .unwrap();
        let broken = ReplayCache::new(store, 10);
        let e = auth(&a)
            .commit(&broken, &attenuo_core::TenantId::default_tenant(), now())
            .unwrap_err();
        assert_eq!(
            e,
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "the server cannot record the use of this credential; retry later",
            )
            .with_description("replay_store_unavailable")
        );
    }

    #[test]
    fn replay_keys_are_namespaced_by_list() {
        let key = ed_key();
        let entry = AgentConfig::with_jwks("gw", jwks(&[public(&key, None)]));
        let agents = Clients::agents(std::slice::from_ref(&entry), policy()).unwrap();
        let peps = Clients::peps(&[entry], policy()).unwrap();
        let a = Signer { key, kid: None }.sign(&claims("gw"));
        let default = attenuo_core::TenantId::default_tenant();
        let ka = verify(&agents, &a, None).unwrap().used.replay_key(&default);
        let kp = verify(&peps, &a, None).unwrap().used.replay_key(&default);
        assert_ne!(ka, kp);
        assert!(ka.starts_with("client-assertion\n") && kp.starts_with("client-assertion\n"));
    }

    fn used(kind: ClientKind, client: &str, jti: &str) -> UsedAssertion {
        UsedAssertion {
            kind,
            client: client.into(),
            jti: jti.into(),
        }
    }

    /// The exact bytes: markers stored by a build before tenants keep counting.
    #[test]
    fn the_default_tenants_assertion_key_is_the_one_from_before_tenants() {
        let default = attenuo_core::TenantId::default_tenant();
        for (kind, client, jti, key) in [
            (
                ClientKind::Agent,
                "coder",
                "j-1",
                "client-assertion\nagent\ncoder\nj-1",
            ),
            (
                ClientKind::Pep,
                "gw",
                "j-1",
                "client-assertion\npep\ngw\nj-1",
            ),
            (
                ClientKind::Agent,
                "a\nb",
                "c\"\nd",
                "client-assertion\nagent\na\nb\nc\"\nd",
            ),
        ] {
            assert_eq!(used(kind, client, jti).replay_key(&default), key);
        }
    }

    /// Ids and `jti`s that hold line breaks, quotes, commas, names of tenants and kinds, or
    /// whole keys: the key of a tenant is never one of the default tenant, and is its own for
    /// each tenant, kind, id and `jti`.
    #[test]
    fn a_tenants_assertion_key_is_no_other_key() {
        use std::collections::BTreeSet;
        let default = attenuo_core::TenantId::default_tenant();
        let tenants =
            ["agent", "pep", "alpha", "beta"].map(|t| attenuo_core::TenantId::parse(t).unwrap());
        let mut texts: Vec<String> = [
            "coder",
            "agent",
            "pep",
            "alpha",
            "a",
            "a\nb",
            "b",
            "b\na",
            "\n",
            "\\n",
            "\"",
            "\",\"",
            "\"]",
            "tenant-client-assertion",
            "client-assertion",
        ]
        .map(str::to_owned)
        .to_vec();
        for tenant in tenants.iter().chain([&default]) {
            texts.push(used(ClientKind::Agent, "a", "b").replay_key(tenant));
        }
        let (mut of_tenants, mut of_default) = (BTreeSet::new(), BTreeSet::new());
        let mut made = 0;
        for kind in [ClientKind::Agent, ClientKind::Pep] {
            for client in &texts {
                for jti in &texts {
                    let used = used(kind, client, jti);
                    of_default.insert(used.replay_key(&default));
                    for tenant in &tenants {
                        of_tenants.insert(used.replay_key(tenant));
                        made += 1;
                    }
                }
            }
        }
        assert_eq!(of_tenants.len(), made);
        assert!(of_tenants.is_disjoint(&of_default));
        // The first line tells a tenant's key from that of every other kind of credential.
        for key in &of_tenants {
            assert_eq!(key.split('\n').next(), Some("tenant-client-assertion"));
            assert_eq!(key.matches('\n').count(), 1, "{key}");
        }
        assert_eq!(
            used(ClientKind::Agent, "coder", "j-1").replay_key(&tenants[2]),
            "tenant-client-assertion\n[\"alpha\",\"agent\",\"coder\",\"j-1\"]"
        );
    }

    #[test]
    fn assertion_fields_come_in_pairs_with_the_jwt_bearer_type() {
        let take = |v: Value| {
            let mut obj = v.as_object().unwrap().clone();
            let r = take_client_assertion(&mut obj);
            (r, obj)
        };
        let (r, rest) = take(json!({"client_assertion": "a.b.c",
            "client_assertion_type": CLIENT_ASSERTION_TYPE, "actor": "x"}));
        assert_eq!(r.unwrap().as_deref(), Some("a.b.c"));
        assert_eq!(Value::Object(rest), json!({"actor": "x"}));
        assert_eq!(take(json!({"actor": "x"})).0.unwrap(), None);
        let c = |v: Value| take(v).0.unwrap_err().description;
        assert_eq!(
            c(json!({"client_assertion": "a.b.c"})),
            Some("malformed_request")
        );
        assert_eq!(
            c(json!({"client_assertion_type": CLIENT_ASSERTION_TYPE})),
            Some("malformed_request")
        );
        assert_eq!(
            c(json!({"client_assertion": 1, "client_assertion_type": CLIENT_ASSERTION_TYPE})),
            Some("malformed_request")
        );
        let e = take(json!({"client_assertion": "a.b.c",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"}))
        .0
        .unwrap_err();
        assert_eq!(e.description, Some("client_assertion_type_unsupported"));
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        // An HTTP-level refusal never carries the assertion.
        let (c2, _, new, _, _) = setup();
        let a = new.sign(&patched("coder", &[("aud", "https://other".into())], &[]));
        let e = c2
            .authenticate(&HeaderMap::new(), None, None, Some(&a), None, now())
            .unwrap_err();
        assert!(
            !e.detail.contains(&a) && !e.detail.contains("other"),
            "{}",
            e.detail
        );
    }

    // --- tls_client_spiffe_bundle_url (CAs from a SPIFFE bundle) ---------------------------

    const BUNDLE_URL: &str = "https://spire.example.org/bundle";

    /// An entry that takes its CAs from the bundle at `url`, for the SPIFFE ID `id`.
    fn from_bundle(entry: &str, url: &str, id: &str) -> AgentConfig {
        AgentConfig {
            tls_client_spiffe_bundle_url: Some(url.into()),
            tls_client_auth_san_uri: Some(id.into()),
            ..AgentConfig::bare_for_tests(entry)
        }
    }

    /// The clock of [`now`], for the bundle sources.
    #[derive(Debug)]
    struct AtNow;

    impl attenuo_core::Clock for AtNow {
        fn now_utc(&self) -> OffsetDateTime {
            now()
        }
        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
    }

    /// The rules of a server with a listener that takes client certificates, its bundle
    /// sources on the clock of [`now`].
    fn bundle_rules() -> ClientRules {
        ClientRules::from_config(&tls_config()).with_clock(Arc::new(AtNow))
    }

    /// The bundle document of `roots`.
    fn bundle_doc(roots: &[&TestCa], sequence: u64) -> Value {
        let keys: Vec<Value> = roots
            .iter()
            .map(|r| json!({"use": "x509-svid", "kty": "EC", "x5c": [STANDARD.encode(&r.der)]}))
            .collect();
        json!({"keys": keys, "spiffe_sequence": sequence})
    }

    /// Make the bundle source of entry `id` of `c` answer with `doc`, and count its fetches.
    fn fake_bundle(
        c: &Clients,
        id: &str,
        doc: Value,
    ) -> (
        Arc<std::sync::Mutex<Value>>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let doc = Arc::new(std::sync::Mutex::new(doc));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (d, n) = (doc.clone(), calls.clone());
        c.find(id)
            .unwrap()
            .spiffe
            .as_ref()
            .unwrap()
            .source
            .set_fake(Arc::new(move || {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let d = d.lock().unwrap().clone();
                Box::pin(async move { Ok(d) })
            }));
        (doc, calls)
    }

    #[test]
    fn tls_client_spiffe_bundle_url_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let ca_file = TestCa::new("agents CA").write(dir.path(), "ca.pem");
        let refused =
            |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap_err().to_string();
        let entry = from_bundle("coder", BUNDLE_URL, CODER_ID);
        let c = Clients::agents(std::slice::from_ref(&entry), policy()).unwrap();
        let built = c.iter().next().unwrap();
        assert!(built.has_certificates() && !built.has_secret() && !built.has_keys());
        assert_eq!(built.certificate_key(), "tls_client_spiffe_bundle_url");
        assert_eq!(
            built.spiffe.as_ref().unwrap().source.inner.trust_domain,
            "example.org"
        );
        assert!(c.fetches_certificates_of("coder"));

        for (bad, want) in [
            (
                AgentConfig {
                    tls_client_ca_pem_path: Some(ca_file.clone()),
                    ..entry.clone()
                },
                "set tls_client_spiffe_bundle_url (the CAs of a SPIFFE bundle) or \
                 tls_client_ca_pem_path (the CAs of a file), not both",
            ),
            (
                AgentConfig {
                    tls_client_cert_sha256: Some(vec!["ab".repeat(32)]),
                    ..entry.clone()
                },
                "does not go with tls_client_cert_sha256 or tls_client_cert_from_jwks",
            ),
            (
                AgentConfig {
                    tls_client_crl_paths: Some(vec!["a.crl".into()]),
                    ..entry.clone()
                },
                "the tls_client_crl_* keys do not go with tls_client_spiffe_bundle_url",
            ),
            (
                AgentConfig {
                    tls_client_crl_missing: Some(crate::config::ClientCrlRule::Allow),
                    ..entry.clone()
                },
                "the tls_client_crl_* keys do not go with tls_client_spiffe_bundle_url",
            ),
            (
                AgentConfig {
                    tls_client_auth_san_uri: None,
                    tls_client_auth_san_dns: Some("coder.agents".into()),
                    ..entry.clone()
                },
                "needs tls_client_auth_san_uri (a SPIFFE ID), not tls_client_auth_san_dns",
            ),
            (
                AgentConfig {
                    tls_client_auth_san_uri: None,
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_url needs tls_client_auth_san_uri",
            ),
            (
                AgentConfig {
                    tls_client_auth_san_uri: Some("https://example.org/coder".into()),
                    ..entry.clone()
                },
                "needs a tls_client_auth_san_uri that is a SPIFFE ID",
            ),
            (
                AgentConfig {
                    tls_client_auth_san_uri: Some("spiffe://Example.org/coder".into()),
                    ..entry.clone()
                },
                "tls_client_auth_san_uri is not a valid SPIFFE ID",
            ),
            (
                from_bundle("coder", "http://spire.example.org/bundle", CODER_ID),
                "must be https://",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_url: None,
                    tls_client_spiffe_bundle_ca_pem_path: Some(ca_file.clone()),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_ca_pem_path needs tls_client_spiffe_bundle_url",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_ca_pem_path: Some(dir.path().join("missing.pem")),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_ca_pem_path",
            ),
        ] {
            let e = refused(&[bad]);
            assert!(e.starts_with("[[agents]] `coder`: "), "{e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        // With tls_client_cert_from_jwks the x5c rules refuse first.
        let e = refused(&[AgentConfig {
            tls_client_cert_from_jwks: true,
            jwks_url: Some("https://keys.example/a".into()),
            ..entry.clone()
        }]);
        assert!(e.contains("not both"), "{e}");

        // One URL, one trust domain: in one list, and across the agents and the PEPs.
        let other_td = from_bundle("other", BUNDLE_URL, "spiffe://other.org/x");
        let e = refused(&[entry.clone(), other_td.clone()]);
        assert!(
            e.contains(
                "is also the bundle URL of an entry whose tls_client_auth_san_uri is in \
                        trust domain \"example.org\", not \"other.org\""
            ),
            "{e}"
        );
        let rules = ClientRules::from_config(&tls_config());
        let e = rules
            .check(
                std::slice::from_ref(&entry),
                std::slice::from_ref(&other_td),
                now(),
            )
            .err()
            .unwrap()
            .to_string();
        assert!(e.starts_with("[[peps]] `other`: "), "{e}");
        // The same URL written differently is the same URL.
        let e = refused(&[
            entry.clone(),
            from_bundle(
                "other",
                "HTTPS://Spire.Example.org:443/bundle",
                "spiffe://other.org/x",
            ),
        ]);
        assert!(e.contains("not \"other.org\""), "{e}");
        // One URL, one endpoint CA file.
        let e = refused(&[
            entry.clone(),
            AgentConfig {
                tls_client_spiffe_bundle_ca_pem_path: Some(ca_file.clone()),
                ..from_bundle("reviewer", BUNDLE_URL, REVIEWER_ID)
            },
        ]);
        assert!(e.contains("must name the same file, or none"), "{e}");
        // Entries of one trust domain share one source.
        let c = Clients::agents(
            &[
                entry.clone(),
                from_bundle("reviewer", BUNDLE_URL, REVIEWER_ID),
            ],
            policy(),
        )
        .unwrap();
        let src = |id: &str| c.find(id).unwrap().spiffe.as_ref().unwrap().source.clone();
        assert!(src("coder").is(&src("reviewer")));
        // One name, one client: with a CA file entry too.
        let e = refused(&[
            entry.clone(),
            AgentConfig::with_tls_client_auth_san_uri("filed", &ca_file, CODER_ID),
        ]);
        assert!(e.contains("is also the name of `coder`"), "{e}");
        let e = refused(&[entry.clone(), from_bundle("twice", BUNDLE_URL, CODER_ID)]);
        assert!(e.contains("is also the name of `coder`"), "{e}");

        // An [[actor_trust]] entry that reads this URL for another trust domain.
        let mut config = tls_config();
        config.actor_trust = vec![crate::config::ActorTrustConfig {
            issuer: None,
            jwks_url: None,
            spiffe_trust_domain: Some("Other.org".into()),
            spiffe_bundle_url: Some("https://spire.example.org/bundle".into()),
            ca_pem_path: None,
            audience: "attenuo".into(),
            subject_to_agent: crate::config::SubjectToAgent::SpiffePath,
            allowed_algs: vec!["ES256".into()],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            token_types: None,
        }];
        let e = ClientRules::from_config(&config)
            .check(std::slice::from_ref(&entry), &[], now())
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.contains(
                "is the spiffe_bundle_url of the [[actor_trust]] entry of trust domain \
                        \"other.org\""
            ),
            "{e}"
        );
        config.actor_trust[0].spiffe_trust_domain = Some("example.org".into());
        ClientRules::from_config(&config)
            .check(std::slice::from_ref(&entry), &[], now())
            .unwrap();
        // Needs a listener that takes client certificates.
        let e = ClientRules::from_config(&crate::config::Config::default())
            .check(std::slice::from_ref(&entry), &[], now())
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.starts_with("[[agents]] `coder`: tls_client_spiffe_bundle_url needs [server.tls]"),
            "{e}"
        );
    }

    #[test]
    fn the_list_digest_and_the_changes_cover_tls_client_spiffe_bundle_url() {
        let dir = tempfile::tempdir().unwrap();
        let first = TestCa::new("endpoint CA");
        let ca = first.write(dir.path(), "endpoint-ca.pem");
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let s = AgentConfig::with_secret_sha256("planner", sha("p"));
        let coder = AgentConfig {
            tls_client_spiffe_bundle_ca_pem_path: Some(ca.clone()),
            ..from_bundle("coder", BUNDLE_URL, CODER_ID)
        };
        let list = [s.clone(), coder.clone()];
        let old = built(&list);
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        assert_eq!(
            list_sha256(&list, &old),
            digest(json!([
                ["coder", null, [], {
                    "tls_client_spiffe_bundle_url": BUNDLE_URL,
                    "tls_client_spiffe_bundle_ca_pem_path": ca.display().to_string(),
                    "tls_client_spiffe_bundle_ca_pem_sha256":
                        hex::encode(Sha256::digest(first.pem.as_bytes())),
                    "tls_client_auth_san_uri": CODER_ID,
                }],
                ["planner", sha("p"), []]
            ]))
        );
        // A list without the setting keeps its digest.
        assert_eq!(
            list_sha256(std::slice::from_ref(&s), &built(std::slice::from_ref(&s))),
            "2344eebf03579c4299b82a1cbadce9f3e3c2dbc0fa2758e713d38b3353821746"
        );
        let changed = |old: (&[AgentConfig], &Clients), new: (&[AgentConfig], &Clients)| {
            entry_changes(old, new).changed
        };
        let again = built(&list);
        assert!(changed((&list, &old), (&list, &again)).is_empty());
        // A new endpoint CA file content, another URL, another name, no endpoint CA file.
        std::fs::write(&ca, TestCa::new("second").pem).unwrap();
        let rotated = built(&list);
        assert_eq!(changed((&list, &old), (&list, &rotated)), ["coder"]);
        for other in [
            AgentConfig {
                tls_client_spiffe_bundle_url: Some("https://spire.example.org/other".into()),
                ..coder.clone()
            },
            AgentConfig {
                tls_client_auth_san_uri: Some(REVIEWER_ID.into()),
                ..coder.clone()
            },
            from_bundle("coder", BUNDLE_URL, CODER_ID),
        ] {
            let l = [s.clone(), other];
            assert_eq!(changed((&list, &rotated), (&l, &built(&l))), ["coder"]);
            assert_ne!(list_sha256(&list, &rotated), list_sha256(&l, &built(&l)));
        }
    }

    // --- tls_client_spiffe_bundle_profile (ADR-0034) ----------------------------------------

    const ENDPOINT_ID: &str = "spiffe://example.org/spire/server";

    /// An `https_spiffe` entry for `coder`, with a bootstrap file of `root` in `dir`.
    fn https_spiffe(dir: &std::path::Path, root: &TestCa) -> AgentConfig {
        let bootstrap = dir.join("bootstrap.json");
        std::fs::write(&bootstrap, bundle_doc(&[root], 1).to_string()).unwrap();
        AgentConfig {
            tls_client_spiffe_bundle_profile: Some(crate::config::SpiffeBundleProfile::HttpsSpiffe),
            tls_client_spiffe_bundle_endpoint_spiffe_id: Some(ENDPOINT_ID.into()),
            tls_client_spiffe_bundle_bootstrap_path: Some(bootstrap),
            tls_client_spiffe_bundle_state_path: Some(dir.join("state.json")),
            ..from_bundle("coder", BUNDLE_URL, CODER_ID)
        }
    }

    #[test]
    fn tls_client_spiffe_bundle_profile_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let root = TestCa::new("example.org root");
        let ca_file = TestCa::new("endpoint CA").write(dir.path(), "ca.pem");
        let refused =
            |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap_err().to_string();
        let entry = https_spiffe(dir.path(), &root);
        let c = Clients::agents(std::slice::from_ref(&entry), policy()).unwrap();
        let ep = c.find("coder").unwrap().spiffe.as_ref().unwrap();
        let ep = ep.source.inner.endpoint.as_ref().unwrap();
        assert_eq!(ep.id, ENDPOINT_ID);
        // `https_web` written out is the default, with no endpoint trust.
        let web = AgentConfig {
            tls_client_spiffe_bundle_profile: Some(crate::config::SpiffeBundleProfile::HttpsWeb),
            ..from_bundle("coder", BUNDLE_URL, CODER_ID)
        };
        let c = Clients::agents(std::slice::from_ref(&web), policy()).unwrap();
        let src = &c.find("coder").unwrap().spiffe.as_ref().unwrap().source;
        assert!(src.inner.endpoint.is_none());

        let spiffe_only = "are for tls_client_spiffe_bundle_profile = \"https_spiffe\"";
        let needs = "tls_client_spiffe_bundle_profile = \"https_spiffe\" needs";
        for (bad, want) in [
            (
                AgentConfig {
                    tls_client_spiffe_bundle_ca_pem_path: Some(ca_file.clone()),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_ca_pem_path is for the https_web profile",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_endpoint_spiffe_id: None,
                    ..entry.clone()
                },
                needs,
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_bootstrap_path: None,
                    ..entry.clone()
                },
                needs,
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_state_path: None,
                    ..entry.clone()
                },
                needs,
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_endpoint_spiffe_id: Some(
                        "https://spire.example.org/".into(),
                    ),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_endpoint_spiffe_id is not a valid SPIFFE ID",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_endpoint_spiffe_id: Some(
                        "spiffe://example.org".into(),
                    ),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_endpoint_spiffe_id is not a valid SPIFFE ID",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_endpoint_spiffe_id: Some(
                        "spiffe://other.org/spire/server".into(),
                    ),
                    ..entry.clone()
                },
                "is in trust domain \"other.org\", but tls_client_auth_san_uri is in \
                 \"example.org\"",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_bootstrap_path: Some(dir.path().join("missing")),
                    ..entry.clone()
                },
                "tls_client_spiffe_bundle_bootstrap_path",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_url: Some("http://127.0.0.1:8443/".into()),
                    ..entry.clone()
                },
                "must be https:// with tls_client_spiffe_bundle_profile = \"https_spiffe\"",
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_profile: None,
                    ..entry.clone()
                },
                spiffe_only,
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_endpoint_spiffe_id: Some(ENDPOINT_ID.into()),
                    ..web.clone()
                },
                spiffe_only,
            ),
            (
                AgentConfig {
                    tls_client_spiffe_bundle_state_path: Some(dir.path().join("s.json")),
                    ..web.clone()
                },
                spiffe_only,
            ),
        ] {
            let e = refused(&[bad]);
            assert!(e.starts_with("[[agents]] `coder`: "), "{e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        for key in [
            "tls_client_spiffe_bundle_profile",
            "tls_client_spiffe_bundle_endpoint_spiffe_id",
            "tls_client_spiffe_bundle_bootstrap_path",
            "tls_client_spiffe_bundle_state_path",
        ] {
            let mut bare = AgentConfig::with_secret_sha256("coder", sha("c"));
            match key {
                "tls_client_spiffe_bundle_profile" => {
                    bare.tls_client_spiffe_bundle_profile = entry.tls_client_spiffe_bundle_profile
                }
                "tls_client_spiffe_bundle_endpoint_spiffe_id" => {
                    bare.tls_client_spiffe_bundle_endpoint_spiffe_id =
                        entry.tls_client_spiffe_bundle_endpoint_spiffe_id.clone()
                }
                "tls_client_spiffe_bundle_bootstrap_path" => {
                    bare.tls_client_spiffe_bundle_bootstrap_path =
                        entry.tls_client_spiffe_bundle_bootstrap_path.clone()
                }
                _ => {
                    bare.tls_client_spiffe_bundle_state_path =
                        entry.tls_client_spiffe_bundle_state_path.clone()
                }
            }
            let e = refused(&[bare]);
            assert!(
                e.contains(&format!("{key} needs tls_client_spiffe_bundle_url")),
                "{e}"
            );
        }
        // Two entries of one URL agree on the profile and its settings; an agent and a PEP
        // likewise.
        let reviewer = AgentConfig {
            id: "reviewer".into(),
            tls_client_auth_san_uri: Some(REVIEWER_ID.into()),
            ..entry.clone()
        };
        let c = Clients::agents(&[entry.clone(), reviewer.clone()], policy()).unwrap();
        let (a, b) = (
            &c.find("coder").unwrap().spiffe.as_ref().unwrap().source,
            &c.find("reviewer").unwrap().spiffe.as_ref().unwrap().source,
        );
        assert!(a.is(b));
        let web_reviewer = AgentConfig {
            id: "reviewer".into(),
            tls_client_auth_san_uri: Some(REVIEWER_ID.into()),
            ..web.clone()
        };
        let e = refused(&[entry.clone(), web_reviewer]);
        assert!(e.contains("entries that share a bundle URL"), "{e}");
        let rules = ClientRules::from_config(&tls_config());
        let pep = AgentConfig {
            id: "gateway".into(),
            tls_client_auth_san_uri: Some("spiffe://example.org/gateway".into()),
            tls_client_spiffe_bundle_endpoint_spiffe_id: Some(
                "spiffe://example.org/another/server".into(),
            ),
            ..entry.clone()
        };
        let e = rules
            .check(std::slice::from_ref(&entry), &[pep], now())
            .err()
            .unwrap()
            .to_string();
        assert!(e.starts_with("[[peps]] `gateway`: "), "{e}");
        assert!(e.contains("entries that share a bundle URL"), "{e}");
    }

    #[test]
    fn the_list_digest_covers_the_https_spiffe_settings_only_when_set() {
        let dir = tempfile::tempdir().unwrap();
        let root = TestCa::new("example.org root");
        let built = |list: &[AgentConfig]| Clients::agents(list, policy()).unwrap();
        let unset = [from_bundle("coder", BUNDLE_URL, CODER_ID)];
        let web = [AgentConfig {
            tls_client_spiffe_bundle_profile: Some(crate::config::SpiffeBundleProfile::HttpsWeb),
            ..from_bundle("coder", BUNDLE_URL, CODER_ID)
        }];
        // `https_web` written out is no change of the entry and no change of the digest.
        assert_eq!(
            list_sha256(&unset, &built(&unset)),
            list_sha256(&web, &built(&web))
        );
        assert!(
            entry_changes((&unset, &built(&unset)), (&web, &built(&web)))
                .changed
                .is_empty()
        );
        let spiffe = [https_spiffe(dir.path(), &root)];
        let first = built(&spiffe);
        let bootstrap = spiffe[0]
            .tls_client_spiffe_bundle_bootstrap_path
            .clone()
            .unwrap();
        let digest = |rows: Value| hex::encode(Sha256::digest(rows.to_string().as_bytes()));
        assert_eq!(
            list_sha256(&spiffe, &first),
            digest(json!([
                ["coder", null, [], {
                    "tls_client_spiffe_bundle_url": BUNDLE_URL,
                    "tls_client_spiffe_bundle_ca_pem_path": null,
                    "tls_client_spiffe_bundle_ca_pem_sha256": null,
                    "tls_client_auth_san_uri": CODER_ID,
                    "tls_client_spiffe_bundle_profile": "https_spiffe",
                    "tls_client_spiffe_bundle_endpoint_spiffe_id": ENDPOINT_ID,
                    "tls_client_spiffe_bundle_bootstrap_path": bootstrap.display().to_string(),
                    "tls_client_spiffe_bundle_bootstrap_sha256":
                        hex::encode(Sha256::digest(std::fs::read(&bootstrap).unwrap())),
                    "tls_client_spiffe_bundle_state_path":
                        dir.path().join("state.json").display().to_string(),
                }],
            ]))
        );
        assert_eq!(
            entry_changes((&unset, &built(&unset)), (&spiffe, &first)).changed,
            ["coder"]
        );
        // A new bootstrap content is a change of the entry, and a reload does not keep the
        // old source's bundle for it.
        std::fs::write(
            &bootstrap,
            bundle_doc(&[&TestCa::new("new root")], 2).to_string(),
        )
        .unwrap();
        let second = built(&spiffe);
        assert_eq!(
            entry_changes((&spiffe, &first), (&spiffe, &second)).changed,
            ["coder"]
        );
    }

    /// The bundle roots decide, with every rule of `tls_client_auth`, and the one answer.
    #[tokio::test]
    async fn a_certificate_from_a_bundle_root_authenticates_its_client_by_spiffe_id() {
        let (td_root, other_root) = (
            TestCa::new("example.org root"),
            TestCa::new("other.org root"),
        );
        let (sets, _) = bundle_rules()
            .check(
                &[
                    from_bundle("coder", BUNDLE_URL, CODER_ID),
                    from_bundle("reviewer", BUNDLE_URL, REVIEWER_ID),
                    from_bundle(
                        "stranger",
                        "https://spire.other.org/",
                        "spiffe://other.org/x",
                    ),
                    AgentConfig::with_secret_sha256("planner", sha("p")),
                ],
                &[],
                now(),
            )
            .unwrap();
        let c = sets.agents;
        let (_, calls) = fake_bundle(&c, "coder", bundle_doc(&[&td_root], 4));
        let (_, other_calls) = fake_bundle(&c, "stranger", bundle_doc(&[&other_root], 1));
        let h = HeaderMap::new();
        let check = |id: &'static str, cert: ClientCertificate| {
            let c = &c;
            let h = &h;
            async move {
                let mut f = FetchedKey::none();
                c.fetch_certificate(&mut f, &[id], Some(&cert), now()).await;
                c.authenticate_with(h, Some(id), None, None, &f, Some(&cert), now())
            }
        };
        let good = td_root.client(vec![uri(CODER_ID)]);
        let ok = check("coder", good.clone()).await.unwrap();
        assert_eq!((ok.id(), ok.method()), ("coder", ClientMethod::Tls));
        assert_eq!(
            ok.client_cert_audit(),
            Some(
                json!({"x5t#S256": good.x5t_s256(), "source": "tls", "spiffe_bundle": {
                    "roots_sha256": crate::client_spiffe::roots_sha256(&[
                        rustls::pki_types::CertificateDer::from(td_root.der.clone())
                    ]),
                    "sequence": 4,
                }})
            )
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let one_answer = |r: Result<Authenticated, ApiError>, what: &str| {
            let e = r.expect_err(what);
            assert_eq!(e.stable_code(), "client_authentication_failed", "{what}");
            assert_eq!(e.detail, CERT_REFUSED, "{what}");
        };
        // Another entry's SPIFFE ID; the right ID in another trust domain; two URI names;
        // a certificate of the other trust domain's root, with this entry's ID; a DNS name.
        one_answer(check("reviewer", good.clone()).await, "another entry's ID");
        one_answer(
            check(
                "coder",
                td_root.client(vec![uri("spiffe://other.org/ns/agents/sa/coder")]),
            )
            .await,
            "another trust domain",
        );
        one_answer(
            check(
                "coder",
                td_root.client(vec![uri(CODER_ID), uri("spiffe://example.org/extra")]),
            )
            .await,
            "two URI names",
        );
        one_answer(
            check("coder", other_root.client(vec![uri(CODER_ID)])).await,
            "another bundle's root",
        );
        one_answer(
            check(
                "stranger",
                td_root.client(vec![uri("spiffe://other.org/x")]),
            )
            .await,
            "a root of trust domain A for an ID of trust domain B",
        );
        assert!(check(
            "stranger",
            other_root.client(vec![uri("spiffe://other.org/x")])
        )
        .await
        .is_ok());
        // Without the lookup: refused.
        one_answer(
            c.authenticate(&h, Some("coder"), None, None, Some(&good), now()),
            "not fetched",
        );
        // A certificate without the entry's ID makes no fetch; a refetch for the root of
        // another trust domain is held back by the cooldown.
        let before = calls.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..20 {
            one_answer(
                check("coder", td_root.client(vec![uri(REVIEWER_ID)])).await,
                "no fetch",
            );
            one_answer(
                check("coder", other_root.client(vec![uri(CODER_ID)])).await,
                "cooldown",
            );
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before);
        assert_eq!(other_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        // At most MAX_CERTIFICATE_LOOKUPS bundles per request.
        let mut f = FetchedKey::none();
        c.fetch_certificate(
            &mut f,
            &["coder", "reviewer", "stranger"],
            Some(&good),
            now(),
        )
        .await;
        assert_eq!(
            f.lookups(),
            1,
            "a certificate without the name is not looked up"
        );
        let all = td_root.client(vec![
            uri(CODER_ID),
            uri(REVIEWER_ID),
            uri("spiffe://other.org/x"),
        ]);
        let mut f = FetchedKey::none();
        c.fetch_certificate(
            &mut f,
            &["coder", "reviewer", "stranger"],
            Some(&all),
            now(),
        )
        .await;
        assert_eq!(f.lookups(), MAX_CERTIFICATE_LOOKUPS);
        assert!(matches!(
            f.bundles[2].outcome,
            Err("too_many_certificate_lookups")
        ));
    }

    /// `only_removes`: dropping entries of either list only takes away; an added entry, a new
    /// secret, and any other setting that differs each count as widening.
    #[test]
    fn only_dropping_entries_removes() {
        let secret = |_: &str| sha(&uuid::Uuid::new_v4().to_string());
        let (a1, a2, p1) = (
            AgentConfig::with_secret_sha256("a1", secret("a1")),
            AgentConfig::with_secret_sha256("a2", secret("a2")),
            AgentConfig::with_secret_sha256("p1", secret("p1")),
        );
        let rules = ClientRules::from_config(&crate::config::Config::default());
        let sets = |agents: &[AgentConfig], peps: &[AgentConfig]| {
            rules
                .check(agents, peps, OffsetDateTime::now_utc())
                .unwrap()
                .0
        };
        let old = sets(&[a1.clone(), a2.clone()], std::slice::from_ref(&p1));
        let removes =
            |agents: &[AgentConfig], peps: &[AgentConfig]| old.only_removes(&sets(agents, peps));
        assert!(removes(
            &[a1.clone(), a2.clone()],
            std::slice::from_ref(&p1)
        ));
        assert!(removes(
            std::slice::from_ref(&a1),
            std::slice::from_ref(&p1)
        ));
        assert!(removes(&[a1.clone(), a2.clone()], &[]));
        assert!(removes(&[], &[]));
        // Widening: an added agent or PEP, a new secret, another setting.
        let a3 = AgentConfig::with_secret_sha256("a3", secret("a3"));
        assert!(!removes(
            &[a1.clone(), a3.clone()],
            std::slice::from_ref(&p1)
        ));
        assert!(!removes(std::slice::from_ref(&a1), &[p1.clone(), a3]));
        let rotated = AgentConfig::with_secret_sha256("a1", secret("a1"));
        assert!(!removes(&[rotated], std::slice::from_ref(&p1)));
        let other = AgentConfig {
            jwks: Some(jwks(&[public(&ed_key(), None)])),
            ..a1.clone()
        };
        assert!(!removes(&[other], std::slice::from_ref(&p1)));
        // An agent moved to the PEP list is added there.
        assert!(!removes(&[], std::slice::from_ref(&a1)));
        // The same effect written another way (the default TTL spelled out) is not the same
        // entry: anything the comparison is unsure of counts as widening.
        let keys = AgentConfig::with_jwks_url("k1", "https://keys.example/a");
        let spelled = AgentConfig {
            jwks_ttl_seconds: Some(300),
            ..keys.clone()
        };
        let old_keys = sets(std::slice::from_ref(&keys), &[]);
        assert!(old_keys.only_removes(&sets(std::slice::from_ref(&keys), &[])));
        assert!(!old_keys.only_removes(&sets(&[spelled], &[])));
        // A file an entry kept reads, with new content: the entry is the same as written,
        // and still widens (a new CA), in either list.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        let ca_pem = || {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.self_signed(&key).unwrap().pem()
        };
        std::fs::write(&path, ca_pem()).unwrap();
        let with_ca = AgentConfig {
            ca_pem_path: Some(path.clone()),
            ..keys
        };
        let one = std::slice::from_ref(&with_ca);
        let (old_agent, old_pep) = (sets(one, &[]), sets(&[], one));
        std::fs::write(&path, ca_pem()).unwrap();
        assert!(!old_agent.only_removes(&sets(one, &[])));
        assert!(!old_pep.only_removes(&sets(&[], one)));
    }

    #[tokio::test]
    async fn a_reload_keeps_the_bundle_in_force() {
        let root = TestCa::new("example.org root");
        let list = [from_bundle("coder", BUNDLE_URL, CODER_ID)];
        let rules = bundle_rules();
        let (old, _) = rules.check(&list, &[], now()).unwrap();
        let (_, calls) = fake_bundle(&old.agents, "coder", bundle_doc(&[&root], 1));
        let cert = root.client(vec![uri(CODER_ID)]);
        let mut f = FetchedKey::none();
        old.agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert!(f.bundles[0].outcome.is_ok());
        let (new, _) = rules.check(&list, &[], now()).unwrap();
        let (_, new_calls) = fake_bundle(&new.agents, "coder", bundle_doc(&[&root], 1));
        new.inherit_bundles(&old);
        let mut f = FetchedKey::none();
        new.agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert!(f.bundles[0].outcome.is_ok());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(new_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Another trust domain or URL is not inherited.
        let moved = [from_bundle(
            "coder",
            "https://spire.example.org/v2",
            CODER_ID,
        )];
        let (other, _) = rules.check(&moved, &[], now()).unwrap();
        let (_, other_calls) = fake_bundle(&other.agents, "coder", bundle_doc(&[&root], 1));
        other.inherit_bundles(&old);
        let mut f = FetchedKey::none();
        other
            .agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert_eq!(other_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_reload_with_another_trust_domain_or_endpoint_ca_fetches_anew() {
        use std::sync::atomic::Ordering::SeqCst;
        let root = TestCa::new("example.org root");
        let dir = tempfile::tempdir().unwrap();
        let ca_path = TestCa::new("endpoint CA one").write(dir.path(), "endpoint-ca.pem");
        let with_ca = |id: &str| AgentConfig {
            tls_client_spiffe_bundle_ca_pem_path: Some(ca_path.clone()),
            ..from_bundle("coder", BUNDLE_URL, id)
        };
        let rules = bundle_rules();
        let fetch = |c: &Clients, cert: &ClientCertificate| {
            let c = c.clone();
            let cert = cert.clone();
            async move {
                let mut f = FetchedKey::none();
                c.fetch_certificate(&mut f, &["coder"], Some(&cert), now())
                    .await;
                f.bundles[0].outcome.is_ok()
            }
        };
        let cert = root.client(vec![uri(CODER_ID)]);
        let (old, _) = rules.check(&[with_ca(CODER_ID)], &[], now()).unwrap();
        let (_, calls) = fake_bundle(&old.agents, "coder", bundle_doc(&[&root], 1));
        assert!(fetch(&old.agents, &cert).await);
        assert_eq!(calls.load(SeqCst), 1);
        // The same entry again: inherited, no fetch (the control).
        let (same, _) = rules.check(&[with_ca(CODER_ID)], &[], now()).unwrap();
        let (_, same_calls) = fake_bundle(&same.agents, "coder", bundle_doc(&[&root], 1));
        same.inherit_bundles(&old);
        assert!(fetch(&same.agents, &cert).await);
        assert_eq!(same_calls.load(SeqCst), 0);
        // The same URL for another trust domain: not inherited.
        let other_id = "spiffe://other.org/ns/agents/sa/coder";
        let (moved, _) = rules.check(&[with_ca(other_id)], &[], now()).unwrap();
        let (_, moved_calls) = fake_bundle(&moved.agents, "coder", bundle_doc(&[&root], 1));
        moved.inherit_bundles(&old);
        fetch(&moved.agents, &root.client(vec![uri(other_id)])).await;
        assert_eq!(
            moved_calls.load(SeqCst),
            1,
            "another trust domain fetches anew"
        );
        // The same path with another endpoint CA in it: not inherited.
        TestCa::new("endpoint CA two").write(dir.path(), "endpoint-ca.pem");
        let (rewritten, _) = rules.check(&[with_ca(CODER_ID)], &[], now()).unwrap();
        let (_, rewritten_calls) = fake_bundle(&rewritten.agents, "coder", bundle_doc(&[&root], 1));
        rewritten.inherit_bundles(&old);
        assert!(fetch(&rewritten.agents, &cert).await);
        assert_eq!(
            rewritten_calls.load(SeqCst),
            1,
            "another endpoint CA fetches anew"
        );
    }

    #[tokio::test]
    async fn a_reload_inherits_an_https_spiffe_bundle_only_with_the_same_endpoint_settings() {
        use crate::client_spiffe_endpoint::TrustFrom;
        let (r1, r2) = (
            TestCa::new("example.org root 1"),
            TestCa::new("example.org root 2"),
        );
        let rules = bundle_rules();
        let cert = r1.client(vec![uri(CODER_ID)]);
        let source = |sets: &ClientSets| {
            sets.agents
                .find("coder")
                .unwrap()
                .spiffe
                .as_ref()
                .unwrap()
                .source
                .clone()
        };
        let trust = |sets: &ClientSets| {
            source(sets).inner.endpoint.as_ref().map(|e| {
                let (roots, from) = e.trust.get();
                (roots.sha256().to_owned(), from)
            })
        };
        let roots = |cas: &[&TestCa]| {
            crate::client_spiffe::roots_sha256(
                &cas.iter()
                    .map(|c| rustls::pki_types::CertificateDer::from(c.der.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        // The lists before the reload, with a bundle fetched: {r1, r2}.
        let fetched = |list: &[AgentConfig]| {
            let (sets, _) = rules.check(list, &[], now()).unwrap();
            fake_bundle(&sets.agents, "coder", bundle_doc(&[&r1, &r2], 2));
            sets
        };
        // The lists of a reload, inheriting from `old`.
        let reloaded = |list: &[AgentConfig], old: &ClientSets| {
            let (sets, _) = rules.check(list, &[], now()).unwrap();
            fake_bundle(&sets.agents, "coder", bundle_doc(&[&r1, &r2], 2));
            sets.inherit_bundles(old);
            sets
        };
        let dir = tempfile::tempdir().unwrap();
        let entry = https_spiffe(dir.path(), &r1);
        let old = fetched(std::slice::from_ref(&entry));
        let mut f = FetchedKey::none();
        old.agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert!(f.bundles[0].outcome.is_ok());

        // The same settings: inherited, and the endpoint trust with it (the control).
        let same = reloaded(std::slice::from_ref(&entry), &old);
        assert!(source(&same).has_bundle());
        assert_eq!(trust(&same), Some((roots(&[&r1, &r2]), TrustFrom::Fetched)));
        // The old source is retired: it writes the state file no more.
        assert!(source(&old).inner.endpoint.as_ref().unwrap().retired());

        // Another endpoint SPIFFE ID: nothing inherited, the bootstrap bundle checks the
        // endpoint.
        let other_id = AgentConfig {
            tls_client_spiffe_bundle_endpoint_spiffe_id: Some(
                "spiffe://example.org/spire/server-2".into(),
            ),
            ..entry.clone()
        };
        let moved = reloaded(&[other_id], &old);
        assert!(!source(&moved).has_bundle());
        assert_eq!(trust(&moved), Some((roots(&[&r1]), TrustFrom::Bootstrap)));

        // https_spiffe to https_web: nothing inherited.
        let web = from_bundle("coder", BUNDLE_URL, CODER_ID);
        let to_web = reloaded(std::slice::from_ref(&web), &old);
        assert!(!source(&to_web).has_bundle());
        assert_eq!(trust(&to_web), None);

        // https_web to https_spiffe: nothing inherited.
        let old_web = fetched(std::slice::from_ref(&web));
        let mut f = FetchedKey::none();
        old_web
            .agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        assert!(f.bundles[0].outcome.is_ok());
        let web_dir = tempfile::tempdir().unwrap();
        let to_spiffe = reloaded(&[https_spiffe(web_dir.path(), &r1)], &old_web);
        assert!(!source(&to_spiffe).has_bundle());
        assert_eq!(
            trust(&to_spiffe),
            Some((roots(&[&r1]), TrustFrom::Bootstrap))
        );

        // The same bootstrap path with other bytes in it ({r2}): nothing inherited, and the
        // new bootstrap bundle checks the endpoint, not the state file's.
        std::fs::write(
            dir.path().join("bootstrap.json"),
            bundle_doc(&[&r2], 1).to_string(),
        )
        .unwrap();
        let rewritten = reloaded(std::slice::from_ref(&entry), &old);
        assert!(!source(&rewritten).has_bundle());
        assert_eq!(
            trust(&rewritten),
            Some((roots(&[&r2]), TrustFrom::Bootstrap))
        );
    }

    #[test]
    fn a_stale_state_file_is_set_aside_only_when_the_lists_go_in_force() {
        let dir = tempfile::tempdir().unwrap();
        let (r1, r2) = (
            TestCa::new("example.org root 1"),
            TestCa::new("example.org root 2"),
        );
        let entry = https_spiffe(dir.path(), &r1);
        let rules = bundle_rules();
        let (old, _) = rules
            .check(std::slice::from_ref(&entry), &[], now())
            .unwrap();
        // A state file written with another bootstrap file than today's.
        let state = dir.path().join("state.json");
        let doc = crate::client_spiffe_endpoint::state_document(
            &normalised_url(BUNDLE_URL),
            "example.org",
            ENDPOINT_ID,
            &"0".repeat(64),
            1,
            &[rustls::pki_types::CertificateDer::from(r2.der.clone())],
            Some(5),
        );
        let _ = crate::client_spiffe_endpoint::write_state(&state, &doc).unwrap();
        // Checked only (a reload that is then refused): the file stays.
        let (new, _) = rules
            .check(std::slice::from_ref(&entry), &[], now())
            .unwrap();
        assert!(state.exists());
        // The reload goes in force: set aside.
        new.inherit_bundles(&old);
        assert!(!state.exists());
        assert_eq!(
            std::fs::read(dir.path().join("state.json.stale")).unwrap(),
            doc
        );
    }

    #[test]
    fn the_bundle_endpoint_spiffe_id_is_no_client_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = TestCa::new("example.org root");
        let entry = https_spiffe(dir.path(), &root);
        let rules = bundle_rules();
        let want = "the SPIFFE ID of the bundle endpoint must be reserved for the bundle \
                    endpoint (the SPIRE server)";
        // An agent that names the endpoint's SPIFFE ID, in the same list.
        // Entries of one bundle URL write the same settings of it.
        let named = |id: &str, san: &str| AgentConfig {
            id: id.into(),
            tls_client_auth_san_uri: Some(san.into()),
            ..entry.clone()
        };
        // The entry that names the endpoint's ID is an https_web one of another URL, so that
        // only `coder`'s endpoint ID can match it.
        let server = from_bundle("spire", "https://other.example.org/bundle", ENDPOINT_ID);
        let e = Clients::agents(&[entry.clone(), server.clone()], policy())
            .unwrap_err()
            .to_string();
        assert!(e.contains(want), "{e}");
        assert!(e.contains("[[agents]] `coder`"), "{e}");
        assert!(
            e.contains("tls_client_auth_san_uri of [[agents]] `spire`"),
            "{e}"
        );
        let e = rules
            .check(&[entry.clone(), server.clone()], &[], now())
            .unwrap_err()
            .to_string();
        assert!(e.contains(want), "{e}");
        // A PEP that names it: refused across the lists.
        let e = rules
            .check(std::slice::from_ref(&entry), &[server], now())
            .unwrap_err()
            .to_string();
        assert!(e.contains(want), "{e}");
        assert!(
            e.contains("tls_client_auth_san_uri of [[peps]] `spire`"),
            "{e}"
        );
        // The entry's own name.
        let own = AgentConfig {
            tls_client_auth_san_uri: Some(ENDPOINT_ID.into()),
            ..entry.clone()
        };
        let e = Clients::agents(&[own], policy()).unwrap_err().to_string();
        assert!(e.contains(want), "{e}");
        // Another name of the trust domain is fine (the control).
        let other = named("reviewer", "spiffe://example.org/ns/agents/sa/reviewer");
        assert!(rules
            .check(&[entry.clone(), other.clone()], &[], now())
            .is_ok());
        assert!(rules.check(&[entry], &[other], now()).is_ok());
    }

    #[tokio::test]
    async fn a_bundle_fetched_from_another_source_is_not_used() {
        let root = TestCa::new("example.org root");
        let list = [from_bundle("coder", BUNDLE_URL, CODER_ID)];
        let rules = bundle_rules();
        let (one, _) = rules.check(&list, &[], now()).unwrap();
        let (two, _) = rules.check(&list, &[], now()).unwrap();
        fake_bundle(&one.agents, "coder", bundle_doc(&[&root], 1));
        let cert = root.client(vec![uri(CODER_ID)]);
        let mut f = FetchedKey::none();
        one.agents
            .fetch_certificate(&mut f, &["coder"], Some(&cert), now())
            .await;
        let h = HeaderMap::new();
        assert!(one
            .agents
            .authenticate_with(&h, Some("coder"), None, None, &f, Some(&cert), now())
            .is_ok());
        // The same entry of other lists (a reload that did not inherit): another source, so
        // the lookup made for the first does not count; fail closed.
        let e = two
            .agents
            .authenticate_with(&h, Some("coder"), None, None, &f, Some(&cert), now())
            .unwrap_err();
        assert_eq!(e.stable_code(), "client_authentication_failed");
    }

    #[tokio::test]
    async fn a_certificate_outside_its_dates_makes_no_unknown_issuer_refetch() {
        use std::sync::atomic::Ordering::SeqCst;
        let (root, rogue) = (TestCa::new("example.org root"), TestCa::new("rogue"));
        let (sets, _) = bundle_rules()
            .check(&[from_bundle("coder", BUNDLE_URL, CODER_ID)], &[], now())
            .unwrap();
        let c = sets.agents;
        let (_, calls) = fake_bundle(&c, "coder", bundle_doc(&[&root], 1));
        let fetch = |cert: ClientCertificate| {
            let c = &c;
            async move {
                let mut f = FetchedKey::none();
                c.fetch_certificate(&mut f, &["coder"], Some(&cert), now())
                    .await;
            }
        };
        fetch(root.client(vec![uri(CODER_ID)])).await;
        assert_eq!(calls.load(SeqCst), 1);
        let day = time::Duration::days(1);
        // The right ID from an unknown issuer, expired or not yet valid: no refetch.
        fetch(rogue.client_dated(vec![uri(CODER_ID)], now() - day * 3, now() - day)).await;
        fetch(rogue.client_dated(vec![uri(CODER_ID)], now() + day, now() + day * 3)).await;
        assert_eq!(calls.load(SeqCst), 1);
        // Within its dates: the one refetch.
        fetch(rogue.client(vec![uri(CODER_ID)])).await;
        assert_eq!(calls.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn a_root_that_expires_stops_a_cached_answer_at_once() {
        let secs = time::Duration::seconds;
        let short = TestCa::with_dates("short-lived root", now() - secs(86_400), now() + secs(400));
        let other = TestCa::new("other root");
        let (sets, _) = bundle_rules()
            .check(&[from_bundle("coder", BUNDLE_URL, CODER_ID)], &[], now())
            .unwrap();
        let c = sets.agents;
        fake_bundle(&c, "coder", bundle_doc(&[&short, &other], 1));
        let h = HeaderMap::new();
        let check = |cert: &ClientCertificate, t: OffsetDateTime| {
            let (c, h, cert) = (&c, &h, cert.clone());
            async move {
                let mut f = FetchedKey::none();
                c.fetch_certificate(&mut f, &["coder"], Some(&cert), t)
                    .await;
                c.authenticate_with(h, Some("coder"), None, None, &f, Some(&cert), t)
            }
        };
        // A leaf of the short-lived root whose own dates run on, and one of the other root;
        // each one connection, so the second request is answered from its cache.
        let leaf = short.client_dated(vec![uri(CODER_ID)], now() - secs(60), now() + secs(86_400));
        let steady = other.client(vec![uri(CODER_ID)]);
        for t in [now(), now() + secs(1), now() + secs(400)] {
            assert!(check(&leaf, t).await.is_ok(), "at {t}");
            assert!(check(&steady, t).await.is_ok(), "at {t}");
        }
        assert!(leaf.pki_state().cached_answers() > 0);
        // Right after the root's notAfter: refused, though the answer cached for the old set
        // of roots would still hold for the leaf's dates.
        let e = check(&leaf, now() + secs(401)).await.unwrap_err();
        assert_eq!(e.stable_code(), "client_authentication_failed");
        assert!(check(&steady, now() + secs(401)).await.is_ok());
        assert!(check(&leaf, now() + secs(402)).await.is_err());
        // With no root within its dates, no one is authenticated.
        let (alone, _) = bundle_rules()
            .check(&[from_bundle("coder", BUNDLE_URL, CODER_ID)], &[], now())
            .unwrap();
        fake_bundle(&alone.agents, "coder", bundle_doc(&[&short], 1));
        let (c2, f2) = (&alone.agents, &mut FetchedKey::none());
        c2.fetch_certificate(f2, &["coder"], Some(&leaf), now())
            .await;
        assert!(c2
            .authenticate_with(&h, Some("coder"), None, None, f2, Some(&leaf), now())
            .is_ok());
        let late = now() + secs(401);
        let f3 = &mut FetchedKey::none();
        c2.fetch_certificate(f3, &["coder"], Some(&leaf), late)
            .await;
        assert!(c2
            .authenticate_with(&h, Some("coder"), None, None, f3, Some(&leaf), late)
            .is_err());
    }
}
