//! SPIFFE X.509 trust bundles fetched from a bundle endpoint, as the CA certificates of an
//! `[[agents]]` or `[[peps]]` entry with `tls_client_auth` (ADR-0028).
//!
//! An entry with `tls_client_spiffe_bundle_url` takes its client CA certificates from the
//! `x509-svid` keys of the SPIFFE bundle that URL serves, instead of from a
//! `tls_client_ca_pem_path` file. Its `tls_client_auth_san_uri` must be a SPIFFE ID, and the
//! bundle is the bundle of that ID's trust domain: the trust domain is never written twice,
//! so it cannot be written differently. The request check is the one of
//! [`crate::client_pki`], with the bundle's certificates as the trust anchors.
//!
//! # The bundle ([`parse`])
//!
//! A SPIFFE bundle is a JWK Set (SPIFFE Trust Domain and Bundle, §4). The rules enforced:
//!
//! - The document is a JSON object of at most [`MAX_BUNDLE_BYTES`], with a `keys` array of at
//!   most [`MAX_BUNDLE_KEYS`] members, each a JSON object.
//! - `spiffe_sequence` and `spiffe_refresh_hint`, when present, are non-negative integers.
//! - Only keys whose `use` is `x509-svid` are read. Keys of any other `use`, or without one,
//!   are skipped (`jwt-svid` keys are for JWT-SVIDs, read by `[[actor_trust]]`).
//! - An `x509-svid` key's `x5c` is an array of exactly one certificate (§4.2.1), in standard
//!   base64 DER of at most 16 KiB that rustls-webpki parses ([`crate::client_x5c::certificate`]).
//!   It must be a CA certificate (`basicConstraints` `CA:TRUE`) that can be a trust anchor.
//! - At most [`MAX_BUNDLE_ROOTS`] distinct certificates, including those outside their dates;
//!   a certificate listed twice counts once. Each one's dates must be readable.
//! - At least one root must be within its dates (`notBefore` to `notAfter`, both included) at
//!   the fetch.
//! - The key's other members (`kty`, `n`, `x`, `kid` and so on) are not read: the certificate
//!   is the root.
//!
//! Any failure refuses the whole document: the bundle in force stays in force, as a failed
//! fetch would leave it. A document with a `spiffe_sequence` lower than the bundle in force,
//! or with none while the bundle in force has one, is refused the same way while the bundle
//! in force is not past [`MAX_AGE_SECS`] (a clock set back does not end that), so an old copy
//! of the bundle cannot bring back a removed root. Once the bundle in force is past
//! [`MAX_AGE_SECS`] it gives no trust, and its sequence no longer applies: an endpoint rebuilt with a sequence that started again is accepted then. An
//! equal sequence with other roots is accepted, as some issuers do not raise it.
//!
//! # Root dates ([`Roots::in_date`])
//!
//! rustls-webpki does not check the dates of a trust anchor, so the roots are checked here at
//! each use: a certificate is checked against the roots of the bundle in force that are within
//! their dates at the request's time, with no clock allowance (as for the client's own
//! certificate). A root stops being trusted the second after its `notAfter`, whatever the age
//! of the bundle, and a root not yet valid starts being trusted at its `notBefore`. With no
//! root within its dates, the entry authenticates no one (`spiffe_bundle_roots_expired`). A
//! change of that set makes new trust anchors, so no answer a connection cached for the old
//! set is used for the new one.
//!
//! # Fetches ([`BundleSource`])
//!
//! The fetch rules of the key URLs ([`crate::idp::jwks::fetch_json`]): `https://` only (plain
//! `http://` only to a loopback host), no redirects, [`MAX_BUNDLE_BYTES`], a
//! [`FETCH_TIMEOUT`]. The endpoint's certificate is checked against the CA certificates of
//! `tls_client_spiffe_bundle_ca_pem_path` only, when it is set (the bundle is the trust roots,
//! so no web PKI CA can vouch for it then), and against the built-in web PKI roots otherwise:
//! the `https_web` profile. With `tls_client_spiffe_bundle_profile = "https_spiffe"` the
//! endpoint presents an X.509-SVID instead, checked against the bundle the source holds
//! ([`crate::client_spiffe_endpoint`], ADR-0034): the bundle in force becomes that trust at
//! once, and is written to a state file after the fetch ([`persist`]).
//! One source per URL, shared by every entry of both lists that names it. Nothing is fetched at start: the first request that needs the
//! bundle fetches it, and until a fetch succeeds the entry authenticates no one.
//!
//! - **Refresh.** A good bundle is used until its refresh time: `spiffe_refresh_hint`, kept
//!   between [`MIN_REFRESH_SECS`] and [`MAX_REFRESH_SECS`], or [`MAX_REFRESH_SECS`] without
//!   one. After that, the next request waits for a new fetch (at most [`FETCH_TIMEOUT`]). So a
//!   root removed from the bundle stops being trusted at most [`MAX_REFRESH_SECS`] plus a
//!   fetch after its removal, while the endpoint answers.
//! - **Failure.** A failed or refused fetch keeps the last good bundle, and the next fetch
//!   waits a backoff ([`FIRST_BACKOFF_SECS`], doubled after each failure in a row, at most
//!   [`MAX_BACKOFF_SECS`]). During the backoff requests use the last good bundle without
//!   waiting.
//! - **Maximum age.** A bundle is used for at most [`MAX_AGE_SECS`] after the fetch that got
//!   it. After that the entry authenticates no one until a fetch succeeds. So a removed root
//!   stops being trusted within [`MAX_AGE_SECS`], whatever happens to the endpoint.
//! - **Unknown issuer.** A certificate that carries the entry's name and is within its dates,
//!   but none of whose issuers is a root of the bundle ([`Roots::knows_issuer`]: by name, and
//!   by key identifier where both sides have one), makes one refetch, at most once per
//!   [`FORCED_REFETCH_COOLDOWN_SECS`] per source (a new root that the bundle in force does
//!   not have yet). A request whose time is earlier than the last such refetch, by less than
//!   the cooldown, is within it too.
//! - One fetch at a time per source, in a task of its own, so a caller that goes away does not
//!   stop it. Requests that need it wait for it; each request waits for at most one fetch.
//!   A refused or failed fetch is logged at warn level once, so the log lines are bounded by
//!   the fetches.
//!
//! Every time is the caller's clock (the server's [`attenuo_core::Clock`]), in Unix seconds.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::client_cert::ClientCertificate;
use crate::client_pki::CaFile;

/// Largest bundle document accepted, as for a JWK Set.
pub(crate) const MAX_BUNDLE_BYTES: usize = crate::idp::jwks::MAX_JWKS_BYTES;
/// Most keys a bundle may hold, of every `use`.
pub(crate) const MAX_BUNDLE_KEYS: usize = 64;
/// Most X.509 roots a bundle may hold, as for a CA file.
pub(crate) const MAX_BUNDLE_ROOTS: usize = crate::client_pki::MAX_CA_CERTS;
/// The shortest time a good bundle is used before it is fetched again.
pub(crate) const MIN_REFRESH_SECS: i64 = 30;
/// The longest time a good bundle is used before it is fetched again, and the time without
/// a `spiffe_refresh_hint`.
pub(crate) const MAX_REFRESH_SECS: i64 = 300;
/// The longest time a bundle is used after the fetch that got it.
pub(crate) const MAX_AGE_SECS: i64 = 3600;
/// The shortest time between two refetches for a certificate of an unknown issuer.
pub(crate) const FORCED_REFETCH_COOLDOWN_SECS: i64 = 30;
/// The wait after the first failed fetch in a row; doubled after each one.
pub(crate) const FIRST_BACKOFF_SECS: i64 = 5;
/// The longest wait after a failed fetch.
pub(crate) const MAX_BACKOFF_SECS: i64 = 60;
/// How long one fetch may take.
pub(crate) const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How far behind a bundle's fetch time a caller's clock may be and still use it: a request
/// that read the clock before it waited for a fetch is a few seconds older than the bundle.
const CLOCK_SLACK_SECS: i64 = 10;

/// The `x509-svid` roots of a bundle document and its SPIFFE members, as [`parse`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// Every distinct root, whatever its dates: they are checked at each use ([`Roots`]).
    pub(crate) roots: Vec<CertificateDer<'static>>,
    pub(crate) sequence: Option<u64>,
    pub(crate) refresh_hint: Option<u64>,
}

/// Read a bundle document by the rules of the module docs. The error is a fixed text that
/// names a key by its index, never the document's content.
pub(crate) fn parse(doc: &Value) -> Result<Parsed, String> {
    let Some(obj) = doc.as_object() else {
        return Err("the bundle is not a JSON object".into());
    };
    let number = |name: &str| -> Result<Option<u64>, String> {
        match obj.get(name) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| format!("{name} must be a non-negative integer")),
        }
    };
    let sequence = number("spiffe_sequence")?;
    let refresh_hint = number("spiffe_refresh_hint")?;
    let Some(keys) = obj.get("keys").and_then(Value::as_array) else {
        return Err("the bundle has no keys array".into());
    };
    if keys.len() > MAX_BUNDLE_KEYS {
        return Err(format!(
            "the bundle holds {} keys; at most {MAX_BUNDLE_KEYS} are read",
            keys.len()
        ));
    }
    let mut roots: Vec<CertificateDer<'static>> = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let Some(key) = key.as_object() else {
            return Err(format!("key {i} is not a JSON object"));
        };
        if key.get("use").and_then(Value::as_str) != Some("x509-svid") {
            continue;
        }
        let x5c = match key.get("x5c").and_then(Value::as_array) {
            Some(list) if list.len() == 1 => &list[0],
            Some(list) => {
                return Err(format!(
                    "x509-svid key {i}: x5c must hold exactly one certificate, not {}",
                    list.len()
                ))
            }
            None => return Err(format!("x509-svid key {i} has no x5c array")),
        };
        let der = crate::client_x5c::certificate(x5c)
            .map_err(|e| format!("x509-svid key {i}: the x5c certificate {e}"))?;
        if !crate::client_pki::is_ca(der.as_ref()) {
            return Err(format!(
                "x509-svid key {i}: the x5c certificate is not a CA certificate \
                 (basicConstraints CA:TRUE)"
            ));
        }
        // rustls-webpki does not check a trust anchor's dates: [`Roots`] does, at each use.
        if crate::client_pki::validity(der.as_ref()).is_none() {
            return Err(format!(
                "x509-svid key {i}: the x5c certificate has dates that cannot be read"
            ));
        }
        if roots.contains(&der) {
            continue;
        }
        // A bound on the input: every distinct certificate counts, in its dates or not.
        roots.push(der);
        if roots.len() > MAX_BUNDLE_ROOTS {
            return Err(format!(
                "the bundle holds more than {MAX_BUNDLE_ROOTS} x509-svid certificates"
            ));
        }
    }
    if roots.is_empty() {
        return Err("the bundle holds no x509-svid key".into());
    }
    Ok(Parsed {
        roots,
        sequence,
        refresh_hint,
    })
}

/// The SHA-256 of a set of roots: of each certificate's length (8 bytes, big-endian) and DER
/// bytes, in sorted order, so the order of the keys does not matter. Lowercase hex.
pub(crate) fn roots_sha256(roots: &[CertificateDer<'_>]) -> String {
    let mut sorted: Vec<&[u8]> = roots.iter().map(|c| c.as_ref()).collect();
    sorted.sort_unstable();
    let mut h = Sha256::new();
    for der in sorted {
        h.update((der.len() as u64).to_be_bytes());
        h.update(der);
    }
    hex::encode(h.finalize())
}

/// The roots of a bundle, with the dates of each: only those within their dates are trust
/// anchors at a given time ([`Roots::in_date`]), since rustls-webpki does not check the dates
/// of a trust anchor.
pub(crate) struct Roots {
    roots: Vec<Root>,
    /// [`roots_sha256`] of every root, in its dates or not: the bundle's identity in the logs
    /// and the audit record.
    sha256: String,
    /// The trust anchors made last, of the roots marked `true`. Remade when the set of roots
    /// within their dates changes, so that it is a new `Arc`: the answers the connections
    /// cached for the old set (keyed by its `Arc`, [`crate::client_pki::PerConnection`]) never
    /// match the new one.
    in_date: Mutex<Option<(Vec<bool>, Arc<CaFile>)>>,
}

struct Root {
    der: CertificateDer<'static>,
    /// The subject name (`None` when it cannot be read), and the subject key identifier.
    subject: Option<Vec<u8>>,
    ski: Option<Vec<u8>>,
    not_before: i64,
    not_after: i64,
}

impl Root {
    /// Within its dates at `now`, both ends included. No clock allowance, as for the client's
    /// own certificate, whose dates rustls-webpki checks exactly.
    fn in_date(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

/// The `keyIdentifier` of a certificate's subject key identifier (2.5.29.14): `None` without
/// the extension, or when it cannot be read.
fn subject_key_id(cert: &[u8]) -> Option<Vec<u8>> {
    let value = crate::client_pki::extension(cert, &[0x55, 0x1d, 0x0e])??;
    let (id, rest) = crate::client_pki::expect(value, 0x04)?;
    rest.is_empty().then(|| id.to_vec())
}

/// The `keyIdentifier` ([0]) of a certificate's authority key identifier (2.5.29.35): `None`
/// without the extension or the field, or when it cannot be read.
fn authority_key_id(cert: &[u8]) -> Option<Vec<u8>> {
    let value = crate::client_pki::extension(cert, &[0x55, 0x1d, 0x23])??;
    let (aki, _) = crate::client_pki::expect(value, 0x30)?;
    let (tag, id, _) = crate::client_pki::element(aki)?;
    (tag == 0x80).then(|| id.to_vec())
}

impl Roots {
    /// The roots of a bundle. Every one must be usable as a trust anchor, whatever its dates,
    /// and have dates that can be read.
    pub(crate) fn new(ders: Vec<CertificateDer<'static>>) -> Result<Self, String> {
        let sha256 = roots_sha256(&ders);
        crate::client_pki::ca_roots(ders.clone(), sha256.clone(), "of the bundle")?;
        let roots = ders
            .into_iter()
            .map(|der| {
                let (not_before, not_after) = crate::client_pki::validity(der.as_ref())
                    .ok_or("a root's dates cannot be read")?;
                Ok(Root {
                    subject: crate::client_pki::tbs(der.as_ref()).map(|t| t.subject.to_vec()),
                    ski: subject_key_id(der.as_ref()),
                    der,
                    not_before,
                    not_after,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            roots,
            sha256,
            in_date: Mutex::new(None),
        })
    }

    /// Every root of the bundle, in its dates or not, in the bundle's order.
    pub(crate) fn ders(&self) -> Vec<CertificateDer<'static>> {
        self.roots.iter().map(|r| r.der.clone()).collect()
    }

    /// [`roots_sha256`] of every root of the bundle.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    /// How many roots the bundle holds, in their dates or not.
    pub(crate) fn len(&self) -> usize {
        self.roots.len()
    }

    /// How many roots are within their dates at `now`.
    pub(crate) fn in_date_count(&self, now: i64) -> usize {
        self.roots.iter().filter(|r| r.in_date(now)).count()
    }

    /// The trust anchors at `now`: the roots within their dates, or `None` when no root is.
    /// The same `Arc` while that set stays the same, a new one when it changes.
    pub(crate) fn in_date(&self, now: i64) -> Option<Arc<CaFile>> {
        let mask: Vec<bool> = self.roots.iter().map(|r| r.in_date(now)).collect();
        if !mask.contains(&true) {
            return None;
        }
        let mut slot = self.in_date.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((m, ca)) = slot.as_ref() {
            if *m == mask {
                return Some(Arc::clone(ca));
            }
        }
        let ders: Vec<CertificateDer<'static>> = self
            .roots
            .iter()
            .filter(|r| r.in_date(now))
            .map(|r| r.der.clone())
            .collect();
        let sha256 = roots_sha256(&ders);
        // Each of them was a trust anchor in `new`, so this does not fail; if it did, no
        // root would be trusted.
        let ca = Arc::new(crate::client_pki::ca_roots(ders, sha256, "of the bundle").ok()?);
        *slot = Some((mask, Arc::clone(&ca)));
        Some(ca)
    }

    /// Whether a certificate of `cert`'s chain (its own, or an intermediate the client sent
    /// and the connection kept) names a root of these within its dates at `now` as its
    /// issuer: the root's subject is the certificate's issuer name and, when the certificate
    /// has an authority key identifier and the root a subject key identifier, the two are
    /// equal. So a new root with the subject of an old one is not taken for it, nor is a
    /// root that has expired. No signature is checked: a test of whether a refetch may help,
    /// never a trust decision.
    pub(crate) fn knows_issuer(&self, cert: &ClientCertificate, now: i64) -> bool {
        let mut chain =
            std::iter::once(cert.der()).chain(cert.intermediates().into_iter().flatten());
        chain.any(|c| {
            let Some(t) = crate::client_pki::tbs(c.as_ref()) else {
                return false;
            };
            let aki = authority_key_id(c.as_ref());
            self.roots.iter().filter(|r| r.in_date(now)).any(|r| {
                r.subject.as_deref() == Some(t.issuer)
                    && match (&aki, &r.ski) {
                        (Some(a), Some(s)) => a == s,
                        _ => true,
                    }
            })
        })
    }
}

/// A bundle in force: its roots and what the fetch that got it says.
pub(crate) struct Bundle {
    pub(crate) roots: Arc<Roots>,
    pub(crate) sequence: Option<u64>,
    refresh_hint: Option<u64>,
    /// When the fetch that got it (or the last one that got the same roots) ended, Unix
    /// seconds.
    pub(crate) fetched_at: i64,
}

impl Bundle {
    /// Whether it may be used at `now`: not older than [`MAX_AGE_SECS`], and not fetched
    /// later than `now` by more than the slack (a clock set back).
    fn usable_at(&self, now: i64) -> bool {
        now >= self.fetched_at - CLOCK_SLACK_SECS && self.young_at(now)
    }

    /// Whether it is not past [`MAX_AGE_SECS`] at `now`. A clock set back keeps it young: the
    /// sequence floor holds then.
    fn young_at(&self, now: i64) -> bool {
        now < self.fetched_at + MAX_AGE_SECS
    }

    /// How long it is used before a fetch: the refresh hint within its bounds.
    fn refresh_secs(&self) -> i64 {
        self.refresh_hint
            .map_or(MAX_REFRESH_SECS, |h| i64::try_from(h).unwrap_or(i64::MAX))
            .clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS)
    }
}

/// The outcome of one fetch, for the metrics: the bundle was put in force, the endpoint could
/// not be read, or the document was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchResult {
    /// A bundle was put in force (also one with the same roots as before).
    Ok = 0,
    /// The endpoint could not be read: transport, TLS, HTTP status, redirect, size, timeout,
    /// not JSON.
    Unavailable = 1,
    /// The document was read and refused: malformed, no usable root, a root that is not a CA,
    /// or an older `spiffe_sequence`.
    Refused = 2,
}

impl FetchResult {
    /// Every value, in index order.
    pub(crate) const ALL: [FetchResult; 3] = [Self::Ok, Self::Unavailable, Self::Refused];

    /// The `result` label value.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unavailable => "unavailable",
            Self::Refused => "refused",
        }
    }
}

/// What a source tells the metrics at a render ([`crate::metrics::Metrics::spiffe_bundles`]).
pub(crate) trait BundleStatus: Send + Sync {
    /// The age of the bundle in force in seconds (`None` without one), and whether it may be
    /// used now.
    fn status(&self) -> (Option<i64>, bool);
}

struct State {
    bundle: Option<Arc<Bundle>>,
    /// When the bundle in force is due to be fetched again.
    next_refresh: i64,
    /// When the last refetch for an unknown issuer started.
    last_forced: Option<i64>,
    /// Failed fetches in a row, and the time before which no fetch starts.
    failures: u32,
    retry_at: Option<i64>,
    fetching: bool,
    /// Fetches started and ended; a caller that joined fetch `n` is answered once `ended >= n`.
    started: u64,
    ended: u64,
}

/// A fetch made up by a test instead of an HTTP request.
#[cfg(test)]
type FakeFetch = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send>>
        + Send
        + Sync,
>;

pub(crate) struct Inner {
    /// The URL as written, and normalised (the key of a source).
    pub(crate) url: String,
    pub(crate) key: String,
    pub(crate) trust_domain: String,
    /// `tls_client_spiffe_bundle_ca_pem_path` as written, and the SHA-256 of its bytes.
    pub(crate) ca_pem_path: Option<PathBuf>,
    pub(crate) ca_pem_sha256: Option<String>,
    /// The `https_spiffe` profile's settings and endpoint trust (ADR-0034); `None` for
    /// `https_web`.
    pub(crate) endpoint: Option<crate::client_spiffe_endpoint::Endpoint>,
    pub(crate) client: crate::idp::jwks::FetchClient,
    /// `[tenancy] egress_allow`, for a source made for a tenant
    /// (`crate::idp::jwks::with_egress`): the URL is checked against it before each fetch.
    egress: Option<crate::tenancy::egress::ClientEgress>,
    clock: Arc<dyn attenuo_core::Clock>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    state: Mutex<State>,
    done: watch::Sender<u64>,
    #[cfg(test)]
    fake: Mutex<Option<FakeFetch>>,
}

impl Inner {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // Every update is a few plain stores that a panic cannot leave half done.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl BundleStatus for Inner {
    fn status(&self) -> (Option<i64>, bool) {
        let now = self.clock.now_utc().unix_timestamp();
        let st = self.lock();
        match &st.bundle {
            None => (None, false),
            Some(b) => (
                Some((now - b.fetched_at).max(0)),
                b.usable_at(now) && b.roots.in_date_count(now) > 0,
            ),
        }
    }
}

/// The bundle of one bundle endpoint, fetched and kept by the rules of the module docs.
/// Cheap to clone; clones share the bundle.
#[derive(Clone)]
pub(crate) struct BundleSource {
    pub(crate) inner: Arc<Inner>,
}

impl BundleSource {
    /// [`crate::client_spiffe_endpoint::Endpoint::set_aside_stale_state`] of this source.
    pub(crate) fn set_aside_stale_state(&self) {
        if let Some(ep) = &self.inner.endpoint {
            ep.set_aside_stale_state(&self.inner.key, &self.inner.trust_domain);
        }
    }
}

impl std::fmt::Debug for BundleSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleSource")
            .field("trust_domain", &self.inner.trust_domain)
            .finish_non_exhaustive()
    }
}

/// Why no bundle could be used, for the debug log of a refusal.
pub(crate) const NEVER_FETCHED: &str = "spiffe_bundle_unavailable";
/// The bundle in force is past [`MAX_AGE_SECS`].
pub(crate) const TOO_OLD: &str = "spiffe_bundle_expired";
/// No root of the bundle in force is within its dates.
pub(crate) const ROOTS_OUT_OF_DATE: &str = "spiffe_bundle_roots_expired";

impl BundleSource {
    /// The tenant whose egress rule this source fetches under
    /// ([`crate::idp::jwks::with_egress`]); `None` for a source of the platform's.
    pub(crate) fn bound_to(&self) -> Option<&str> {
        self.inner
            .egress
            .as_ref()
            .map(crate::tenancy::egress::ClientEgress::tenant)
    }

    /// A source for `url` (normalised `key`) of `trust_domain`, fetched with `client` (a
    /// [`crate::idp::jwks::fetch_client`] with [`FETCH_TIMEOUT`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        url: String,
        key: String,
        trust_domain: String,
        ca_pem_path: Option<PathBuf>,
        ca_pem_sha256: Option<String>,
        endpoint: Option<crate::client_spiffe_endpoint::Endpoint>,
        client: crate::idp::jwks::FetchClient,
        clock: Arc<dyn attenuo_core::Clock>,
        metrics: Option<Arc<crate::metrics::Metrics>>,
    ) -> Self {
        // A tenant's source: its URL's origin is its client's, uncounted.
        let egress = crate::idp::jwks::build_egress().map(|e| e.for_source([url.as_str()]));
        let inner = Arc::new(Inner {
            url,
            key,
            trust_domain,
            ca_pem_path,
            ca_pem_sha256,
            endpoint,
            client,
            egress,
            clock,
            metrics: metrics.clone(),
            state: Mutex::new(State {
                bundle: None,
                next_refresh: 0,
                last_forced: None,
                failures: 0,
                retry_at: None,
                fetching: false,
                started: 0,
                ended: 0,
            }),
            done: watch::channel(0).0,
            #[cfg(test)]
            fake: Mutex::new(None),
        });
        if let Some(m) = metrics {
            let status: Arc<dyn BundleStatus> = inner.clone();
            m.spiffe_bundle_source(Arc::downgrade(&status));
        }
        Self { inner }
    }

    /// Whether `self` and `other` are the same source.
    pub(crate) fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Whether a bundle is in force (fetched or inherited).
    #[cfg(test)]
    pub(crate) fn has_bundle(&self) -> bool {
        self.inner.lock().bundle.is_some()
    }

    /// Take the bundle and the fetch timers of `old`, a source of the lists before a reload
    /// with the same URL, trust domain and endpoint CA file, so that a reload does not drop a
    /// good bundle or start a fetch. The bundle keeps its fetch time: its age goes on.
    pub(crate) fn inherit(&self, old: &Self) {
        if self.is(old) {
            return;
        }
        let (bundle, next_refresh, last_forced, failures, retry_at) = {
            let o = old.inner.lock();
            (
                o.bundle.clone(),
                o.next_refresh,
                o.last_forced,
                o.failures,
                o.retry_at,
            )
        };
        let mut st = self.inner.lock();
        if st.bundle.is_none() && st.started == 0 {
            // The endpoint trust of `https_spiffe` is the bundle in force once there is one.
            if let (Some(b), Some(ep)) = (&bundle, &self.inner.endpoint) {
                ep.trust.set(
                    b.roots.clone(),
                    crate::client_spiffe_endpoint::TrustFrom::Fetched,
                );
            }
            st.bundle = bundle;
            st.next_refresh = next_refresh;
            st.last_forced = last_forced;
            st.failures = failures;
            st.retry_at = retry_at;
        }
    }

    /// The bundle to check a certificate against at `now`, fetched first when the rules of the
    /// module docs say so. `issuer_known` is asked of a bundle that may be used without a
    /// fetch: `false` (the certificate's issuer is not one of its roots) makes a refetch, at
    /// most once per [`FORCED_REFETCH_COOLDOWN_SECS`]. Waits for at most one fetch. The error
    /// is the reason for the debug log ([`NEVER_FETCHED`], [`TOO_OLD`]).
    pub(crate) async fn bundle(
        &self,
        now: i64,
        issuer_known: impl Fn(&Bundle) -> bool,
    ) -> Result<Arc<Bundle>, &'static str> {
        let inner = &self.inner;
        let mut waited = false;
        loop {
            let mut start = false;
            let mut done = {
                let mut st = inner.lock();
                let usable = st.bundle.clone().filter(|b| b.usable_at(now));
                let answer = |usable: Option<Arc<Bundle>>, st: &State| {
                    usable.ok_or(if st.bundle.is_some() {
                        TOO_OLD
                    } else {
                        NEVER_FETCHED
                    })
                };
                if waited {
                    return answer(usable, &st);
                }
                // A clock set back past a retry time far ahead is not a reason to wait.
                let may_start = !st.fetching
                    && st
                        .retry_at
                        .is_none_or(|t| now >= t || t - now > MAX_BACKOFF_SECS);
                let due = match &st.bundle {
                    None => true,
                    Some(b) => now >= st.next_refresh || now < b.fetched_at - CLOCK_SLACK_SECS,
                };
                let join = if due {
                    st.fetching || may_start
                } else {
                    match &usable {
                        Some(b) if !issuer_known(b) => {
                            // Either way round: a request that read the clock earlier than the
                            // last refetch is cooling too. A refetch is started only at least
                            // the cooldown away from the last one, so a clock set back far
                            // starts one, and then cools from that time.
                            let cooling = st.last_forced.is_some_and(|t| {
                                now.abs_diff(t) < FORCED_REFETCH_COOLDOWN_SECS.unsigned_abs()
                            });
                            if st.fetching {
                                true
                            } else if may_start && !cooling {
                                st.last_forced = Some(now);
                                tracing::info!(
                                    trust_domain = %inner.trust_domain,
                                    "TLS client certificate of an issuer the SPIFFE bundle does \
                                     not hold; fetching the bundle again"
                                );
                                true
                            } else {
                                false
                            }
                        }
                        _ => false,
                    }
                };
                if !join {
                    return answer(usable, &st);
                }
                if !st.fetching {
                    st.fetching = true;
                    st.started += 1;
                    start = true;
                }
                // Subscribed under the lock, so the end of the fetch is not missed.
                inner.done.subscribe()
            };
            if start {
                self.spawn_fetch();
            }
            waited = true;
            // The fetch has its own timeout; this one only guards against a task that never
            // ends, which the guard of `run_fetch` already rules out.
            let _ =
                tokio::time::timeout(FETCH_TIMEOUT + Duration::from_secs(1), done.changed()).await;
        }
    }

    /// Run one fetch in a task of its own. The fetch keeps the place of the request that starts
    /// it ([`crate::place`]). The write of the state file after it does not: it waits for the
    /// write before it, which can take as long as the disk does. The lock must not be held.
    fn spawn_fetch(&self) {
        let guard = FetchGuard(Some(Arc::clone(&self.inner)));
        let fetched = crate::place::along(async move {
            let inner = guard.0.clone()?;
            let outcome = fetch(&inner).await;
            guard.finish(outcome);
            Some(inner)
        });
        let started = tokio::runtime::Handle::try_current().map(|h| {
            h.spawn(async move {
                let fetched = fetched.await;
                if let Some(inner) = fetched {
                    persist(&inner).await;
                }
            })
        });
        // Without a runtime the guard was dropped with the closure: the fetch ended as failed.
        drop(started);
    }

    /// For a test: answer fetches with `fake` instead of HTTP.
    #[cfg(test)]
    pub(crate) fn set_fake(&self, fake: FakeFetch) {
        *self.inner.fake.lock().unwrap() = Some(fake);
    }
}

/// Ends a running fetch: [`finish`](Self::finish) stores its outcome; dropped without it (the
/// task panicked, was stopped, or the runtime shut down), the fetch counts as failed, so that
/// no caller waits for it forever.
struct FetchGuard(Option<Arc<Inner>>);

impl FetchGuard {
    fn finish(mut self, outcome: Result<(Parsed, Arc<Roots>), (FetchResult, String)>) {
        if let Some(inner) = self.0.take() {
            end_fetch(&inner, outcome);
        }
    }
}

impl Drop for FetchGuard {
    fn drop(&mut self) {
        if let Some(inner) = self.0.take() {
            end_fetch(
                &inner,
                Err((FetchResult::Unavailable, "the bundle fetch stopped".into())),
            );
        }
    }
}

/// Fetch and read the bundle: the document, [`parse`], and the roots as trust anchors (the
/// roots in force when they are the same, so the answers cached for them stay valid).
async fn fetch(inner: &Inner) -> Result<(Parsed, Arc<Roots>), (FetchResult, String)> {
    if let Some(egress) = &inner.egress {
        // A tenant's source: the URL is checked against `[tenancy] egress_allow` before the
        // request is made.
        let shown = crate::idp::jwks::url_for_log(&inner.url);
        let url = reqwest::Url::parse(&inner.url)
            .map_err(|_| (FetchResult::Unavailable, format!("{shown}: not a URL")))?;
        egress
            .check_target(&url)
            .map_err(|e| (FetchResult::Unavailable, format!("{shown}: {e}")))?;
    }
    #[cfg(test)]
    let fake = inner.fake.lock().unwrap().clone();
    #[cfg(test)]
    let doc = match fake {
        Some(f) => f().await,
        None => crate::idp::jwks::fetch_json(&inner.client, &inner.url, MAX_BUNDLE_BYTES).await,
    };
    #[cfg(not(test))]
    let doc = crate::idp::jwks::fetch_json(&inner.client, &inner.url, MAX_BUNDLE_BYTES).await;
    let doc = doc.map_err(|e| (FetchResult::Unavailable, e))?;
    let shown = crate::idp::jwks::url_for_log(&inner.url);
    let refused = |e: String| (FetchResult::Refused, format!("{shown}: {e}"));
    let parsed = parse(&doc).map_err(refused)?;
    let same = inner
        .lock()
        .bundle
        .as_ref()
        .map(|b| b.roots.clone())
        .filter(|r| r.sha256() == roots_sha256(&parsed.roots));
    let roots = match same {
        Some(r) => r,
        None => Arc::new(Roots::new(parsed.roots.clone()).map_err(refused)?),
    };
    // A bundle that could not be used at once does not replace the one in force.
    if roots.in_date_count(inner.clock.now_utc().unix_timestamp()) == 0 {
        return Err(refused(format!(
            "every x509-svid certificate of the bundle ({}) is outside its dates",
            roots.len()
        )));
    }
    Ok((parsed, roots))
}

fn end_fetch(inner: &Inner, outcome: Result<(Parsed, Arc<Roots>), (FetchResult, String)>) {
    let now = inner.clock.now_utc().unix_timestamp();
    let result = {
        let mut st = inner.lock();
        st.fetching = false;
        // One fetch at a time: the one ending is the last one started.
        st.ended = st.started;
        // An older copy of the bundle never replaces one that may still be used. Past the
        // maximum age the bundle in force gives no trust, so its sequence is no floor: an
        // endpoint rebuilt with a sequence that started again is accepted then.
        // Only the age counts here, not a clock set back: that keeps the floor.
        let floor = st
            .bundle
            .as_ref()
            .filter(|b| b.young_at(now))
            .and_then(|b| b.sequence.map(|s| (s, b.fetched_at)));
        let outcome = outcome.and_then(|(parsed, roots)| match (floor, parsed.sequence) {
            (Some((old, fetched_at)), new) if new.is_none_or(|n| n < old) => Err((
                FetchResult::Refused,
                format!(
                    "{}: spiffe_sequence {} is older than the {old} of the bundle in force. If \
                     the bundle endpoint was rebuilt and its sequence started again, the new \
                     bundle is accepted once the bundle in force is past its maximum age, at \
                     {} (Unix time), or after a restart",
                    crate::idp::jwks::url_for_log(&inner.url),
                    new.map_or_else(|| "(none)".to_owned(), |n| n.to_string()),
                    fetched_at + MAX_AGE_SECS
                ),
            )),
            _ => Ok((parsed, roots)),
        });
        let result = match outcome {
            Ok((parsed, roots)) => {
                let changed = st
                    .bundle
                    .as_ref()
                    .is_none_or(|b| !Arc::ptr_eq(&b.roots, &roots));
                let bundle = Bundle {
                    roots,
                    sequence: parsed.sequence,
                    refresh_hint: parsed.refresh_hint,
                    fetched_at: now,
                };
                st.next_refresh = now + bundle.refresh_secs();
                if changed {
                    tracing::info!(
                        trust_domain = %inner.trust_domain,
                        roots = bundle.roots.len(),
                        roots_in_date = bundle.roots.in_date_count(now),
                        roots_sha256 = %bundle.roots.sha256(),
                        sequence = ?bundle.sequence,
                        "SPIFFE bundle fetched; its X.509 roots are in force"
                    );
                } else {
                    tracing::debug!(trust_domain = %inner.trust_domain, "SPIFFE bundle fetched");
                }
                // https_spiffe: the next fetch is checked against this bundle (ADR-0034).
                if let Some(ep) = &inner.endpoint {
                    ep.trust.set(
                        bundle.roots.clone(),
                        crate::client_spiffe_endpoint::TrustFrom::Fetched,
                    );
                }
                st.bundle = Some(Arc::new(bundle));
                st.failures = 0;
                st.retry_at = None;
                FetchResult::Ok
            }
            Err((result, detail)) => {
                st.failures = st.failures.saturating_add(1);
                let backoff = FIRST_BACKOFF_SECS
                    .saturating_mul(1 << st.failures.saturating_sub(1).min(8))
                    .min(MAX_BACKOFF_SECS);
                st.retry_at = Some(now + backoff);
                let in_force = st.bundle.as_ref().map(|b| b.usable_at(now));
                // A TLS failure on SPIRE's default profile is the usual first mistake. The
                // hint is on every unavailable result, worded for that case, so that no
                // decision is made on the error's text.
                let hint = (result == FetchResult::Unavailable).then_some(match &inner.endpoint {
                    None => {
                        "if the cause is the bundle endpoint's TLS certificate: with the https_web \
                         profile it needs a certificate for its host from a CA of \
                         tls_client_spiffe_bundle_ca_pem_path when that is set, or from a web PKI \
                         CA when it is not; for SPIRE's https_spiffe profile set \
                         tls_client_spiffe_bundle_profile = \"https_spiffe\""
                    }
                    Some(_) => {
                        "if the cause is the bundle endpoint's TLS certificate: with the \
                         https_spiffe profile its X.509-SVID must carry \
                         tls_client_spiffe_bundle_endpoint_spiffe_id and chain to a root, within \
                         its dates, of the bundle held (the last fetch, else the state file, else \
                         the bootstrap file). If every root of that bundle was rotated away, put \
                         the trust domain's current bundle in \
                         tls_client_spiffe_bundle_bootstrap_path, remove the state file, and \
                         reload (a new bootstrap file wins over the state file in any case, and \
                         the server sets the old state file aside)"
                    }
                });
                // The detail names the URL and the cause: logged, never answered (SR-17).
                tracing::warn!(
                    trust_domain = %inner.trust_domain,
                    profile = if inner.endpoint.is_some() { "https_spiffe" } else { "https_web" },
                    endpoint_trust = inner.endpoint.as_ref().map(|e| e.trust.get().1.label()),
                    result = result.label(),
                    detail = ?detail,
                    hint,
                    failures = st.failures,
                    retry_in_seconds = backoff,
                    bundle_in_force = match in_force {
                        None => "none",
                        Some(true) => "last good",
                        Some(false) => "too old",
                    },
                    "SPIFFE bundle fetch failed"
                );
                result
            }
        };
        // Under the lock, where callers subscribe: a caller that subscribed for a later
        // fetch never takes this one's end for its own.
        inner.done.send_modify(|n| *n = n.wrapping_add(1));
        result
    };
    if let Some(m) = &inner.metrics {
        m.spiffe_bundle_fetch(result);
    }
}

/// For an `https_spiffe` source: write the bundle in force to the state file when its roots
/// or its sequence are not what the file holds, so that a restart checks the endpoint against
/// it (ADR-0034). One writer at a time per state file in the process; a source an agents
/// reload replaced writes no more; the bundle written is the one in force when the writer
/// runs, so a later fetch is never overwritten by an earlier one. A failure is logged and
/// leaves the bundle in force as it is.
pub(crate) async fn persist(inner: &Arc<Inner>) {
    let Some(ep) = &inner.endpoint else {
        return;
    };
    let _writer = ep.write_lock.lock().await;
    if ep.retired() {
        return;
    }
    let Some(bundle) = inner.lock().bundle.clone() else {
        return;
    };
    let mark = (bundle.roots.sha256().to_owned(), bundle.sequence);
    let held = ep
        .persisted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if held.as_ref() == Some(&mark) {
        return;
    }
    let doc = crate::client_spiffe_endpoint::state_document(
        &inner.key,
        &inner.trust_domain,
        &ep.id,
        &ep.bootstrap_sha256,
        bundle.fetched_at,
        &bundle.roots.ders(),
        bundle.sequence,
    );
    let place = ep.state_place.clone();
    let written = tokio::task::spawn_blocking(move || place.write(&doc)).await;
    match written {
        Ok(Ok(placed)) => {
            if let crate::tenancy::beneath::Placed::NotFlushed(e) = placed {
                tracing::warn!(
                    trust_domain = %inner.trust_domain,
                    state_path = %ep.state_path.display(),
                    error = %e,
                    "SPIFFE bundle state file is in its place, but its directory could not be \
                     flushed to disk: after a power loss the state file may be the one before, or \
                     missing"
                );
            }
            tracing::info!(
                trust_domain = %inner.trust_domain,
                roots_sha256 = %mark.0,
                sequence = ?mark.1,
                state_path = %ep.state_path.display(),
                "SPIFFE bundle written to the state file; the https_spiffe bundle endpoint is \
                 checked against it after a restart"
            );
            *ep.persisted.lock().unwrap_or_else(PoisonError::into_inner) = Some(mark);
        }
        Ok(Err(e)) => tracing::warn!(
            trust_domain = %inner.trust_domain,
            state_path = %ep.state_path.display(),
            error = %e,
            "SPIFFE bundle could not be written to the state file; the bundle stays in force, \
             but a restart checks the bundle endpoint against the older state file or the \
             bootstrap file"
        ),
        Err(e) => tracing::warn!(
            trust_domain = %inner.trust_domain,
            error = %e,
            "SPIFFE bundle state file write stopped"
        ),
    }
}

/// How a source checks its bundle endpoint's TLS certificate: the SPIFFE Federation profile
/// and its settings.
#[derive(Clone, Copy)]
pub(crate) enum Profile<'a> {
    /// `https_web` (ADR-0028): the web PKI roots, or the CAs of this file only.
    Web {
        ca_pem_path: Option<&'a std::path::Path>,
    },
    /// `https_spiffe` (ADR-0034).
    Spiffe(&'a crate::client_spiffe_endpoint::Settings<'a>),
}

/// The sources of one start or reload, by normalised URL, shared by the agents and the PEPs,
/// with what they are built with.
pub(crate) struct Sources {
    /// The sources made so far, by their URL (normalised).
    by_url: HashMap<String, BundleSource>,
    /// The state file of each of them that has one, as its endpoint's `state_key`.
    state_files: HashSet<PathBuf>,
    /// One HTTP client for the sources without an endpoint CA file, made on first need.
    shared_client: Option<crate::idp::jwks::FetchClient>,
    /// One HTTP client for the sources that name the same endpoint CA file.
    ca_clients: crate::idp::jwks::CaClients,
    bootstraps: crate::client_spiffe_endpoint::Bootstraps,
    clock: Arc<dyn attenuo_core::Clock>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    /// The `[[actor_trust]]` bundle URLs (normalised) and their trust domains: a URL that one
    /// of them reads for a trust domain is that trust domain's here too.
    actor_trust: Vec<(String, String)>,
    /// Whether making a source logs nothing ([`quietly`](Self::quietly)).
    quiet: bool,
}

impl Sources {
    pub(crate) fn new(
        clock: Arc<dyn attenuo_core::Clock>,
        metrics: Option<Arc<crate::metrics::Metrics>>,
        actor_trust: Vec<(String, String)>,
    ) -> Self {
        Self {
            by_url: HashMap::new(),
            state_files: HashSet::new(),
            shared_client: None,
            ca_clients: crate::idp::jwks::CaClients::only(FETCH_TIMEOUT),
            bootstraps: crate::client_spiffe_endpoint::Bootstraps::default(),
            clock,
            metrics,
            actor_trust,
            quiet: false,
        }
    }

    /// These sources, which log nothing as they are made when `quiet`.
    pub(crate) fn quietly(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    /// The source of `url` for `trust_domain`, whose endpoint is checked by `profile`: the
    /// one already made for the URL, or a new one. One URL serves one trust domain, with one
    /// profile and the same settings of it; two URLs never share a state file; anything else
    /// is refused with a message (without the entry's name, which the caller adds).
    pub(crate) fn source(
        &mut self,
        url: &str,
        trust_domain: &str,
        profile: Profile<'_>,
    ) -> Result<BundleSource, String> {
        let key = crate::clientauth::normalised_url(url);
        if let Some((_, td)) = self
            .actor_trust
            .iter()
            .find(|(u, td)| *u == key && td != trust_domain)
        {
            return Err(format!(
                "tls_client_spiffe_bundle_url is the spiffe_bundle_url of the [[actor_trust]] \
                 entry of trust domain {td:?}, but tls_client_auth_san_uri is in trust domain \
                 {trust_domain:?}: a bundle endpoint serves the bundle of one trust domain"
            ));
        }
        if let Some(s) = self.by_url.get(&key) {
            if s.inner.trust_domain != trust_domain {
                return Err(format!(
                    "tls_client_spiffe_bundle_url is also the bundle URL of an entry whose \
                     tls_client_auth_san_uri is in trust domain {:?}, not {trust_domain:?}: a \
                     bundle endpoint serves the bundle of one trust domain",
                    s.inner.trust_domain
                ));
            }
            let same = match (profile, &s.inner.endpoint) {
                (Profile::Web { ca_pem_path }, None) => {
                    if s.inner.ca_pem_path.as_deref() != ca_pem_path {
                        return Err(
                            "tls_client_spiffe_bundle_url is also the bundle URL of an entry \
                             with another tls_client_spiffe_bundle_ca_pem_path; entries that \
                             share a bundle URL must name the same file, or none"
                                .into(),
                        );
                    }
                    true
                }
                (Profile::Spiffe(set), Some(ep)) => {
                    set.id == ep.id
                        && set.bootstrap_path == ep.bootstrap_path
                        && set.state_path == ep.state_path
                }
                _ => false,
            };
            if !same {
                return Err(
                    "tls_client_spiffe_bundle_url is also the bundle URL of an entry with \
                     another tls_client_spiffe_bundle_profile, \
                     tls_client_spiffe_bundle_endpoint_spiffe_id, \
                     tls_client_spiffe_bundle_bootstrap_path or \
                     tls_client_spiffe_bundle_state_path; entries that share a bundle URL must \
                     write the same ones"
                        .into(),
                );
            }
            return Ok(s.clone());
        }
        crate::idp::jwks::check_fetch_url(url).map_err(|e| {
            format!(
                "tls_client_spiffe_bundle_url {:?}: {e}",
                crate::idp::jwks::url_for_log(url)
            )
        })?;
        let built = |e: reqwest::Error| {
            format!(
                "the HTTP client cannot be built ({})",
                crate::idp::jwks::error_chain(&e)
            )
        };
        let (client, ca_pem_path, ca_pem_sha256, endpoint) = match profile {
            Profile::Web { ca_pem_path: None } => {
                let shared = match &mut self.shared_client {
                    Some(c) => c,
                    None => self.shared_client.insert(web_pki_client().map_err(built)?),
                };
                (shared.clone(), None, None, None)
            }
            Profile::Web {
                ca_pem_path: Some(path),
            } => {
                let fail = |e: String| {
                    format!(
                        "tls_client_spiffe_bundle_ca_pem_path {:?}: {e}",
                        path.display().to_string()
                    )
                };
                let (client, sha256) = self.ca_clients.client(path).map_err(fail)?;
                (client, Some(path.to_path_buf()), Some(sha256), None)
            }
            Profile::Spiffe(set) => {
                // No TLS is no profile: a plain http:// URL, even on loopback, is refused.
                if !url
                    .get(..8)
                    .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                {
                    return Err(format!(
                        "tls_client_spiffe_bundle_url {url:?}: must be https:// with \
                         tls_client_spiffe_bundle_profile = \"https_spiffe\" (the endpoint's \
                         X.509-SVID is checked in the TLS handshake)"
                    ));
                }
                // Compared with their directories made canonical: two spellings of one file
                // are one file.
                let canonical = crate::client_spiffe_endpoint::canonical;
                let state_key = canonical(set.state_path);
                if state_key == canonical(set.bootstrap_path) {
                    return Err("tls_client_spiffe_bundle_state_path must not be \
                         tls_client_spiffe_bundle_bootstrap_path: the server writes the state \
                         file, and the bootstrap file is the operator's"
                        .into());
                }
                if self.state_files.contains(&state_key) {
                    return Err(
                        "tls_client_spiffe_bundle_state_path is also the state file of another \
                         bundle URL; each bundle URL needs a state file of its own"
                            .into(),
                    );
                }
                crate::client_spiffe_endpoint::check_state_dir(set.state_path).map_err(|e| {
                    format!(
                        "tls_client_spiffe_bundle_state_path {:?}: {e}",
                        set.state_path.display().to_string()
                    )
                })?;
                let ep = crate::client_spiffe_endpoint::Endpoint::load(
                    set,
                    &mut self.bootstraps,
                    &key,
                    trust_domain,
                    self.clock.now_utc().unix_timestamp(),
                    self.quiet,
                )?;
                let client = crate::client_spiffe_endpoint::client(
                    set.id,
                    ep.trust.clone(),
                    self.clock.clone(),
                )?;
                self.state_files.insert(state_key);
                (client, None, None, Some(ep))
            }
        };
        let s = BundleSource::new(
            url.to_owned(),
            key.clone(),
            trust_domain.to_owned(),
            ca_pem_path,
            ca_pem_sha256,
            endpoint,
            client,
            self.clock.clone(),
            self.metrics.clone(),
        );
        self.by_url.insert(key, s.clone());
        Ok(s)
    }
}

/// The HTTP client of a bundle endpoint without `tls_client_spiffe_bundle_ca_pem_path`: the
/// built-in web PKI roots. With the file, [`crate::idp::jwks::fetch_client_only`].
fn web_pki_client() -> reqwest::Result<crate::idp::jwks::FetchClient> {
    crate::idp::jwks::fetch_client(FETCH_TIMEOUT, &[])
}

/// The live sources the metrics read, held weakly: the sources of lists no longer in force
/// drop out by themselves.
#[derive(Default)]
pub(crate) struct StatusList(Mutex<Vec<Weak<dyn BundleStatus>>>);

/// Whether a list that holds `len` weak handles now, one more than before, is to be walked for
/// those whose value is gone: at each power of two from 64 on. So a list of N is walked about
/// log N times while it fills, not N times, and holds at most twice what was alive, or 64.
pub(crate) fn walk_at(len: usize) -> bool {
    len >= 64 && len.is_power_of_two()
}

impl StatusList {
    pub(crate) fn push(&self, s: Weak<dyn BundleStatus>) {
        let mut l = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        l.push(s);
        if walk_at(l.len()) {
            l.retain(|w| w.strong_count() > 0);
        }
    }

    /// The largest age of a bundle in force (0 without one) and how many sources may not be
    /// used now.
    pub(crate) fn read(&self) -> (i64, u64) {
        let live: Vec<Arc<dyn BundleStatus>> = {
            let mut l = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            l.retain(|w| w.strong_count() > 0);
            l.iter().filter_map(Weak::upgrade).collect()
        };
        let mut oldest = 0;
        let mut unusable = 0;
        for s in live {
            let (age, usable) = s.status();
            oldest = oldest.max(age.unwrap_or(0));
            unusable += u64::from(!usable);
        }
        (oldest, unusable)
    }
}

impl std::fmt::Debug for StatusList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusList").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The list of the sources lets go of those that are gone while it grows, and not at each
    /// one that is added: of many that come and go it holds fewer than 64, of many that stay all.
    #[test]
    fn the_list_of_the_sources_drops_those_that_are_gone() {
        struct Usable;
        impl BundleStatus for Usable {
            fn status(&self) -> (Option<i64>, bool) {
                (Some(7), true)
            }
        }
        let list = StatusList::default();
        let len = || list.0.lock().unwrap().len();
        for _ in 0..1_000 {
            let source: Arc<dyn BundleStatus> = Arc::new(Usable);
            list.push(Arc::downgrade(&source));
            assert!(len() < 64, "{}", len());
        }
        let stay: Vec<Arc<dyn BundleStatus>> = (0..1_000).map(|_| Arc::new(Usable) as _).collect();
        for source in &stay {
            list.push(Arc::downgrade(source));
        }
        assert!((1_000..1_064).contains(&len()), "{}", len());
        assert_eq!(list.read(), (7, 0));
        assert_eq!(len(), 1_000);
    }

    /// A fixed time for [`Roots`]: the certificates the tests make are valid at it.
    const NOW: i64 = 1_900_000_000;

    fn ca(name: &str) -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.self_signed(&key).unwrap()
    }

    fn leaf() -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["leaf".to_string()]).unwrap();
        p.is_ca = rcgen::IsCa::ExplicitNoCa;
        p.self_signed(&key).unwrap()
    }

    fn x509(cert: &rcgen::Certificate) -> Value {
        json!({"use": "x509-svid", "kty": "EC", "crv": "P-256",
               "x5c": [STANDARD.encode(cert.der())]})
    }

    #[test]
    fn a_bundle_gives_its_x509_roots() {
        let (a, b) = (ca("a"), ca("b"));
        let doc = json!({
            "keys": [
                x509(&a),
                {"use": "jwt-svid", "kty": "OKP", "crv": "Ed25519", "kid": "k",
                 "x": URL_SAFE_NO_PAD.encode([0u8; 32])},
                {"kty": "EC", "crv": "P-256"},
                {"use": "something-new", "x5c": "not even an array"},
                x509(&b),
                x509(&a),
            ],
            "spiffe_sequence": 7,
            "spiffe_refresh_hint": 60,
        });
        let p = parse(&doc).unwrap();
        assert_eq!(p.roots.len(), 2, "a root listed twice counts once");
        assert_eq!(p.roots[0].as_ref(), a.der().as_ref());
        assert_eq!(p.roots[1].as_ref(), b.der().as_ref());
        assert_eq!((p.sequence, p.refresh_hint), (Some(7), Some(60)));
        let p = parse(&json!({"keys": [x509(&a)]})).unwrap();
        assert_eq!((p.sequence, p.refresh_hint), (None, None));
        // The order of the keys does not change the roots' digest.
        let ab = roots_sha256(&[a.der().clone(), b.der().clone()]);
        assert_eq!(ab, roots_sha256(&[b.der().clone(), a.der().clone()]));
        assert_ne!(ab, roots_sha256(&[a.der().clone()]));
    }

    #[test]
    fn a_bundle_that_breaks_a_rule_is_refused_whole() {
        let (a, b) = (ca("a"), ca("b"));
        let two = json!({"use": "x509-svid", "x5c": [STANDARD.encode(a.der()), STANDARD.encode(b.der())]});
        let url_safe = json!({"use": "x509-svid", "x5c": [URL_SAFE_NO_PAD.encode(a.der())]});
        let many: Vec<Value> = (0..=MAX_BUNDLE_KEYS)
            .map(|_| json!({"use": "jwt-svid"}))
            .collect();
        let roots: Vec<Value> = (0..=MAX_BUNDLE_ROOTS)
            .map(|i| x509(&ca(&format!("r{i}"))))
            .collect();
        for (doc, what) in [
            (json!([]), "not an object"),
            (json!({}), "no keys"),
            (json!({"keys": {}}), "keys not an array"),
            (json!({"keys": []}), "no key at all"),
            (
                json!({"keys": [{"use": "jwt-svid", "kid": "k"}]}),
                "jwt-svid keys only",
            ),
            (json!({"keys": ["x"]}), "a key that is not an object"),
            (
                json!({"keys": [x509(&a), {"use": "x509-svid"}]}),
                "x509-svid without x5c",
            ),
            (
                json!({"keys": [{"use": "x509-svid", "x5c": []}]}),
                "empty x5c",
            ),
            (json!({"keys": [two]}), "two certificates in one x5c"),
            (json!({"keys": [url_safe]}), "base64url"),
            (
                json!({"keys": [{"use": "x509-svid", "x5c": ["AAAA"]}]}),
                "not a certificate",
            ),
            (json!({"keys": [x509(&leaf())]}), "a root that is not a CA"),
            (
                json!({"keys": [x509(&a), x509(&leaf())]}),
                "one root that is not a CA",
            ),
            (json!({"keys": many}), "too many keys"),
            (json!({"keys": roots}), "too many roots"),
            (
                json!({"keys": [x509(&a)], "spiffe_sequence": -1}),
                "negative sequence",
            ),
            (
                json!({"keys": [x509(&a)], "spiffe_sequence": "1"}),
                "sequence as text",
            ),
            (
                json!({"keys": [x509(&a)], "spiffe_refresh_hint": 1.5}),
                "fractional hint",
            ),
        ] {
            let e = parse(&doc).expect_err(what);
            assert!(
                !e.contains("MII"),
                "{what}: the message quotes the input: {e}"
            );
        }
    }

    fn source(clock: Arc<dyn attenuo_core::Clock>) -> BundleSource {
        BundleSource::new(
            "https://spire.test/".into(),
            "https://spire.test/".into(),
            "example.org".into(),
            None,
            None,
            None,
            web_pki_client().unwrap(),
            clock,
            None,
        )
    }

    /// A fake endpoint answering with `doc`, which the test can change, counting fetches.
    fn serve(s: &BundleSource) -> (Arc<Mutex<Result<Value, String>>>, Arc<AtomicUsize>) {
        let doc: Arc<Mutex<Result<Value, String>>> = Arc::new(Mutex::new(Err("down".to_string())));
        let calls = Arc::new(AtomicUsize::new(0));
        let (d, c) = (doc.clone(), calls.clone());
        s.set_fake(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            let d = d.lock().unwrap().clone();
            Box::pin(async move { d })
        }));
        (doc, calls)
    }

    fn now(clock: &attenuo_core::ManualClock) -> i64 {
        use attenuo_core::Clock as _;
        clock.now_utc().unix_timestamp()
    }

    fn sha(r: &Result<Arc<Bundle>, &'static str>) -> Option<String> {
        r.as_ref().ok().map(|b| b.roots.sha256().to_owned())
    }

    #[tokio::test]
    async fn the_bundle_is_fetched_kept_and_dropped_by_the_rules() {
        let clock = SetClock::frozen();
        let s = source(clock.clone());
        let (doc, calls) = serve(&s);
        let (a, b) = (ca("a"), ca("b"));
        let sha_a = roots_sha256(&[a.der().clone()]);
        let sha_b = roots_sha256(&[b.der().clone()]);
        let yes = |_: &Bundle| true;
        // Down before the first fetch: no one is authenticated; then the backoff holds
        // further fetches back.
        assert_eq!(s.bundle(clock.t(), yes).await.err(), Some(NEVER_FETCHED));
        assert_eq!(s.bundle(clock.t(), yes).await.err(), Some(NEVER_FETCHED));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(5));
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 1}));
        let got = s.bundle(clock.t(), yes).await;
        assert_eq!(sha(&got), Some(sha_a.clone()));
        let first = got.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Within the refresh time: no fetch.
        clock.advance(Duration::from_secs(299));
        assert!(Arc::ptr_eq(
            &s.bundle(clock.t(), yes).await.unwrap(),
            &first
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // The same roots again: the roots in force are kept, so cached answers stay valid.
        clock.advance(Duration::from_secs(1));
        let again = s.bundle(clock.t(), yes).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(Arc::ptr_eq(&again.roots, &first.roots));
        // A rotation: the new roots are in force at the next refresh.
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&b)], "spiffe_sequence": 2}));
        clock.advance(Duration::from_secs(300));
        assert_eq!(sha(&s.bundle(clock.t(), yes).await), Some(sha_b.clone()));
        // Endpoint down after a good fetch: the last good bundle is used, without waiting
        // during the backoff, until the maximum age; then no one is authenticated.
        *doc.lock().unwrap() = Err("down".into());
        let fetched = clock.t();
        for _ in 0..12 {
            clock.advance(Duration::from_secs(300));
            let got = s.bundle(clock.t(), yes).await;
            if clock.t() < fetched + MAX_AGE_SECS {
                assert_eq!(sha(&got), Some(sha_b.clone()));
            } else {
                assert_eq!(got.err(), Some(TOO_OLD));
            }
        }
        // A refused document keeps the last good bundle: tested with an older sequence and a
        // non-CA root after a good fetch.
        clock.advance(Duration::from_secs(60));
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 3}));
        assert_eq!(sha(&s.bundle(clock.t(), yes).await), Some(sha_a.clone()));
        for refused in [
            json!({"keys": [x509(&b)], "spiffe_sequence": 2}),
            json!({"keys": [x509(&b)]}),
            json!({"keys": [x509(&leaf())], "spiffe_sequence": 9}),
            json!({"keys": []}),
        ] {
            *doc.lock().unwrap() = Ok(refused);
            clock.advance(Duration::from_secs(300));
            assert_eq!(sha(&s.bundle(clock.t(), yes).await), Some(sha_a.clone()));
        }
    }

    #[tokio::test]
    async fn an_unknown_issuer_refetches_at_most_once_per_cooldown() {
        let clock = SetClock::frozen();
        let s = source(clock.clone());
        let (doc, calls) = serve(&s);
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&ca("a"))], "spiffe_refresh_hint": 1}));
        let no = |_: &Bundle| false;
        s.bundle(clock.t(), |_| true).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The hint is raised to the minimum refresh time.
        clock.advance(Duration::from_secs(29));
        s.bundle(clock.t(), |_| true).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(1));
        s.bundle(clock.t(), |_| true).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A certificate of an unknown issuer: one refetch per cooldown, however many requests.
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&ca("a"))]}));
        clock.advance(Duration::from_secs(30));
        s.bundle(clock.t(), |_| true).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        for _ in 0..100 {
            s.bundle(clock.t(), no).await.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4, "one refetch per cooldown");
        clock.advance(Duration::from_secs(FORCED_REFETCH_COOLDOWN_SECS as u64 - 1));
        for _ in 0..100 {
            s.bundle(clock.t(), no).await.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        clock.advance(Duration::from_secs(1));
        for _ in 0..100 {
            s.bundle(clock.t(), no).await.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    /// A fetch keeps the place of the request that started it until it ends, also when that
    /// request is gone.
    #[tokio::test(start_paused = true)]
    async fn a_bundle_fetch_keeps_the_place_of_the_request_that_started_it() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        s.set_fake(Arc::new(|| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Err("down".to_owned())
            })
        }));
        let place = Arc::new(());
        let request = crate::place::holding(Arc::clone(&place), s.bundle(now(&clock), |_| true));
        assert!(tokio::time::timeout(Duration::from_secs(1), request)
            .await
            .is_err());
        assert_eq!(Arc::strong_count(&place), 2);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(Arc::strong_count(&place), 1);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_fetch_and_a_hint_is_bounded() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let a = ca("a");
        let doc = json!({"keys": [x509(&a)], "spiffe_refresh_hint": 1_000_000});
        s.set_fake(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            let d = doc.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(d)
            })
        }));
        let t = now(&clock);
        let all = futures_util::future::join_all((0..50).map(|_| s.bundle(t, |_| true))).await;
        assert!(all.iter().all(Result::is_ok));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // A hint above the maximum refresh time is lowered to it.
        clock.advance(Duration::from_secs(MAX_REFRESH_SECS as u64));
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_reload_keeps_the_bundle_and_its_age() {
        let clock = attenuo_core::ManualClock::new();
        let old = source(clock.clone());
        let (doc, _) = serve(&old);
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&ca("a"))]}));
        let b = old.bundle(now(&clock), |_| true).await.unwrap();
        let new = source(clock.clone());
        let (_, calls) = serve(&new);
        new.inherit(&old);
        let got = new.bundle(now(&clock), |_| true).await.unwrap();
        assert!(Arc::ptr_eq(&got, &b));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // Its age goes on: past the maximum age it is refused.
        clock.advance(Duration::from_secs(MAX_AGE_SECS as u64));
        assert_eq!(new.bundle(now(&clock), |_| true).await.err(), Some(TOO_OLD));
    }

    #[tokio::test]
    async fn a_lower_sequence_is_refused_until_the_bundle_in_force_is_too_old() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        let (doc, calls) = serve(&s);
        let (a, b) = (ca("a"), ca("b"));
        let sha_a = roots_sha256(&[a.der().clone()]);
        let sha_b = roots_sha256(&[b.der().clone()]);
        let yes = |_: &Bundle| true;
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 100}));
        assert_eq!(sha(&s.bundle(now(&clock), yes).await), Some(sha_a.clone()));
        // The endpoint is rebuilt: its sequence starts again. While the bundle in force may be
        // used, the lower sequence is refused (an old copy cannot bring back a root).
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&b)], "spiffe_sequence": 1}));
        let fetched = now(&clock);
        while now(&clock) + 300 < fetched + MAX_AGE_SECS {
            clock.advance(Duration::from_secs(300));
            assert_eq!(sha(&s.bundle(now(&clock), yes).await), Some(sha_a.clone()));
        }
        // A reload in between carries the bundle, and the same rule.
        let new = source(clock.clone());
        let (new_doc, _) = serve(&new);
        *new_doc.lock().unwrap() = Ok(json!({"keys": [x509(&b)], "spiffe_sequence": 1}));
        new.inherit(&s);
        clock.advance(Duration::from_secs(61));
        assert_eq!(
            sha(&new.bundle(now(&clock), yes).await),
            Some(sha_a.clone())
        );
        // Past the maximum age the old bundle gives no trust, and its sequence no floor.
        clock.advance(Duration::from_secs(
            u64::try_from(fetched + MAX_AGE_SECS - now(&clock)).unwrap_or(0) + 61,
        ));
        assert_eq!(
            sha(&new.bundle(now(&clock), yes).await),
            Some(sha_b.clone())
        );
        assert_eq!(sha(&s.bundle(now(&clock), yes).await), Some(sha_b.clone()));
        assert!(calls.load(Ordering::SeqCst) > 2);
        // And from then on the new sequence is the floor.
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 0}));
        clock.advance(Duration::from_secs(300));
        assert_eq!(sha(&s.bundle(now(&clock), yes).await), Some(sha_b));
    }

    /// A CA with `name` and a fresh key, and a client certificate it issues (with an authority
    /// key identifier when `aki`).
    fn ca_and_leaf(name: &str, aki: bool) -> (rcgen::Certificate, ClientCertificate) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        let root = p.clone().self_signed(&key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        lp.use_authority_key_identifier_extension = aki;
        let issuer = rcgen::Issuer::from_params(&p, &key);
        let leaf = lp.signed_by(&leaf_key, &issuer).unwrap();
        (root, ClientCertificate::new(leaf.der().clone()))
    }

    #[test]
    fn a_new_root_with_an_old_subject_is_an_unknown_issuer() {
        let (old, old_leaf) = ca_and_leaf("example.org SPIRE root", true);
        let (_, new_leaf) = ca_and_leaf("example.org SPIRE root", true);
        let (_, new_leaf_no_aki) = ca_and_leaf("example.org SPIRE root", false);
        let (_, other_leaf) = ca_and_leaf("another root", true);
        assert!(subject_key_id(old.der()).is_some());
        assert!(authority_key_id(old_leaf.der().as_ref()).is_some());
        let roots = Roots::new(vec![old.der().clone()]).unwrap();
        assert!(roots.knows_issuer(&old_leaf, NOW));
        assert!(
            !roots.knows_issuer(&new_leaf, NOW),
            "same name, another key id"
        );
        assert!(!roots.knows_issuer(&other_leaf, NOW));
        // Without an authority key identifier only the name can be compared.
        assert!(roots.knows_issuer(&new_leaf_no_aki, NOW));
    }

    /// A CA certificate valid from `from` to `to` (Unix seconds).
    fn dated(name: &str, from: i64, to: i64) -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.not_before = time::OffsetDateTime::from_unix_timestamp(from).unwrap();
        p.not_after = time::OffsetDateTime::from_unix_timestamp(to).unwrap();
        p.self_signed(&key).unwrap()
    }

    #[test]
    fn roots_are_trust_anchors_only_within_their_dates() {
        let expired = dated("expired", NOW - 200, NOW - 100);
        let future = dated("future", NOW + 100, NOW + 200);
        let good = ca("good");
        // Parse keeps every root; the dates are checked at each use.
        let p = parse(&json!({"keys": [x509(&expired), x509(&good), x509(&future)]})).unwrap();
        assert_eq!(p.roots.len(), 3);
        let roots = Roots::new(p.roots).unwrap();
        assert_eq!(roots.len(), 3);
        let at_now = roots.in_date(NOW).unwrap();
        assert_eq!(at_now.len(), 1);
        assert_eq!(at_now.sha256(), roots_sha256(&[good.der().clone()]));
        assert_eq!(roots.in_date_count(NOW), 1);
        // The same set: the same anchors, so the answers cached for them still hold.
        assert!(Arc::ptr_eq(&at_now, &roots.in_date(NOW + 99).unwrap()));
        // Another set: new anchors, which no cached answer names.
        let later = roots.in_date(NOW + 100).unwrap();
        assert_eq!(later.len(), 2);
        assert!(!Arc::ptr_eq(&at_now, &later));
        // Out of their dates, no root is trusted; the edges are inside.
        let none = Roots::new(vec![expired.der().clone(), future.der().clone()]).unwrap();
        assert!(none.in_date(NOW).is_none());
        assert_eq!(none.in_date_count(NOW), 0);
        let edge = Roots::new(vec![dated("edge", NOW, NOW).der().clone()]).unwrap();
        assert!(edge.in_date(NOW).is_some());
        assert!(edge.in_date(NOW - 1).is_none());
        assert!(edge.in_date(NOW + 1).is_none());
        // An expired root is no known issuer: a refetch may bring its successor.
        let (old, old_leaf) = ca_and_leaf("example.org SPIRE root", true);
        let roots = Roots::new(vec![old.der().clone()]).unwrap();
        assert!(roots.knows_issuer(&old_leaf, NOW));
        assert!(!roots.knows_issuer(&old_leaf, i64::from(i32::MAX) * 1000));
        // The root bound counts every distinct certificate, in its dates or not.
        let mut keys: Vec<Value> = (1..MAX_BUNDLE_ROOTS)
            .map(|i| x509(&ca(&format!("r{i}"))))
            .collect();
        keys.push(x509(&expired));
        assert!(parse(&json!({ "keys": keys.clone() })).is_ok());
        keys.push(x509(&future));
        let e = parse(&json!({ "keys": keys })).unwrap_err();
        assert!(e.contains("more than"), "{e}");
    }

    #[tokio::test]
    async fn a_bundle_with_no_root_in_its_dates_is_refused() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        let (doc, _) = serve(&s);
        let t = now(&clock);
        let (a, gone) = (ca("a"), dated("gone", t - 200, t - 100));
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&gone)], "spiffe_sequence": 1}));
        assert_eq!(s.bundle(t, |_| true).await.err(), Some(NEVER_FETCHED));
        assert_eq!(s.inner.lock().failures, 1);
        // After a good one, it does not replace the bundle in force.
        clock.advance(Duration::from_secs(5));
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 2}));
        let sha_a = roots_sha256(&[a.der().clone()]);
        assert_eq!(
            sha(&s.bundle(now(&clock), |_| true).await),
            Some(sha_a.clone())
        );
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&gone)], "spiffe_sequence": 3}));
        clock.advance(Duration::from_secs(300));
        assert_eq!(sha(&s.bundle(now(&clock), |_| true).await), Some(sha_a));
        assert_eq!(s.inner.lock().failures, 1);
    }

    /// A clock that a test sets, backwards too. Its wall time moves only when the test moves
    /// it, so a test that compares seconds read from it with seconds the code under test read
    /// meanwhile never sees a real second tick between them.
    #[derive(Debug)]
    struct SetClock(Mutex<i64>);

    impl SetClock {
        /// A clock frozen at [`NOW`].
        fn frozen() -> Arc<Self> {
            Arc::new(Self(Mutex::new(NOW)))
        }

        /// The time now, in Unix seconds.
        fn t(&self) -> i64 {
            *self.0.lock().unwrap()
        }

        /// Move the clock forward by `by`, whole seconds.
        fn advance(&self, by: Duration) {
            *self.0.lock().unwrap() += i64::try_from(by.as_secs()).unwrap();
        }
    }

    impl attenuo_core::Clock for SetClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::OffsetDateTime::from_unix_timestamp(*self.0.lock().unwrap()).unwrap()
        }

        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
    }

    #[tokio::test]
    async fn a_clock_set_back_keeps_the_sequence_floor() {
        let clock = Arc::new(SetClock(Mutex::new(NOW)));
        let s = BundleSource::new(
            "https://spire.test/".into(),
            "https://spire.test/".into(),
            "example.org".into(),
            None,
            None,
            None,
            web_pki_client().unwrap(),
            clock.clone(),
            None,
        );
        let (doc, calls) = serve(&s);
        let (a, b) = (ca("a"), ca("b"));
        let sha_a = roots_sha256(&[a.der().clone()]);
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&a)], "spiffe_sequence": 100}));
        assert_eq!(sha(&s.bundle(NOW, |_| true).await), Some(sha_a.clone()));
        // The clock is set back a minute, past the slack: the bundle in force may not be used
        // then, but an older copy of the bundle still does not replace it.
        *clock.0.lock().unwrap() = NOW - 60;
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&b)], "spiffe_sequence": 1}));
        assert_eq!(s.bundle(NOW - 60, |_| true).await.err(), Some(TOO_OLD));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let st = s.inner.lock();
        let held = st.bundle.as_ref().unwrap();
        assert_eq!(
            (held.roots.sha256(), held.sequence),
            (sha_a.as_str(), Some(100))
        );
    }

    #[tokio::test]
    async fn a_request_that_read_the_clock_earlier_is_within_the_cooldown() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        let (doc, calls) = serve(&s);
        *doc.lock().unwrap() = Ok(json!({"keys": [x509(&ca("a"))]}));
        let t = now(&clock);
        s.bundle(t, |_| true).await.unwrap();
        s.bundle(t, |_| false).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(s.inner.lock().last_forced, Some(t));
        // Requests that read the clock a few seconds before the last refetch (within the
        // slack, so the bundle may be used at their time): no refetch, and the time of the
        // last refetch does not move back.
        for back in 1..=8 {
            s.bundle(t - back, |_| false).await.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(s.inner.lock().last_forced, Some(t));
    }

    /// A one-shot HTTP/1.1 server on 127.0.0.1 that answers every request with `answer`,
    /// over TLS with `tls` (a certificate chain and key) or plain; and its port and hit count.
    async fn raw_server(
        answer: Vec<u8>,
        tls: Option<(
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
    ) -> (u16, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let acceptor = tls.map(|(chain, key)| {
            // Post-quantum only: whoever connects here has to offer it (ADR-0048).
            let provider = attenuo_tls::provider(attenuo_tls::KeyExchange::RequirePostQuantum);
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (answer, acceptor, h) = (answer.clone(), acceptor.clone(), h.clone());
                tokio::spawn(async move {
                    async fn reply<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
                        mut s: S,
                        answer: &[u8],
                        h: &AtomicUsize,
                    ) {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        h.fetch_add(1, Ordering::SeqCst);
                        let _ = s.write_all(answer).await;
                        let _ = s.shutdown().await;
                    }
                    match acceptor {
                        Some(a) => {
                            if let Ok(tls) = a.accept(tcp).await {
                                reply(tls, &answer, &h).await;
                            }
                        }
                        None => reply(tcp, &answer, &h).await,
                    }
                });
            }
        });
        (port, hits)
    }

    /// An HTTP/1.1 200 answer with `body` in chunks of `chunk` bytes and no Content-Length.
    fn chunked(body: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
            transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            .to_vec();
        for c in body.chunks(chunk) {
            out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            out.extend_from_slice(c);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    #[tokio::test]
    async fn a_chunked_answer_over_the_limit_is_refused_as_it_arrives() {
        let big = json!({"keys": [], "pad": "x".repeat(MAX_BUNDLE_BYTES)}).to_string();
        let (port, _) = raw_server(chunked(big.as_bytes(), 16 * 1024), None).await;
        let url = format!("http://127.0.0.1:{port}/");
        let client = web_pki_client().unwrap();
        // The shared fetch of the key URLs.
        let e = crate::idp::jwks::fetch_json(&client, &url, MAX_BUNDLE_BYTES)
            .await
            .unwrap_err();
        assert!(e.contains("document too large"), "{e}");
        // A chunked answer under the limit is read whole.
        let small = json!({"keys": [x509(&ca("a"))], "spiffe_sequence": 1}).to_string();
        let (small_port, _) = raw_server(chunked(small.as_bytes(), 100), None).await;
        let small_url = format!("http://127.0.0.1:{small_port}/");
        assert!(
            crate::idp::jwks::fetch_json(&client, &small_url, MAX_BUNDLE_BYTES)
                .await
                .is_ok()
        );
        // Through the bundle source: the fetch fails, and no bundle is in force.
        let clock = attenuo_core::ManualClock::new();
        let at = |u: &str| {
            BundleSource::new(
                u.into(),
                u.into(),
                "example.org".into(),
                None,
                None,
                None,
                client.clone(),
                clock.clone(),
                None,
            )
        };
        let s = at(&url);
        assert_eq!(
            s.bundle(now(&clock), |_| true).await.err(),
            Some(NEVER_FETCHED)
        );
        assert_eq!(s.inner.lock().failures, 1);
        let s = at(&small_url);
        assert!(s.bundle(now(&clock), |_| true).await.is_ok());
    }

    #[tokio::test]
    async fn the_endpoint_ca_file_is_the_only_trust_for_the_bundle_endpoint() {
        // `web` stands in for a public CA of the built-in roots (a real one cannot sign a
        // certificate for a test): it is added where the built-in roots are, in the builder
        // every key-fetch client starts from ([`crate::idp::jwks::STAND_IN_WEB_ROOTS`]).
        // `own` is the operator's CA, in a `tls_client_spiffe_bundle_ca_pem_path` file.
        let make_ca = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            p.distinguished_name.push(rcgen::DnType::CommonName, name);
            let cert = p.clone().self_signed(&key).unwrap();
            (p, key, cert)
        };
        let serve_from = |p: &rcgen::CertificateParams, k: &rcgen::KeyPair| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            lp.subject_alt_names = vec![rcgen::SanType::IpAddress([127, 0, 0, 1].into())];
            let leaf = lp
                .signed_by(&key, &rcgen::Issuer::from_params(p, k))
                .unwrap();
            (
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
        };
        let (web_p, web_k, web) = make_ca("stand-in web PKI CA");
        let (own_p, own_k, own) = make_ca("operator CA");
        let body = json!({"keys": [x509(&ca("a"))]}).to_string();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let (web_port, _) = raw_server(answer.clone(), Some(serve_from(&web_p, &web_k))).await;
        let (own_port, _) = raw_server(answer, Some(serve_from(&own_p, &own_k))).await;
        let dir = tempfile::tempdir().unwrap();
        let own_file = dir.path().join("endpoint-ca.pem");
        std::fs::write(&own_file, own.pem()).unwrap();
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| {
            *r.borrow_mut() = vec![reqwest::Certificate::from_der(web.der()).unwrap()];
        });
        // The clients of the sources, as a start makes them.
        let mut sources = Sources::new(attenuo_core::ManualClock::new(), None, Vec::new());
        let mut client = |port: u16, file: Option<&std::path::Path>| {
            let url = format!("https://127.0.0.1:{port}/{}", file.is_some());
            let s = sources
                .source(&url, "example.org", Profile::Web { ca_pem_path: file })
                .unwrap();
            (s.inner.client.clone(), s.inner.url.clone())
        };
        let get = |(client, url): (crate::idp::jwks::FetchClient, String)| async move {
            crate::idp::jwks::fetch_json(&client, &url, 1 << 20).await
        };
        let web_no_file = client(web_port, None);
        let own_no_file = client(own_port, None);
        let own_with_file = client(own_port, Some(&own_file));
        let web_with_file = client(web_port, Some(&own_file));
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| r.borrow_mut().clear());
        // Without a file: the (stand-in) web PKI vouches for the endpoint, the operator's CA
        // does not.
        assert!(get(web_no_file).await.is_ok());
        assert!(get(own_no_file).await.is_err());
        // With a file: its CA, and nothing else, so not the web PKI roots.
        assert!(get(own_with_file).await.is_ok());
        let e = get(web_with_file).await.unwrap_err();
        assert!(e.contains("certificate"), "{e}");
        // The root store of that client: the file's certificate alone.
        let store = crate::idp::jwks::only_roots(&[own.der().clone()]).unwrap();
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn without_a_runtime_a_fetch_ends_as_failed() {
        let clock = attenuo_core::ManualClock::new();
        let s = source(clock.clone());
        s.spawn_fetch();
        let st = s.inner.lock();
        assert!(!st.fetching);
        assert_eq!(st.failures, 1);
    }
}
