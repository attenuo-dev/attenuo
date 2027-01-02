//! Fetching and caching one IdP's signing keys, and the keys of an `[[actor_trust]]` entry or
//! of an `[[agents]]` / `[[peps]]` entry with `jwks_url` (`crate::clientauth`), which use the
//! same cache with an explicit URL and a stricter parser of their own ([`ParseKeys`]).
//!
//! The JWKS location is `[[idps]] jwks_url`, or `jwks_uri` from
//! `<issuer>/.well-known/openid-configuration` (whose `issuer` must equal the configured one,
//! OIDC Discovery §4.3). A fetched key set is used for `jwks_ttl_seconds`. A token whose `kid`
//! is not in the cache triggers one immediate refetch (key rotation), at most once per
//! [`UNKNOWN_KID_REFETCH_COOLDOWN`], so a stream of tokens with made-up `kid`s cannot turn the
//! server into a load generator against the IdP.
//!
//! Bounds: a JWKS or discovery body over [`MAX_JWKS_BYTES`] is rejected, at most
//! [`MAX_JWKS_KEYS`] keys are kept, and symmetric (`oct`) keys, keys marked for encryption and
//! keys that fail to parse are skipped. A failed refresh fails closed: stale keys are not used.
//! A client cache ([`FailurePolicy`]) also waits a backoff after a failed fetch, and keeps keys
//! still within their TTL when only a refetch for an unknown `kid` failed.
//!
//! Concurrency: a fetch runs in a task of its own, one at a time per cache, and no lock is
//! held across it; the requests that need it wait for its end, the others go on with the
//! cached keys. A slow or dead key URL holds up only the requests that need its keys.
//!
//! Transport (S-8): every URL fetched (a configured `jwks_url` or SPIFFE bundle URL, the
//! discovery document and the `jwks_uri` it names) must be `https://`; plain `http://` is
//! accepted only for a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), for local
//! development and tests ([`check_fetch_url`]). Redirects are never followed: a 3xx answer
//! fails the fetch and names the `Location`, so a redirect cannot move a fetch from https to
//! http or to another host. Configure the final URL instead. A URL holds no user info
//! (`user:password@`): a key fetch sends no credential. Only an answer with status 200 counts,
//! and a document in which an object has a member twice is refused, whatever the member: two
//! readers of such a document may take two different key sets from it.
//!
//! Trust: a key URL's certificate is checked against the web PKI roots built in (the
//! `webpki-roots` set), plus, for an entry that sets `ca_pem_path`, the CA certificates in that
//! file ([`read_ca_pem`]). The extra roots are added to the built-in ones, never replace them,
//! and only the entries of one list that name that file share the client that has them
//! ([`CaClients`]): another entry, and every other outbound client of the server, does not trust
//! them (the checkpoint sink has its own `[audit.sink]
//! ca_pem_path`). Nothing here can turn verification or the hostname check off.

use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::Value;
use tokio::sync::watch;

/// Largest JWKS or discovery document accepted.
pub(crate) const MAX_JWKS_BYTES: usize = 256 * 1024;
/// Most keys kept from one JWKS.
pub(crate) const MAX_JWKS_KEYS: usize = 32;
/// Minimum time between two refetches triggered by an unknown `kid`.
pub(crate) const UNKNOWN_KID_REFETCH_COOLDOWN: Duration = Duration::from_secs(30);

/// The HTTP client for key fetches ([`fetch_client`]), and for the requests of a sign-in to the
/// provider whose keys are fetched ([`crate::oidc_client`]).
///
/// It chooses by the URL of each request, since a discovered URL can name another host than
/// the one it was discovered at: a loopback host is reached directly, never through a proxy
/// that `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` names, and any other host as these and
/// `NO_PROXY` say. A tenant's client uses no proxy at all.
#[derive(Clone, Debug)]
pub(crate) struct FetchClient {
    /// For a loopback host: without the environment's proxies.
    direct: reqwest::Client,
    /// For every other host.
    other: reqwest::Client,
}

impl FetchClient {
    /// The two clients, each made by `build` from a [`fetch_client_builder`].
    fn new<E>(
        timeout: Duration,
        build: impl Fn(reqwest::ClientBuilder) -> Result<reqwest::Client, E>,
    ) -> Result<Self, E> {
        let other = build(fetch_client_builder(timeout))?;
        let direct = if build_egress().is_some() {
            // A tenant's: no proxy already, so one client does for both.
            other.clone()
        } else {
            build(fetch_client_builder(timeout).no_proxy())?
        };
        Ok(Self { direct, other })
    }

    fn for_url(&self, url: &str) -> &reqwest::Client {
        if crate::config::url_host_is_loopback(url) {
            &self.direct
        } else {
            &self.other
        }
    }

    pub(crate) fn get(&self, url: &str) -> reqwest::RequestBuilder {
        self.for_url(url).get(url)
    }

    pub(crate) fn post(&self, url: &str) -> reqwest::RequestBuilder {
        self.for_url(url).post(url)
    }
}

/// The HTTP client for key fetches: `timeout` per request, no redirects followed (S-8), the
/// name `localhost` connected to `127.0.0.1` or `[::1]` without asking the resolver, and no
/// proxy for a loopback host ([`FetchClient`]).
///
/// [`check_fetch_url`] accepts plain `http://` for `localhost` because it is this machine.
/// The system resolver need not agree: on a host whose `/etc/hosts` has no `localhost` line,
/// or whose `nsswitch` asks DNS first, `localhost` can be looked up in DNS (through the search
/// list, as `localhost.<search domain>`) and answered with any address, and the key set would
/// then come over cleartext from another machine. Pinning the name keeps the local-development
/// exception on the machine itself, whatever the resolver says (SR-107).
///
/// `extra_roots` (an entry's `ca_pem_path`, from [`read_ca_pem`]) are trusted in addition to
/// the built-in web PKI roots, for this client only.
///
/// # Errors
///
/// When the TLS backend cannot be initialised, or a certificate of `extra_roots` cannot be
/// used as a trust anchor.
pub(crate) fn fetch_client(
    timeout: Duration,
    extra_roots: &[reqwest::Certificate],
) -> reqwest::Result<FetchClient> {
    FetchClient::new(timeout, |b| {
        extra_roots
            .iter()
            .fold(b, |b, c| b.add_root_certificate(c.clone()))
            .build()
    })
}

/// [`fetch_client`] that trusts `roots` and nothing else: not the built-in web PKI roots.
/// For a fetch whose answer is itself a set of trust roots (a SPIFFE bundle), where a web
/// PKI CA must not be able to vouch for the endpoint once the operator names its CA.
///
/// The TLS configuration is made here, with [`only_roots`] as its root store, and replaces
/// the one of [`fetch_client_builder`] whole: so neither the built-in roots nor any root
/// added to that builder is trusted.
///
/// # Errors
///
/// A message: a certificate of `roots` cannot be used as a trust anchor, or the TLS backend
/// cannot be initialised.
pub(crate) fn fetch_client_only(
    timeout: Duration,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<FetchClient, String> {
    let store = only_roots(roots)?;
    let config = rustls::ClientConfig::builder_with_provider(attenuo_tls::outgoing_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("the TLS configuration cannot be made ({e})"))?
        .with_root_certificates(store)
        .with_no_client_auth();
    FetchClient::new(timeout, |b| b.use_preconfigured_tls(config.clone()).build())
        .map_err(|e| format!("the HTTP client cannot be built ({})", error_chain(&e)))
}

/// [`fetch_client`] with a TLS configuration made by the caller, which replaces the one of
/// [`fetch_client_builder`] whole (so no built-in web PKI root is trusted), for the SPIFFE
/// `https_spiffe` bundle endpoint profile (ADR-0034, [`crate::client_spiffe`]). `https://`
/// only, and no connection is kept for a later fetch: every fetch makes a new handshake, so it
/// is checked against the trust the caller holds at that time.
///
/// # Errors
///
/// A message when the HTTP client cannot be built.
pub(crate) fn fetch_client_with_tls(
    timeout: Duration,
    config: rustls::ClientConfig,
) -> Result<FetchClient, String> {
    FetchClient::new(timeout, |b| {
        b.use_preconfigured_tls(config.clone())
            .https_only(true)
            .pool_max_idle_per_host(0)
            .build()
    })
    .map_err(|e| format!("the HTTP client cannot be built ({})", error_chain(&e)))
}

/// The root store of [`fetch_client_only`]: `roots`, and nothing else.
///
/// # Errors
///
/// A message when a certificate cannot be used as a trust anchor.
pub(crate) fn only_roots(
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    for c in roots {
        store
            .add(c.clone())
            .map_err(|e| format!("a certificate cannot be used as a trust anchor ({e})"))?;
    }
    Ok(store)
}

/// The CA certificates of a CA file, read as [`read_ca_pem`] reads them, in DER, and the
/// SHA-256 of the file's bytes as read (lowercase hex).
///
/// # Errors
///
/// As [`read_ca_pem`].
pub(crate) fn read_ca_pem_ders_and_digest(
    path: &std::path::Path,
) -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, String), String> {
    use rustls::pki_types::pem::PemObject as _;
    use sha2::{Digest, Sha256};
    let pem = read_ca_file(path)?;
    // The same checks and messages as for a `ca_pem_path`.
    attenuo_kms::ca_file::certificates(&pem)?;
    let ders = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("not a PEM certificate file ({e})"))?;
    Ok((ders, hex::encode(Sha256::digest(&pem))))
}

/// The CA certificates of an `[[idps]]` or `[[actor_trust]]` `ca_pem_path`: every
/// `CERTIFICATE` block of a PEM file. Other blocks (a private key, say) are ignored.
///
/// # Errors
///
/// A message, without the path (callers name it), when the file cannot be read, is not PEM,
/// or holds no certificate.
pub(crate) fn read_ca_pem(path: &std::path::Path) -> Result<Vec<reqwest::Certificate>, String> {
    attenuo_kms::ca_file::certificates(&read_ca_file(path)?)
}

pub(crate) use attenuo_kms::ca_file::MAX_CA_FILE_BYTES;

/// The bytes of a `ca_pem_path` file ([`attenuo_kms::ca_file::read`]).
///
/// # Errors
///
/// A message, without the path (callers name it).
fn read_ca_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    // A tenant's state being built: the bytes its tenants reload checked
    // (`crate::tenancy::files`).
    if let Some(checked) = crate::tenancy::files::checked(path, MAX_CA_FILE_BYTES) {
        return checked;
    }
    attenuo_kms::ca_file::read(path)
}

/// The clients made for CA files, one for each file, which every entry that names it gets. They
/// belong to one list at one load: a file is read once for them, and the next load reads it
/// again.
pub(crate) struct CaClients {
    timeout: Duration,
    /// Whether they trust the CAs of the file alone, and not the built-in roots too.
    only: bool,
    /// By the path as the config names it (a tenant's is canonical,
    /// [`crate::tenancy::paths`]), with the SHA-256 of the file as it was read.
    by_path: std::collections::HashMap<std::path::PathBuf, (FetchClient, String)>,
}

impl CaClients {
    /// Clients that trust the CAs of their file and the built-in roots, as [`fetch_client`].
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            only: false,
            by_path: std::collections::HashMap::new(),
        }
    }

    /// Clients that trust the CAs of their file and nothing else, as [`fetch_client_only`].
    pub(crate) fn only(timeout: Duration) -> Self {
        Self {
            only: true,
            ..Self::new(timeout)
        }
    }

    /// The client for the CA file at `path`, and the SHA-256 (lowercase hex) of the file's bytes
    /// as they were read for it, so that a change of the file's content can be told.
    ///
    /// # Errors
    ///
    /// A message, without the path (callers name it), when the file is missing, is not a regular
    /// file, holds over 1 MiB, or holds no certificate this build can read, and when the client
    /// cannot be built.
    pub(crate) fn client(
        &mut self,
        path: &std::path::Path,
    ) -> Result<(FetchClient, String), String> {
        use sha2::{Digest, Sha256};
        if let Some(made) = self.by_path.get(path) {
            return Ok(made.clone());
        }
        #[cfg(test)]
        CA_CLIENTS_MADE.with(|n| n.set(n.get() + 1));
        let made = if self.only {
            let (roots, sha256) = read_ca_pem_ders_and_digest(path)?;
            (fetch_client_only(self.timeout, &roots)?, sha256)
        } else {
            let pem = read_ca_file(path)?;
            let roots = attenuo_kms::ca_file::certificates(&pem)?;
            let client = fetch_client(self.timeout, &roots).map_err(|e| {
                format!(
                    "a certificate cannot be used as a trust anchor ({})",
                    error_chain(&e)
                )
            })?;
            (client, hex::encode(Sha256::digest(&pem)))
        };
        self.by_path.insert(path.to_owned(), made.clone());
        Ok(made)
    }
}

/// The key-fetch clients of one list: one for all entries without a `ca_pem_path` (built-in
/// roots only), and one for each CA file ([`CaClients`]). Each is made when the first entry
/// needs it.
pub(crate) struct EntryClients {
    without_ca: Option<FetchClient>,
    with_ca: CaClients,
}

impl EntryClients {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            without_ca: None,
            with_ca: CaClients::new(timeout),
        }
    }

    /// The client of an entry, with the SHA-256 of its CA file when it names one.
    ///
    /// # Errors
    ///
    /// As [`CaClients::client`]; the text names the key and the path.
    pub(crate) fn client(
        &mut self,
        ca_pem_path: Option<&std::path::Path>,
    ) -> Result<(FetchClient, Option<String>), String> {
        if let Some(path) = ca_pem_path {
            let (client, sha256) = self
                .with_ca
                .client(path)
                .map_err(|e| format!("ca_pem_path {:?}: {e}", path.display().to_string()))?;
            return Ok((client, Some(sha256)));
        }
        let client =
            match &mut self.without_ca {
                Some(c) => c,
                none => none.insert(fetch_client(self.with_ca.timeout, &[]).map_err(|e| {
                    format!("the HTTP client cannot be built ({})", error_chain(&e))
                })?),
            };
        Ok((client.clone(), None))
    }
}

thread_local! {
    /// The egress rule of the tenant whose clients are being made on this thread
    /// ([`with_egress`]), bound to the origins those clients learn; `None` for the
    /// platform's.
    static BUILD_EGRESS: std::cell::RefCell<Option<crate::tenancy::egress::ClientEgress>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` with every key-fetch client it makes on this thread ([`fetch_client`],
/// [`fetch_client_only`], [`fetch_client_with_tls`]) made under `egress`
/// ([`crate::tenancy::egress::ClientEgress::apply`]: names resolved through the allow list,
/// no connection to one of the server's own listeners, no redirect, no proxy), and every key
/// cache and SPIFFE bundle source it makes ([`JwksCache`], `crate::client_spiffe`) checking
/// each URL against it before the fetch
/// ([`crate::tenancy::egress::ClientEgress::check_target`]): so a tenant's IdPs, agents,
/// PEPs, actor trust and SPIFFE bundle sources reach only what `[tenancy] egress_allow`
/// allows (ADR-0039 section 2, "Egress"; plan PR 8). The clients of one call share one set of
/// origins, made for `tenant` alone ([`crate::tenancy::egress::Egress::for_fetches`]): each
/// key source adds the origins of the URLs its entry names, and learns a few more as it
/// fetches ([`crate::tenancy::egress::ClientEgress::for_source`]); a client resolves a name
/// only for an origin in the set. What `f` made keeps the rule after it returns; the thread
/// goes back to the rule it had. A key source made on this thread outside such a call is the
/// platform's: [`JwksCache::bound_to`] tells which, and a tenant's state checks that all of
/// its sources are bound to it.
pub(crate) fn with_egress<R>(
    egress: &crate::tenancy::egress::Egress,
    tenant: &str,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<crate::tenancy::egress::ClientEgress>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            BUILD_EGRESS.with(|e| *e.borrow_mut() = previous);
        }
    }
    #[cfg(test)]
    if UNBOUND_FOR_TESTS.with(std::cell::Cell::get) {
        // As if `f` were run outside this call: its sources get the platform's rule.
        let previous = BUILD_EGRESS.with(|e| e.borrow_mut().take());
        let _restore = Restore(previous);
        return f();
    }
    let previous = BUILD_EGRESS.with(|e| e.borrow_mut().replace(egress.for_fetches(tenant)));
    let _restore = Restore(previous);
    f()
}

#[cfg(test)]
thread_local! {
    /// Tests: when set, [`with_egress`] on this thread runs `f` with no egress rule, so the key
    /// sources it makes are the platform's (what a source made off the thread would be).
    pub(crate) static UNBOUND_FOR_TESTS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// How many clients with roots of their own were made on this thread: by [`CaClients`], and for
    /// the `[[upstream_providers]]` entries.
    pub(crate) static CA_CLIENTS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The discovery document's URL of the issuer `issuer`.
fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// The egress rule clients made on this thread now are made under ([`with_egress`]).
pub(crate) fn build_egress() -> Option<crate::tenancy::egress::ClientEgress> {
    BUILD_EGRESS.with(|e| e.borrow().clone())
}

#[cfg(test)]
thread_local! {
    /// For a test on this thread: CA certificates that [`fetch_client_builder`] trusts as it
    /// trusts the built-in web PKI roots, to stand in for a public CA (a real one cannot sign
    /// a certificate for a test).
    pub(crate) static STAND_IN_WEB_ROOTS: std::cell::RefCell<Vec<reqwest::Certificate>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// `b` that connects `localhost` to `127.0.0.1` or `[::1]` without asking the resolver
/// ([`fetch_client`] says why).
pub(crate) fn pin_localhost(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    // The port is ignored: reqwest connects to the URL's port.
    let loopback = [
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
    ];
    b.resolve_to_addrs("localhost", &loopback)
}

/// The builder every key-fetch client starts from, with the built-in web PKI roots; for a
/// test that swaps the resolver underneath the pin. In a test, the stand-in web roots
/// ([`STAND_IN_WEB_ROOTS`]) are added here, so a client that must not trust the web PKI is
/// shown not to trust them either.
fn fetch_client_builder(timeout: Duration) -> reqwest::ClientBuilder {
    let b = attenuo_tls::http_client_builder(attenuo_tls::Peer::KeyUrl)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    // A tenant's client resolves every name through the egress rule, `localhost` included
    // (which then needs a listed range); the platform's connects `localhost` to loopback.
    let b = match build_egress() {
        Some(egress) => egress.apply(b),
        None => pin_localhost(b),
    };
    #[cfg(test)]
    let b = STAND_IN_WEB_ROOTS.with(|r| {
        r.borrow()
            .iter()
            .fold(b, |b, c| b.add_root_certificate(c.clone()))
    });
    b
}

/// Is `url` acceptable for a key fetch (S-8)? `https://` with a host, or `http://` with a
/// loopback host (`localhost`, `127.0.0.0/8`, `[::1]`) for local development and tests; and
/// with no user info.
/// [`fetch_client`] connects `localhost` to the loopback addresses itself, so the name cannot
/// be resolved elsewhere (SR-107).
///
/// # Errors
///
/// A message saying why not, without the URL (callers name it, with [`url_for_log`]).
pub(crate) fn check_fetch_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("not a URL ({e})"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("the URL has no host".into());
    }
    if has_user_info(&parsed) {
        return Err("carries user info (user:password@); remove it".into());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if crate::config::url_host_is_loopback(url) => Ok(()),
        "http" => Err(
            "must be https:// (plain http:// is accepted only for a loopback host \
                       such as 127.0.0.1 or localhost, for local development)"
                .into(),
        ),
        other => Err(format!("must be https://, not {}://", truncated(other, 20))),
    }
}

/// An error and its causes, outermost first, on one line.
///
/// For the server log only: the HTTP answer to a failed fetch is the stable
/// `jwks_unavailable` and never this text (SR-17). A key fetch sends no credential, so the
/// causes of its failure carry none.
pub(crate) use attenuo_kms::net::error_chain;

/// Does `url` have a name or a password in front of its host?
pub(crate) fn has_user_info(url: &reqwest::Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// `url` as an error names it: its user info, name and password, is replaced by `***`, so a
/// `https://user:secret@host/jwks` cannot put the secret in the log. Of a text with an `@` that
/// is no URL, or a URL with no host (`user:secret@host/jwks`), nothing is shown. One of more
/// than [`MAX_URL_SHOWN`] bytes is cut there: a discovery document can name any.
pub(crate) fn url_for_log(url: &str) -> String {
    let mut shown = match reqwest::Url::parse(url) {
        Ok(mut u) if has_user_info(&u) => {
            let _ = u.set_username("***");
            let _ = u.set_password(None);
            u.to_string()
        }
        Ok(u) if u.has_host() => url.to_owned(),
        _ if url.contains('@') => "***".to_owned(),
        _ => url.to_owned(),
    };
    if shown.len() > MAX_URL_SHOWN {
        shown.truncate(truncated(&shown, MAX_URL_SHOWN).len());
        shown.push_str("...");
    }
    shown
}

/// The most bytes [`url_for_log`] shows of a URL, and a fetch error of why a set of keys is
/// refused.
const MAX_URL_SHOWN: usize = 500;

/// Why no key could be found.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum JwksError {
    #[error("JWKS unavailable: {0}")]
    Unavailable(String),
    #[error("no key with this kid in the IdP's JWKS")]
    UnknownKid,
    #[error("token has no kid and the IdP's JWKS has several candidate keys")]
    MissingKid,
    #[error("the JWK for this kid is for algorithm {jwk:?}, the token says {token:?}")]
    AlgMismatch { jwk: Algorithm, token: Algorithm },
}

/// A key of an IdP's or `[[actor_trust]]` entry's JWKS, as [`parse_jwks`] keeps it.
#[derive(Clone)]
pub(crate) struct CachedKey {
    kid: Option<String>,
    alg: Option<Algorithm>,
    key: DecodingKey,
}

impl CachedKey {
    /// A key of an inline key set, as `[[wag_issuers]] jwks` reads it
    /// ([`crate::clientauth::inline_signing_keys`]).
    pub(crate) fn new(kid: Option<String>, alg: Option<Algorithm>, key: DecodingKey) -> Self {
        Self { kid, alg, key }
    }
}

/// Turns a fetched JWKS document into the keys a cache keeps, or says why the document is
/// refused (a fetch failure, so it fails closed). The second argument is the cache's label.
pub(crate) type ParseKeys<K> = fn(&Value, &str) -> Result<Vec<K>, String>;

/// What a cache does when a fetch fails. The default is the IdP and `[[actor_trust]]`
/// behaviour: the keys are dropped, the next request fetches again, and the caller logs.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FailurePolicy {
    /// How long after a failed fetch the next one may start; until then the stored failure is
    /// the answer, without a fetch.
    pub(crate) backoff: Duration,
    /// A failed refetch for an unknown `kid` keeps the keys that are still within their TTL:
    /// only the request with the unknown `kid` is refused. A failed fetch of keys past their
    /// TTL still drops them (fail closed).
    pub(crate) keep_fresh_keys: bool,
    /// Log each failed fetch here, once, at warn level as `client JWKS unavailable`, so that
    /// callers answered with a stored failure log it at debug level only.
    pub(crate) warn: bool,
}

struct CacheState<K> {
    jwks_uri: Option<String>,
    keys: Vec<K>,
    fetched_at: Option<Instant>,
    last_forced: Option<Instant>,
    /// When the last failed fetch ended and why, while no later fetch has succeeded.
    failed: Option<(Instant, JwksError)>,
    /// A fetch is running (in a task of its own); callers that need it wait for it.
    fetching: bool,
    /// Fetches started so far; the one running, if any, is number `started`.
    started: u64,
    /// Fetches ended so far. A caller that started or joined fetch `n` waits until
    /// `ended >= n`, so a wake-up by the end of an earlier fetch is not taken for its own.
    ended: u64,
    /// Whether the last fetch that ended failed: what the callers that waited for it get.
    last_failed: bool,
    /// The task of the last fetch started, for a test that stops it.
    #[cfg(test)]
    task: Option<tokio::task::AbortHandle>,
}

/// A fetch made up by a test instead of an HTTP request.
#[cfg(test)]
type FakeFetch<K> = Arc<
    dyn Fn()
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<K>, JwksError>> + Send>>
        + Send
        + Sync,
>;

struct Inner<K> {
    client: FetchClient,
    issuer: String,
    configured_url: Option<String>,
    ttl: Duration,
    on_failure: FailurePolicy,
    parse: ParseKeys<K>,
    state: StdMutex<CacheState<K>>,
    /// Bumped each time a fetch ends, so that callers waiting for it wake up.
    done: watch::Sender<u64>,
    /// `[tenancy] egress_allow`, for a cache made for a tenant ([`with_egress`]): every URL is
    /// checked against it before it is fetched. `None` for the platform's caches.
    egress: Option<crate::tenancy::egress::ClientEgress>,
    #[cfg(test)]
    fake: Option<FakeFetch<K>>,
}

impl<K> Inner<K> {
    fn lock(&self) -> std::sync::MutexGuard<'_, CacheState<K>> {
        // Every update is a few plain stores that cannot be left half done by a panic.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The key cache for one IdP, one `[[actor_trust]]` entry or one `[[agents]]` / `[[peps]]`
/// entry with `jwks_url`.
///
/// No lock is held across a network call: a fetch runs in a task of its own, at most one
/// per cache at a time, and the callers that need it wait for it to end without holding the
/// lock. So concurrent requests share one fetch, and a slow key URL holds up only the
/// requests that need that cache's keys.
pub(crate) struct JwksCache<K = CachedKey> {
    inner: Arc<Inner<K>>,
}

impl JwksCache<CachedKey> {
    pub(crate) fn new(
        client: FetchClient,
        issuer: String,
        jwks_url: Option<String>,
        ttl: Duration,
    ) -> Self {
        Self::with_parser(
            client,
            issuer,
            jwks_url,
            ttl,
            FailurePolicy::default(),
            |doc, issuer| Ok(parse_jwks(doc, issuer)),
        )
    }

    /// The verification key for a token signed with `alg` and header `kid`.
    pub(crate) async fn key_for(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, JwksError> {
        self.find(kid, |keys| select(keys, kid, alg)).await
    }
}

impl<K: Clone + Send + Sync + 'static> JwksCache<K> {
    /// A cache whose fetched documents `parse` turns into keys, and which handles a failed
    /// fetch as `on_failure` says. `label` names the cache in log lines and is given to
    /// `parse`. With `jwks_url` unset the URL is discovered at `label`, which is then the
    /// issuer.
    pub(crate) fn with_parser(
        client: FetchClient,
        label: String,
        jwks_url: Option<String>,
        ttl: Duration,
        on_failure: FailurePolicy,
        parse: ParseKeys<K>,
    ) -> Self {
        // A tenant's cache: the origins its entry names are its client's, and it learns at
        // most a few more (a discovered `jwks_uri`).
        let egress = build_egress().map(|e| match &jwks_url {
            Some(url) => e.for_source([url.as_str()]),
            None => e.for_source([discovery_url(&label).as_str()]),
        });
        Self {
            inner: Arc::new(Inner {
                client,
                issuer: label,
                configured_url: jwks_url,
                ttl,
                on_failure,
                parse,
                state: StdMutex::new(CacheState {
                    jwks_uri: None,
                    keys: Vec::new(),
                    fetched_at: None,
                    last_forced: None,
                    failed: None,
                    fetching: false,
                    started: 0,
                    ended: 0,
                    last_failed: false,
                    #[cfg(test)]
                    task: None,
                }),
                done: watch::channel(0).0,
                egress,
                #[cfg(test)]
                fake: None,
            }),
        }
    }

    /// The tenant whose egress rule this cache fetches under ([`with_egress`]); `None` for a
    /// cache of the platform's.
    pub(crate) fn bound_to(&self) -> Option<&str> {
        self.inner
            .egress
            .as_ref()
            .map(crate::tenancy::egress::ClientEgress::tenant)
    }

    /// The key `pick` chooses from the cached keys. `pick` answers `Ok(None)` for "not in
    /// this set", which is worth one refetch (key rotation), and an error for a refusal that
    /// a refetch would not change.
    ///
    /// The keys are fetched when there are none younger than the TTL. When `pick` finds
    /// nothing in fresh keys, they are fetched once more, at most once per
    /// [`UNKNOWN_KID_REFETCH_COOLDOWN`]; within it the answer is [`JwksError::UnknownKid`]
    /// without a fetch. A failed fetch drops the cached keys (fail closed), except as the
    /// cache's [`FailurePolicy`] says. A caller that waited for a fetch is answered from the
    /// outcome of that fetch, or of a later one: the keys it fetched are used even if their
    /// TTL has passed since. `kid` is the token's, for the log line of a refetch.
    pub(crate) async fn find<T>(
        &self,
        kid: Option<&str>,
        pick: impl Fn(&[K]) -> Result<Option<T>, JwksError>,
    ) -> Result<T, JwksError> {
        let inner = &self.inner;
        // The fetch this call waits for: one it started or joined.
        let mut waiting_for: Option<u64> = None;
        loop {
            // A fetch this call is to start, once the lock is released: never spawned under
            // it, as a runtime that is shutting down drops a new task on the spot, and the
            // task's guard then takes the lock to end its fetch.
            let mut start: Option<StartFetch<K>> = None;
            let mut done = {
                let mut st = inner.lock();
                if let Some(n) = waiting_for {
                    if st.ended >= n {
                        if st.last_failed {
                            return Err(st.failed.as_ref().map_or_else(
                                || JwksError::Unavailable("the key fetch failed".into()),
                                |(_, e)| e.clone(),
                            ));
                        }
                        return pick(&st.keys)?.ok_or(JwksError::UnknownKid);
                    }
                    // Woken by the end of an earlier fetch: this one still runs.
                } else {
                    let fresh = st.fetched_at.is_some_and(|t| t.elapsed() < inner.ttl);
                    if fresh {
                        if let Some(k) = pick(&st.keys)? {
                            return Ok(k);
                        }
                        if !st.fetching {
                            let cooling = st
                                .last_forced
                                .is_some_and(|t| t.elapsed() < UNKNOWN_KID_REFETCH_COOLDOWN);
                            if cooling {
                                return Err(JwksError::UnknownKid);
                            }
                            st.last_forced = Some(Instant::now());
                            // A lookup without a `kid` is a key set certificate or a key without
                            // a `kid`: the log line must not say "unknown kid".
                            if kid.is_some() {
                                tracing::info!(issuer = %inner.issuer, kid = ?kid, "unknown kid; refetching JWKS");
                            } else {
                                tracing::info!(
                                    issuer = %inner.issuer,
                                    "key or certificate not in the set; refetching JWKS"
                                );
                            }
                            start = Some(self.begin_fetch(&mut st, true));
                        }
                    } else if !st.fetching {
                        // Within the backoff the stored failure is the answer: fail closed.
                        if let Some((at, e)) = &st.failed {
                            if at.elapsed() < inner.on_failure.backoff {
                                return Err(e.clone());
                            }
                        }
                        start = Some(self.begin_fetch(&mut st, false));
                    }
                    waiting_for = Some(st.started);
                }
                // Subscribed under the lock, so the end of the running fetch is not missed.
                inner.done.subscribe()
            };
            if let Some(start) = start {
                start.spawn();
            }
            // The sender lives in `inner`, which `self` keeps: this ends when a fetch does.
            let _ = done.changed().await;
        }
    }

    /// Mark a fetch as running, under the lock, which the caller holds after seeing none
    /// running; [`StartFetch::spawn`] starts it once the lock is released. `forced`: a
    /// refetch for an unknown `kid`, while the cached keys are fresh.
    fn begin_fetch(&self, st: &mut CacheState<K>, forced: bool) -> StartFetch<K> {
        st.fetching = true;
        st.started += 1;
        StartFetch {
            discovered: st.jwks_uri.clone(),
            guard: FetchGuard(Some((Arc::clone(&self.inner), forced))),
        }
    }
}

/// A fetch marked as running and not yet started ([`JwksCache::begin_fetch`]). Dropped
/// without [`spawn`](Self::spawn), its guard ends the fetch as failed.
struct StartFetch<K> {
    discovered: Option<String>,
    guard: FetchGuard<K>,
}

impl<K: Send + Sync + 'static> StartFetch<K> {
    /// Run the fetch in a task of its own, with the place of the request that starts it
    /// ([`crate::place`]): it goes on when that is gone. The state lock must not be held: if the
    /// runtime is shutting down, the task is dropped here, and its guard takes the lock.
    fn spawn(self) {
        let Self { discovered, guard } = self;
        #[cfg(test)]
        let inner = guard.0.as_ref().map(|(inner, _)| Arc::clone(inner));
        let _task = tokio::spawn(crate::place::along(async move {
            let Some((inner, _)) = guard.0.as_ref() else {
                return;
            };
            let outcome = inner.fetch(discovered).await;
            guard.finish(outcome);
        }));
        #[cfg(test)]
        if let Some(inner) = inner {
            inner.lock().task = Some(_task.abort_handle());
        }
    }
}

/// Ends a running fetch: [`finish`](Self::finish) stores its outcome; dropped without it (the
/// task panicked, was stopped, or the runtime shut down), the fetch counts as failed, so that
/// no caller waits for it forever.
struct FetchGuard<K>(Option<(Arc<Inner<K>>, bool)>);

impl<K> FetchGuard<K> {
    fn finish(mut self, outcome: Result<(Option<String>, Vec<K>), JwksError>) {
        if let Some((inner, forced)) = self.0.take() {
            end_fetch(&inner, forced, outcome);
        }
    }
}

impl<K> Drop for FetchGuard<K> {
    fn drop(&mut self) {
        if let Some((inner, forced)) = self.0.take() {
            end_fetch(
                &inner,
                forced,
                Err(JwksError::Unavailable("the key fetch stopped".into())),
            );
        }
    }
}

fn end_fetch<K>(
    inner: &Inner<K>,
    forced: bool,
    outcome: Result<(Option<String>, Vec<K>), JwksError>,
) {
    {
        let mut st = inner.lock();
        st.fetching = false;
        // One fetch at a time: the one ending is the last one started.
        st.ended = st.started;
        match outcome {
            Ok((discovered, keys)) => {
                tracing::debug!(issuer = %inner.issuer, keys = keys.len(), "JWKS fetched");
                st.jwks_uri = discovered;
                st.keys = keys;
                st.fetched_at = Some(Instant::now());
                st.failed = None;
                st.last_failed = false;
            }
            Err(e) => {
                if inner.on_failure.warn {
                    // The detail names the URL and the cause: logged, never answered (SR-17).
                    tracing::warn!(
                        client = %inner.issuer,
                        detail = ?e.to_string(),
                        "client JWKS unavailable"
                    );
                }
                let fresh = st.fetched_at.is_some_and(|t| t.elapsed() < inner.ttl);
                if !(forced && fresh && inner.on_failure.keep_fresh_keys) {
                    // Fail closed: if the refresh fails, the old keys are not used either. A
                    // discovered jwks_uri may have moved; rediscover next time.
                    st.jwks_uri = None;
                    st.keys.clear();
                    st.fetched_at = None;
                }
                st.failed = Some((Instant::now(), e));
                st.last_failed = true;
            }
        }
    }
    inner.done.send_modify(|n| *n = n.wrapping_add(1));
}

impl<K> Inner<K> {
    /// Fetch and parse the key set: from the configured URL, or the one discovered before
    /// (`discovered`), or found by discovery now. Returns the discovered URL to keep.
    async fn fetch(
        &self,
        discovered: Option<String>,
    ) -> Result<(Option<String>, Vec<K>), JwksError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake().await.map(|keys| (None, keys));
        }
        let uri = match (&self.configured_url, discovered) {
            (Some(u), _) => u.clone(),
            (None, Some(u)) => u,
            (None, None) => self.discover().await?,
        };
        let doc = self.get_json(&uri).await?;
        // The error can quote the document, a `kid` for one.
        let keys = (self.parse)(&doc, &self.issuer).map_err(|e| {
            let e = truncated(&e, MAX_URL_SHOWN);
            JwksError::Unavailable(format!("{}: {e}", url_for_log(&uri)))
        })?;
        Ok((self.configured_url.is_none().then_some(uri), keys))
    }

    async fn discover(&self) -> Result<String, JwksError> {
        let url = discovery_url(&self.issuer);
        let doc = self.get_json(&url).await?;
        if doc.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(JwksError::Unavailable(format!(
                "discovery document at {url} names a different issuer"
            )));
        }
        doc.get("jwks_uri")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| JwksError::Unavailable(format!("no jwks_uri in {url}")))
    }

    async fn get_json(&self, url: &str) -> Result<Value, JwksError> {
        if let Some(egress) = &self.egress {
            // A tenant's cache: every URL it fetches, a discovered `jwks_uri` included, is
            // checked against `[tenancy] egress_allow` before the request is made.
            let parsed = reqwest::Url::parse(url).map_err(|e| {
                JwksError::Unavailable(format!("{}: not a URL ({e})", url_for_log(url)))
            })?;
            // The reason is in the platform's log (`ClientEgress::check_target`).
            egress
                .check_target(&parsed)
                .map_err(|e| JwksError::Unavailable(format!("{}: {e}", url_for_log(url))))?;
        }
        fetch_json(&self.client, url, MAX_JWKS_BYTES)
            .await
            .map_err(JwksError::Unavailable)
    }
}

/// `GET url` with `client` (a [`fetch_client`]) under the key-fetch rules (S-8): the URL must
/// pass [`check_fetch_url`], a redirect fails the fetch, any status but 200 fails it, and a
/// body over `max_bytes` (by `Content-Length` or as it arrives) fails it before it is read
/// whole. The body must be JSON in which no object has a member twice
/// ([`attenuo_audit::strict_json`]). The timeout is the client's. Also the fetch of the SPIFFE
/// bundles of `[[agents]]` and `[[peps]]` entries ([`crate::client_spiffe`]).
///
/// # Errors
///
/// A message for the log that names the URL (user info in it replaced by `***`) and the
/// cause. Never an HTTP answer (SR-17).
pub(crate) async fn fetch_json(
    client: &FetchClient,
    url: &str,
    max_bytes: usize,
) -> Result<Value, String> {
    let shown = url_for_log(url);
    let fail = |e: String| format!("{shown}: {e}");
    // The transport error with its causes (the TLS error under "error sending request"),
    // without reqwest's copy of the URL, which `fail` already names.
    let transport = |e: reqwest::Error| fail(error_chain(&e.without_url()));
    check_fetch_url(url).map_err(fail)?;
    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(transport)?;
    if resp.status().is_redirection() {
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map_or("(no Location)", |l| truncated(l, MAX_ANSWER_SHOWN));
        return Err(fail(format!(
            "answered with a redirect (HTTP {} to {location:?}); redirects are not \
             followed for key fetches, configure the final https:// URL",
            resp.status()
        )));
    }
    if resp.status() != reqwest::StatusCode::OK {
        return Err(fail(format!("HTTP {}, not 200", resp.status().as_u16())));
    }
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err(fail("document too large".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(transport)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(fail("document too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    key_document(&body).map_err(fail)
}

/// `bytes` as one JSON document in which no object has a member twice: how a key document or a
/// SPIFFE bundle is read, fetched or from a file.
///
/// # Errors
///
/// What is wrong, cut to a length for a log line: it can quote a member name of the document.
pub(crate) fn key_document(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    attenuo_audit::strict_json(text)
        .map_err(|e| truncated(&e.to_string(), MAX_ANSWER_SHOWN).to_owned())
}

/// The most bytes of the endpoint's own text a fetch error shows: a redirect's `Location`, or
/// what is wrong with the document.
const MAX_ANSWER_SHOWN: usize = 200;

/// `s` cut to at most `max` bytes, at a character boundary.
fn truncated(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The length of an Ed25519 public key (RFC 8032, section 5.1.5).
pub(crate) const ED25519_KEY_BYTES: usize = 32;

/// The length in bits of the big-endian number `n`, leading zero bytes aside.
pub(crate) fn bit_length(n: &[u8]) -> usize {
    let digits = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len())..];
    digits
        .first()
        .map_or(0, |top| digits.len() * 8 - top.leading_zeros() as usize)
}

/// The bits of the modulus of an RSA key; `None` for a key of another type.
fn rsa_bits(jwk: &Jwk) -> Option<usize> {
    let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
        return None;
    };
    Some(bit_length(&URL_SAFE_NO_PAD.decode(&rsa.n).ok()?))
}

/// The key that verifies what the holder of `jwk` signs. An Ed25519 `x` is the 32 bytes of the
/// key (RFC 8037, section 2) and nothing else: `aws-lc-rs` also reads a
/// `SubjectPublicKeyInfo` there.
///
/// # Errors
///
/// Why `jwk` is not such a key, without quoting it.
pub(crate) fn verifying_key(jwk: &Jwk) -> Result<DecodingKey, String> {
    let key = DecodingKey::from_jwk(jwk).map_err(|e| e.to_string())?;
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKeyPair(_))
        && !key
            .try_get_as_bytes()
            .is_ok_and(|x| x.len() == ED25519_KEY_BYTES)
    {
        return Err("an Ed25519 key is 32 bytes".into());
    }
    Ok(key)
}

/// Keep the usable signature keys of a JWKS document.
pub(crate) fn parse_jwks(doc: &Value, issuer: &str) -> Vec<CachedKey> {
    let Some(keys) = doc.get("keys").and_then(Value::as_array) else {
        tracing::warn!(%issuer, "JWKS has no `keys` array");
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in keys {
        if out.len() == MAX_JWKS_KEYS {
            tracing::warn!(%issuer, max = MAX_JWKS_KEYS, "JWKS has too many keys; ignoring the rest");
            break;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(raw.clone()) else {
            tracing::debug!(%issuer, "skipping a JWK that does not parse");
            continue;
        };
        if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
            tracing::warn!(%issuer, "skipping a symmetric key in the JWKS");
            continue;
        }
        // A SPIFFE bundle marks JWT-SVID signing keys `use` = `jwt-svid` (X.509 roots are
        // `x509-svid` and skipped); `[[actor_trust]]` reads such bundles through this cache.
        if matches!(jwk.common.public_key_use, Some(ref u)
            if *u != PublicKeyUse::Signature && *u != PublicKeyUse::Other("jwt-svid".into()))
        {
            continue;
        }
        let alg = match jwk.common.key_algorithm {
            None => None,
            Some(a) => match Algorithm::from_str(&a.to_string()) {
                Ok(a) => Some(a),
                Err(_) => continue, // an encryption algorithm
            },
        };
        let key = match verifying_key(&jwk) {
            Ok(key) => key,
            Err(e) => {
                tracing::debug!(%issuer, error = %e, "skipping a JWK that is not a usable key");
                continue;
            }
        };
        if rsa_bits(&jwk).is_some_and(|n| n < 2048) {
            // Kept, so that a token of this key is refused for its signature as before.
            tracing::warn!(
                %issuer,
                kid = ?jwk.common.key_id,
                "an RSA key of the JWKS has fewer than 2048 bits: no token signed with it is accepted"
            );
        }
        out.push(CachedKey {
            kid: jwk.common.key_id.clone(),
            alg,
            key,
        });
    }
    out
}

/// Pick the key for (`kid`, `alg`). `Ok(None)` means "not in this set" (worth a refetch).
/// Also how an inline `[[wag_issuers]] jwks` is searched (`crate::idp::wag`), so an inline set
/// and a fetched one choose a key by the same rules (an `alg` that does not fit the key is
/// refused).
pub(crate) fn select(
    keys: &[CachedKey],
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<Option<DecodingKey>, JwksError> {
    match kid {
        Some(kid) => match keys.iter().find(|k| k.kid.as_deref() == Some(kid)) {
            None => Ok(None),
            Some(k) => match k.alg {
                Some(jwk) if jwk != alg => Err(JwksError::AlgMismatch { jwk, token: alg }),
                _ => Ok(Some(k.key.clone())),
            },
        },
        None => {
            let mut candidates = keys.iter().filter(|k| k.alg.is_none_or(|a| a == alg));
            match (candidates.next(), candidates.next()) {
                (None, _) => Ok(None),
                (Some(k), None) => Ok(Some(k.key.clone())),
                (Some(_), Some(_)) => Err(JwksError::MissingKid),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every client made here has the key exchange that is set for the connections attenuo
    /// makes, and is counted: also those with a TLS configuration of their own. P-256 is used by
    /// no other server of these tests, so the counts are exact.
    #[tokio::test]
    async fn every_fetch_client_is_counted() {
        use rustls::pki_types::PrivateKeyDer;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        let counted = || {
            attenuo_tls::outgoing_key_exchanges()
                .find(|(to, group, _)| (*to, *group) == ("key_url", "secp256r1"))
                .unwrap()
                .2
        };
        let timeout = Duration::from_secs(10);
        let roots = rustls::RootCertStore::empty();
        let own = rustls::ClientConfig::builder_with_provider(attenuo_tls::outgoing_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let clients = [
            fetch_client(timeout, &[]).unwrap(),
            fetch_client_only(timeout, &[cert.der().clone()]).unwrap(),
            fetch_client_with_tls(timeout, own).unwrap(),
        ];
        for (n, client) in clients.iter().enumerate() {
            assert_eq!(counted(), n as u64);
            let _ = client.get(&url).send().await;
        }
        assert_eq!(counted(), clients.len() as u64);
    }
    use serde_json::json;

    /// How long a test waits for anything that waits on another task: a fetch, a join.
    const BOUND: Duration = Duration::from_secs(10);

    /// `.bounded()` on a future: its output, or a panic after [`BOUND`], so a bug that leaves
    /// a caller waiting fails the test at once instead of hanging the run.
    trait Bounded: std::future::Future + Sized {
        fn bounded(self) -> impl std::future::Future<Output = Self::Output> {
            async move {
                tokio::time::timeout(BOUND, self)
                    .await
                    .expect("waited longer than the test bound: a caller was left waiting")
            }
        }
    }

    impl<F: std::future::Future> Bounded for F {}

    fn ed_jwk(kid: &str) -> Value {
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid,
               "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})
    }

    /// A signer of one JWS algorithm, made with `aws-lc-rs` and not with `jsonwebtoken`.
    type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

    /// For each asymmetric algorithm of `jsonwebtoken`: a JWK without `alg`, and its signer.
    fn one_key_per_algorithm() -> Vec<(Algorithm, Value, Sign)> {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
        use aws_lc_rs::signature as lc;
        use aws_lc_rs::signature::KeyPair as _;

        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let mut out: Vec<(Algorithm, Value, Sign)> = Vec::new();
        let paddings: [(Algorithm, &'static dyn lc::RsaEncoding); 6] = [
            (Algorithm::RS256, &lc::RSA_PKCS1_SHA256),
            (Algorithm::RS384, &lc::RSA_PKCS1_SHA384),
            (Algorithm::RS512, &lc::RSA_PKCS1_SHA512),
            (Algorithm::PS256, &lc::RSA_PSS_SHA256),
            (Algorithm::PS384, &lc::RSA_PSS_SHA384),
            (Algorithm::PS512, &lc::RSA_PSS_SHA512),
        ];
        for (alg, padding) in paddings {
            let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
            let public = key.public_key();
            let jwk = json!({"kty": "RSA",
                "n": b64(public.modulus().big_endian_without_leading_zero()),
                "e": b64(public.exponent().big_endian_without_leading_zero())});
            let sign = move |m: &[u8]| {
                let mut sig = vec![0; key.public_modulus_len()];
                key.sign(padding, &SystemRandom::new(), m, &mut sig)
                    .unwrap();
                sig
            };
            out.push((alg, jwk, Box::new(sign)));
        }
        for (alg, crv, signing) in [
            (
                Algorithm::ES256,
                "P-256",
                &lc::ECDSA_P256_SHA256_FIXED_SIGNING,
            ),
            (
                Algorithm::ES384,
                "P-384",
                &lc::ECDSA_P384_SHA384_FIXED_SIGNING,
            ),
        ] {
            let key = lc::EcdsaKeyPair::generate(signing).unwrap();
            let point = &key.public_key().as_ref()[1..];
            let (x, y) = point.split_at(point.len() / 2);
            let jwk = json!({"kty": "EC", "crv": crv, "x": b64(x), "y": b64(y)});
            let sign = move |m: &[u8]| {
                let sig = key.sign(&SystemRandom::new(), m).unwrap();
                sig.as_ref().to_vec()
            };
            out.push((alg, jwk, Box::new(sign)));
        }
        let key = lc::Ed25519KeyPair::generate().unwrap();
        let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": b64(key.public_key().as_ref())});
        let sign = move |m: &[u8]| key.sign(m).as_ref().to_vec();
        out.push((Algorithm::EdDSA, jwk, Box::new(sign)));
        out
    }

    /// The compact JWS of an empty payload under `alg`, signed with `sign`.
    fn compact(alg: Algorithm, sign: &Sign) -> String {
        let header = json!({ "alg": format!("{alg:?}") }).to_string();
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode("{}")
        );
        let sig = URL_SAFE_NO_PAD.encode(sign(message.as_bytes()));
        format!("{message}.{sig}")
    }

    /// Whether `token` verifies under `alg` with the one key of a set holding `jwk`, the way
    /// the intake of an IdP, a WIP or an actor token checks it: the signature and nothing else.
    fn verifies(jwk: &Value, alg: Algorithm, token: &str) -> bool {
        let keys = parse_jwks(&json!({ "keys": [jwk] }), "https://idp.example");
        let Ok(Some(key)) = select(&keys, None, alg) else {
            return false;
        };
        let mut rules = jsonwebtoken::Validation::new(alg);
        rules.validate_exp = false;
        rules.validate_aud = false;
        rules.required_spec_claims.clear();
        jsonwebtoken::decode::<Value>(token, &key, &rules).is_ok()
    }

    /// Every algorithm a deployment can list verifies a signature that `jsonwebtoken` did not
    /// make, and only with the key and the algorithm it was made with.
    #[test]
    fn every_asymmetric_algorithm_verifies_with_its_own_key_only() {
        let keys = one_key_per_algorithm();
        assert_eq!(keys.len(), 9);
        for (alg, jwk, sign) in &keys {
            let token = compact(*alg, sign);
            for (other, other_jwk, _) in &keys {
                assert_eq!(
                    verifies(other_jwk, *alg, &token),
                    alg == other,
                    "{alg:?} token, {other:?} key"
                );
                // The header names one algorithm, the caller expects another.
                assert_eq!(
                    verifies(jwk, *other, &token),
                    alg == other,
                    "{alg:?} token read as {other:?}"
                );
            }
            let (message, sig) = token.rsplit_once('.').unwrap();
            let mut bytes = URL_SAFE_NO_PAD.decode(sig).unwrap();
            let last = bytes.len() - 1;
            for (what, bad) in [
                ("cut short", bytes[..last].to_vec()),
                ("one byte more", [&bytes[..], &[0]].concat()),
                ("empty", Vec::new()),
                ("zeros", vec![0; bytes.len()]),
                ("one bit flipped", {
                    bytes[last / 2] ^= 1;
                    bytes
                }),
            ] {
                let bad = format!("{message}.{}", URL_SAFE_NO_PAD.encode(bad));
                assert!(!verifies(jwk, *alg, &bad), "{alg:?}: {what}");
            }
        }
    }

    /// An Ed25519 `x` is read in one encoding: 32 bytes. The same key as a
    /// `SubjectPublicKeyInfo` is left out of the set, and so is any other length.
    #[test]
    fn an_ed25519_jwk_holds_the_32_bytes_of_the_key() {
        let (alg, jwk, sign) = one_key_per_algorithm().pop().unwrap();
        assert_eq!(alg, Algorithm::EdDSA);
        let token = compact(alg, &sign);
        assert!(verifies(&jwk, alg, &token));
        let raw = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
        // RFC 8410, section 4: the DER in front of the key.
        let spki = [&hex::decode("302a300506032b6570032100").unwrap()[..], &raw].concat();
        for x in [spki, raw[1..].to_vec(), [&raw[..], &[0]].concat(), vec![]] {
            let mut odd = jwk.clone();
            odd["x"] = URL_SAFE_NO_PAD.encode(&x).into();
            let set = json!({ "keys": [odd.clone(), jwk.clone()] });
            assert_eq!(parse_jwks(&set, "i").len(), 1, "{} bytes", x.len());
            assert!(!verifies(&odd, alg, &token), "{} bytes", x.len());
        }
    }

    /// The modulus of an RSA key of 2047 bits whose private half was thrown away when it was
    /// made, and its RS256 signature of the compact JWS of an empty payload.
    const RSA_2047_N: &str =
        "XvQNcfFx2EafTMD2jlG7Qy3eYeSr70E1p9I6kQg_2qS_-JIbprek2JgvLkAffru8P22CdEgCtMm7osNa\
        pXyuX3pRCdFsJGtDi4-kd4WBnPWp1fIdySkQ1uvSFxc0XoeCFFXa3lx7h0lZzudbRDR3B2Ch2V95LoOM\
        3qpbZjpz_Km9VSbBF_xlCjQThWENPPsRm_nqHrdisXXDi9buDBTYEN4N8awEJEKS-_Yd3Ijs-9sSrot-\
        ZsYENIZVN9D7qjAK7yxJj1IGex38bHgOyz1Hgl0H_oJ-iWJ7EWuq4FMTkcTAGltL-G_KyKccg3Ci-nmY\
        V75-z1ldokQ8u1oePU7Cyw";
    const RSA_2047_SIG: &str =
        "D8kejvf1Ia-bcs1qVm56yhraB6zYMvKyJPFYDpZWhnsNVbXzH2q_Lq9w9d4CyIjT9FNIxvh6zkbzqGa2\
        qfsoETNAOODBgDFI91s1YmQghzQv2pnFen1I2Dd64pC744Ww-oF02wsECRjb3mnJ_a-KWMjFRrTPm_Aq\
        LxS6v-OT0656yxPJiOiJ4pkj1PQvWE-lgJxx_27nx5bwDAd5Mvy4T4Tr1_cBeaxT3GyN74XyKD64U6im\
        vvnFSG5NoS2-Mqu0i0WH-qZ5w_kF4gf4UYlFqy0X1l2oAgiIJpBan1fMP19jon4y1Ht-1sp2lw40u3Vt\
        ZMeiK5NjsO2Kbbd4Fwas7A";

    /// A signature that is right for its key of 2047 bits is refused all the same.
    #[test]
    fn a_token_of_a_short_rsa_key_is_refused() {
        let jwk = json!({"kty": "RSA", "n": RSA_2047_N, "e": "AQAB"});
        let sig = URL_SAFE_NO_PAD.decode(RSA_2047_SIG).unwrap();
        let sign: Sign = Box::new(move |_| sig.clone());
        let token = compact(Algorithm::RS256, &sign);
        let n = URL_SAFE_NO_PAD.decode(RSA_2047_N).unwrap();
        assert_eq!(bit_length(&n), 2047);
        // The signature is right: a library call without the limit on the size takes it.
        let (message, sig) = token.rsplit_once('.').unwrap();
        aws_lc_rs::signature::RsaPublicKeyComponents {
            n,
            e: vec![1, 0, 1],
        }
        .verify(
            &aws_lc_rs::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            message.as_bytes(),
            &URL_SAFE_NO_PAD.decode(sig).unwrap(),
        )
        .unwrap();
        assert!(!verifies(&jwk, Algorithm::RS256, &token));
    }

    /// Which members of a header beside `alg` make a token refused, its signature being right.
    /// (The intakes refuse every `crit` themselves, before a key is looked up.)
    #[test]
    fn a_header_that_changes_how_the_token_is_read_is_refused() {
        let (alg, jwk, sign) = one_key_per_algorithm().pop().unwrap();
        let with = |members: &str| {
            let header = format!(r#"{{"alg":"EdDSA"{members}}}"#);
            let message = format!("{}.e30", URL_SAFE_NO_PAD.encode(header));
            let sig = URL_SAFE_NO_PAD.encode(sign(message.as_bytes()));
            verifies(&jwk, alg, &format!("{message}.{sig}"))
        };
        for taken in [
            "",
            r#","kid":"k","typ":"JWT""#,
            r#","b64":true"#,
            r#","nonce":"n","url":"u","enc":"e","zip":"z""#,
            r#","nonce":null,"url":null,"enc":null,"zip":null"#,
            r#","other":{"a":[1]}"#,
            r#","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"}"#,
            r#","jwk":{}"#,
        ] {
            assert!(with(taken), "{taken}");
        }
        for refused in [
            r#","b64":false"#,
            r#","b64":null"#,
            r#","b64":"true""#,
            r#","nonce":1"#,
            r#","url":1"#,
            r#","enc":1"#,
            r#","zip":1"#,
            r#","nonce":"n","nonce":"n""#,
            r#","alg":"EdDSA""#,
            r#","kid":1"#,
            r#","jwk":"text""#,
        ] {
            assert!(!with(refused), "{refused}");
        }
    }

    #[test]
    fn the_length_of_a_modulus_is_counted_in_bits() {
        assert_eq!(bit_length(&[]), 0);
        assert_eq!(bit_length(&[0, 0]), 0);
        assert_eq!(bit_length(&[1]), 1);
        assert_eq!(bit_length(&[0, 0x80, 0]), 16);
        assert_eq!(bit_length(&[0x7f; 256]), 2047);
        assert_eq!(bit_length(&[0xff; 256]), 2048);
    }

    /// Keys this version has no name for are left out; the rest of the set stays usable.
    #[test]
    fn keys_of_unknown_kinds_are_skipped() {
        let mut new_alg = ed_jwk("alg");
        new_alg["alg"] = "ML-DSA-65".into();
        let doc = json!({"keys": [
            {"kty": "AKP", "alg": "ML-DSA-65", "kid": "akp", "pub": "AA"},
            {"kty": "EC", "crv": "secp256k1", "kid": "k1", "x": "AA", "y": "AA"},
            {"kty": "OKP", "crv": "Ed448", "kid": "ed448", "x": "AA"},
            {"kty": "RSA", "kid": "no-n", "e": "AQAB"},
            new_alg,
            "a string",
            ed_jwk("good"),
        ]});
        let kids: Vec<_> = parse_jwks(&doc, "i").into_iter().map(|k| k.kid).collect();
        assert_eq!(kids, [Some("good".to_owned())]);
    }

    #[test]
    fn fetch_urls_must_be_https_or_loopback_http_s8() {
        for ok in [
            "https://idp.example/jwks",
            "https://10.0.0.5:8443/bundle",
            "http://127.0.0.1:9000/jwks",
            "http://localhost/jwks",
            "http://[::1]:1/jwks",
        ] {
            check_fetch_url(ok).unwrap();
        }
        for bad in [
            "http://idp.example/jwks",
            "http://10.0.0.5/jwks",
            "http://localhost.idp.example/jwks",
            "http://127.0.0.1@idp.example/jwks",
            "https://user:pw@idp.example/jwks",
            "https://user@idp.example/jwks",
            "https://:pw@idp.example/jwks",
            "http://user:pw@127.0.0.1:9000/jwks",
            "ftp://idp.example/jwks",
            "file:///etc/jwks.json",
            "idp.example/jwks",
            "",
        ] {
            assert!(check_fetch_url(bad).is_err(), "{bad}");
        }
        let err = check_fetch_url("http://idp.example/jwks").unwrap_err();
        assert!(err.contains("must be https://"), "{err}");
    }

    /// A local key server: `/jwks` serves a key, `/moved` redirects to it, `/away` redirects to
    /// a plain-http host off loopback, and the discovery document names an off-loopback
    /// `http://` `jwks_uri`.
    async fn key_server() -> String {
        use axum::response::Redirect;
        use axum::routing::get;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let issuer = base.clone();
        let app = axum::Router::new()
            .route(
                "/jwks",
                get(|| async { axum::Json(json!({"keys": [ed_jwk("a")]})) }),
            )
            .route("/moved", get(|| async { Redirect::temporary("/jwks") }))
            .route(
                "/away",
                get(|| async { Redirect::permanent("http://keys.example/jwks") }),
            )
            .route(
                "/far",
                get(|| async {
                    Redirect::temporary(&format!(
                        "http://keys.example/{}\"tail",
                        "a\"b".repeat(100)
                    ))
                }),
            )
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let issuer = issuer.clone();
                    async move {
                        axum::Json(
                            json!({"issuer": issuer, "jwks_uri": "http://keys.example/jwks"}),
                        )
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    /// SR-107: a resolver that answers `localhost` with an address off this machine does not
    /// move a key fetch there: the client connects `localhost` to loopback itself. Without
    /// the pin this client asked the resolver and tried 192.0.2.1 (TEST-NET-1).
    #[tokio::test]
    async fn localhost_is_pinned_to_loopback_whatever_the_resolver_says_sr107() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        struct Elsewhere(Arc<AtomicUsize>);
        impl reqwest::dns::Resolve for Elsewhere {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(
                        std::net::SocketAddr::from(([192, 0, 2, 1], 0)),
                    ));
                    Ok(addrs)
                })
            }
        }
        let base = key_server().await;
        let port = base.rsplit(':').next().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let client = fetch_client_builder(Duration::from_secs(2))
            .dns_resolver(Arc::new(Elsewhere(Arc::clone(&asked))))
            .build()
            .unwrap();
        let url = format!("http://localhost:{port}/jwks");
        check_fetch_url(&url).unwrap();
        let resp = client
            .get(&url)
            .send()
            .await
            .expect("fetched from loopback");
        assert!(resp.status().is_success());
        assert_eq!(asked.load(Ordering::SeqCst), 0, "the resolver was asked");
    }

    fn cache(issuer: &str, url: Option<String>) -> JwksCache {
        JwksCache::new(
            fetch_client(Duration::from_secs(5), &[]).unwrap(),
            issuer.into(),
            url,
            Duration::from_secs(300),
        )
    }

    /// A key cache made for a tenant (plan PR 8, [`with_egress`]) fetches only what `[tenancy]
    /// egress_allow` allows: a URL with a literal address outside it is refused before any
    /// request (no resolver sees it), and so is a `jwks_uri` learnt from a discovery document.
    /// The platform's caches, and the thread after the scope, are not limited.
    #[tokio::test]
    async fn a_tenants_key_cache_fetches_only_what_egress_allows() {
        use crate::tenancy::egress::{Egress, EgressAllow};
        let base = key_server().await;
        let only = |entries: &[&str]| {
            Egress::new(
                EgressAllow::parse(&entries.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>())
                    .unwrap(),
            )
        };
        let elsewhere = only(&["idp.example"]);
        let refused = with_egress(&elsewhere, "t", || cache("i", Some(format!("{base}/jwks"))));
        let Err(JwksError::Unavailable(msg)) =
            refused.key_for(Some("a"), Algorithm::EdDSA).bounded().await
        else {
            panic!("a URL outside egress_allow must not be fetched");
        };
        assert!(!msg.contains("idp.example"), "{msg}");
        // Loopback allowed: the direct URL is fetched, the discovered off-list `jwks_uri` is not.
        let loopback = only(&["127.0.0.1/32"]);
        let direct = with_egress(&loopback, "t", || cache("i", Some(format!("{base}/jwks"))));
        direct
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
        let discovered = with_egress(&loopback, "t", || cache(&base, None));
        let Err(JwksError::Unavailable(msg)) = discovered
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
        else {
            panic!("a discovered jwks_uri outside egress_allow must not be fetched");
        };
        assert!(msg.contains("keys.example"), "{msg}");
        // After the scope, and for the platform: not limited.
        assert!(build_egress().is_none());
        cache("i", Some(format!("{base}/jwks")))
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn redirects_are_refused_not_followed_s8() {
        let base = key_server().await;
        // Plain http on loopback is the development escape: the direct URL works.
        cache("i", Some(format!("{base}/jwks")))
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
        for path in ["/moved", "/away"] {
            let Err(JwksError::Unavailable(msg)) = cache("i", Some(format!("{base}{path}")))
                .key_for(Some("a"), Algorithm::EdDSA)
                .bounded()
                .await
            else {
                panic!("{path}: a redirect must fail the fetch");
            };
            assert!(msg.contains("redirect"), "{path}: {msg}");
            assert!(msg.contains("not followed"), "{path}: {msg}");
        }
    }

    /// One fetch of `body`, answered with `status`.
    async fn fetched(status: u16, body: &str) -> Result<Value, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let body = body.to_owned();
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || async move {
                (axum::http::StatusCode::from_u16(status).unwrap(), body)
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = fetch_client(Duration::from_secs(5), &[]).unwrap();
        fetch_json(&client, &url, MAX_JWKS_BYTES).bounded().await
    }

    /// Only a `200` answers a key fetch, whatever the body of another status holds.
    #[tokio::test]
    async fn a_key_document_counts_only_with_status_200() {
        let doc = json!({"keys": [ed_jwk("a")]}).to_string();
        assert!(fetched(200, &doc).await.is_ok());
        for status in [201, 202, 203, 206, 299, 400, 404, 500, 503] {
            let err = fetched(status, &doc).await.unwrap_err();
            assert!(err.contains(&format!("HTTP {status}, not 200")), "{err}");
        }
    }

    /// A document in which an object has a member twice is refused, at any depth: a key set, a
    /// key, or a discovery document.
    #[tokio::test]
    async fn a_key_document_with_a_member_twice_is_refused() {
        let (a, b) = (ed_jwk("a"), ed_jwk("b"));
        for doc in [
            format!(r#"{{"keys":[{a}],"keys":[{b}]}}"#),
            format!(r#"{{"keys":[{a}],"\u006beys":[{b}]}}"#),
            r#"{"keys":[{"kty":"OKP","kid":"a","kid":"b"}]}"#.to_owned(),
            r#"{"issuer":"i","jwks_uri":"https://a.example","jwks_uri":"https://b.example"}"#
                .to_owned(),
        ] {
            assert!(fetched(200, &doc).await.is_err(), "{doc}");
        }
        let not_utf8 = b"{\"keys\":[],\"x\":\"\xff\"}";
        assert!(key_document(not_utf8).is_err());
        // The error quotes the name, but not all of a long one.
        let long = "k".repeat(10_000);
        let e = fetched(200, &format!(r#"{{"{long}":1,"{long}":2}}"#))
            .await
            .unwrap_err();
        assert!(e.contains("kkkk") && e.len() < 400, "{e}");
        // The same name in two objects is no such case.
        assert!(fetched(200, &format!(r#"{{"keys":[{a},{b}]}}"#))
            .await
            .is_ok());
        for doc in ["", "nonsense", "{} {}"] {
            assert!(fetched(200, doc).await.is_err(), "{doc:?}");
        }
    }

    /// Why a set of keys is refused can quote the set, and is cut.
    #[tokio::test]
    async fn a_long_reason_for_a_refused_key_set_is_cut() {
        let refused = JwksCache::<CachedKey>::with_parser(
            fetch_client(Duration::from_secs(5), &[]).unwrap(),
            "i".into(),
            Some(key_server().await + "/jwks"),
            Duration::from_secs(300),
            FailurePolicy::default(),
            |_, _| Err(format!("kid {} is bad", "k".repeat(10_000))),
        );
        let Err(JwksError::Unavailable(msg)) = refused.find(None, |_| Ok(None::<()>)).await else {
            panic!("the set is refused");
        };
        assert!(
            msg.contains("kid kkk") && msg.len() < 2 * MAX_URL_SHOWN,
            "{msg}"
        );
    }

    /// A `jwks_uri` with user info, learnt from a discovery document, is not fetched.
    #[tokio::test]
    async fn a_discovered_key_url_with_user_info_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let doc = json!({"issuer": issuer, "jwks_uri": format!("http://u:s3cret@{addr}/jwks")});
        let keys = json!({"keys": [ed_jwk("a")]});
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(|| async move { axum::Json(doc) }),
            )
            .route(
                "/jwks",
                axum::routing::get(|| async move { axum::Json(keys) }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let Err(JwksError::Unavailable(msg)) = cache(&issuer, None)
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
        else {
            panic!("the key URL must be refused");
        };
        assert!(msg.contains("carries user info"), "{msg}");
        assert!(!msg.contains("s3cret"), "{msg}");
    }

    /// A long `Location` is shown cut to its first [`MAX_ANSWER_SHOWN`] bytes, escaped.
    #[tokio::test]
    async fn a_long_redirect_location_is_cut_in_the_message() {
        let base = key_server().await;
        let client = fetch_client(Duration::from_secs(5), &[]).unwrap();
        let msg = fetch_json(&client, &format!("{base}/far"), MAX_JWKS_BYTES)
            .await
            .unwrap_err();
        assert!(msg.contains("http://keys.example/a\\\"b"), "escaped: {msg}");
        assert!(!msg.contains("tail"), "{msg}");
        let shown = msg.split(" to ").nth(1).unwrap();
        // The escapes add to the bytes shown, at most one per byte.
        assert!(shown.len() < 2 * MAX_ANSWER_SHOWN + 20, "{msg}");
        assert!(msg.len() < 600, "{msg}");
        assert_eq!(truncated("aé", 2), "a");
        assert_eq!(truncated("ab", 200), "ab");
    }

    /// Off loopback, http is refused before anything is sent: no network is needed.
    #[tokio::test]
    async fn plain_http_off_loopback_is_refused_before_connecting_s8() {
        let Err(JwksError::Unavailable(msg)) = cache("i", Some("http://keys.example/jwks".into()))
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
        else {
            panic!("plain http off loopback must fail");
        };
        assert!(msg.contains("must be https://"), "{msg}");
        // A discovered jwks_uri is held to the same rule.
        let base = key_server().await;
        let Err(JwksError::Unavailable(msg)) = cache(&base, None)
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
        else {
            panic!("a discovered http jwks_uri off loopback must fail");
        };
        assert!(msg.contains("http://keys.example/jwks"), "{msg}");
        assert!(msg.contains("must be https://"), "{msg}");
    }

    /// An error with an optional cause, for the chain formatter.
    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);
    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|l| l as _)
        }
    }

    #[test]
    fn the_error_chain_names_every_cause_once() {
        let chain = Layer(
            "error sending request",
            Some(Box::new(Layer(
                "client error (Connect)",
                Some(Box::new(Layer(
                    "invalid peer certificate: UnknownIssuer",
                    // Repeats its parent's text, as `io::Error` wrappers do.
                    Some(Box::new(Layer("UnknownIssuer", None))),
                ))),
            ))),
        );
        assert_eq!(
            error_chain(&chain),
            "error sending request: client error (Connect): \
             invalid peer certificate: UnknownIssuer"
        );
        assert_eq!(error_chain(&Layer("alone", None)), "alone");
        // An empty cause adds no separator.
        let empty = Layer("outer", Some(Box::new(Layer("", None))));
        assert_eq!(error_chain(&empty), "outer");
    }

    #[test]
    fn user_info_in_a_key_url_is_not_logged() {
        for url in [
            "https://keys:s3cret@idp.example/jwks",
            "https://s3cret@idp.example/jwks",
            "https://:s3cret@idp.example/jwks",
        ] {
            assert_eq!(url_for_log(url), "https://***@idp.example/jwks", "{url}");
            let err = check_fetch_url(url).unwrap_err();
            assert!(err.contains("carries user info"), "{err}");
            assert!(!err.contains("s3cret"), "{err}");
        }
        for no_url in [
            "https://keys:s3cret@idp .example/",
            "keys:s3cret@idp.example/jwks",
            "s3cret@idp.example",
        ] {
            assert_eq!(url_for_log(no_url), "***", "{no_url}");
        }
        let long = format!("https://idp.example/{}", "k".repeat(10_000));
        assert_eq!(url_for_log(&long), format!("{}...", &long[..MAX_URL_SHOWN]));
        let e = check_fetch_url(&format!("{}://h/", "s".repeat(10_000))).unwrap_err();
        assert!(e.contains("not sss") && e.len() < 100, "{e}");
        assert_eq!(url_for_log("urn:example:idp"), "urn:example:idp");
        assert_eq!(url_for_log("https://a.example/@b"), "https://a.example/@b");
        assert_eq!(
            url_for_log("https://idp.example/jwks?x=1"),
            "https://idp.example/jwks?x=1"
        );
        assert_eq!(url_for_log("not a url"), "not a url");
    }

    /// A transport failure is reported with its cause, not as a bare "error sending request".
    #[tokio::test]
    async fn a_failed_fetch_names_the_transport_cause() {
        let closed = attenuo_proxy::testing::refused_addr();
        let port = closed.addr.port();
        let Err(JwksError::Unavailable(msg)) =
            cache("i", Some(format!("http://127.0.0.1:{port}/jwks")))
                .key_for(Some("a"), Algorithm::EdDSA)
                .bounded()
                .await
        else {
            panic!("the fetch must fail");
        };
        assert!(
            msg.starts_with(&format!("http://127.0.0.1:{port}/jwks: ")),
            "{msg}"
        );
        assert!(msg.contains("error sending request"), "{msg}");
        assert!(
            msg.len() > msg.find("error sending request").unwrap() + 22,
            "no cause: {msg}"
        );
        // reqwest's own copy of the URL is left out: the URL is named once.
        assert_eq!(msg.matches("127.0.0.1").count(), 1, "{msg}");
    }

    /// A key server whose `/jwks` counts its requests and answers after `delay`: with the key
    /// `a`, or with HTTP 500 while `down` is set.
    async fn slow_key_server(
        delay: Duration,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use axum::routing::get;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let down = std::sync::Arc::new(AtomicBool::new(false));
        let (h, d) = (hits.clone(), down.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/jwks",
            get(move || {
                let (h, d) = (h.clone(), d.clone());
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    if d.load(Ordering::SeqCst) {
                        return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    Ok(axum::Json(json!({"keys": [ed_jwk("a")]})))
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("{base}/jwks"), hits, down)
    }

    /// Requests that need the keys at once share one fetch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_share_one_fetch() {
        use std::sync::atomic::Ordering;
        let (url, hits, _) = slow_key_server(Duration::from_millis(200)).await;
        let c = std::sync::Arc::new(cache("i", Some(url)));
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let c = c.clone();
                tokio::spawn(async move { c.key_for(Some("a"), Algorithm::EdDSA).bounded().await })
            })
            .collect();
        for t in tasks {
            t.bounded().await.unwrap().unwrap();
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// No lock is held across a fetch: while an unknown `kid` waits for a slow refetch, a
    /// request with a cached key is answered from the cache.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_refetch_does_not_hold_up_cached_keys() {
        use std::sync::atomic::Ordering;
        let (url, hits, _) = slow_key_server(Duration::from_secs(3)).await;
        let c = std::sync::Arc::new(cache("i", Some(url)));
        c.key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
        let unknown = {
            let c = c.clone();
            tokio::spawn(async move { c.key_for(Some("zzz"), Algorithm::EdDSA).bounded().await })
        };
        // Wait until the refetch has reached the server.
        let deadline = Instant::now() + Duration::from_secs(20);
        while hits.load(Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline, "the refetch never started");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        c.key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
        assert!(
            !unknown.is_finished(),
            "the cached key was answered only after the refetch ended"
        );
        assert!(matches!(
            unknown.bounded().await.unwrap(),
            Err(JwksError::UnknownKid)
        ));
    }

    /// With a failure backoff, a failed fetch is the answer until it has passed: no new fetch.
    /// Without one (IdPs), the next request fetches again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failure_backoff_holds_back_the_next_fetch() {
        use std::sync::atomic::Ordering;
        let (url, hits, down) = slow_key_server(Duration::ZERO).await;
        down.store(true, Ordering::SeqCst);
        let client = fetch_client(Duration::from_secs(5), &[]).unwrap();
        let backoff = JwksCache::with_parser(
            client.clone(),
            "i".into(),
            Some(url.clone()),
            Duration::from_secs(300),
            FailurePolicy {
                backoff: Duration::from_secs(3600),
                ..FailurePolicy::default()
            },
            |doc, issuer| Ok(parse_jwks(doc, issuer)),
        );
        let pick = |keys: &[CachedKey]| select(keys, Some("a"), Algorithm::EdDSA);
        for _ in 0..5 {
            let Err(e) = backoff.find(Some("a"), pick).bounded().await else {
                panic!("the fetch must fail");
            };
            assert!(
                matches!(e, JwksError::Unavailable(ref m) if m.contains("500")),
                "{e}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let plain = cache("i", Some(url));
        for _ in 0..3 {
            assert!(plain
                .key_for(Some("a"), Algorithm::EdDSA)
                .bounded()
                .await
                .is_err());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        // Back up: the cache without a backoff recovers on the next request.
        down.store(false, Ordering::SeqCst);
        plain
            .key_for(Some("a"), Algorithm::EdDSA)
            .bounded()
            .await
            .unwrap();
    }

    /// What one made-up fetch does.
    enum Step {
        Answer(Result<Vec<&'static str>, JwksError>),
        Panic,
        Hang,
    }

    /// A cache of made-up keys (`kid`s) whose fetches the test answers one by one with
    /// `steps`; `calls` counts the fetches started.
    fn scripted(
        ttl: Duration,
        on_failure: FailurePolicy,
    ) -> (
        JwksCache<&'static str>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::sync::mpsc::UnboundedSender<Step>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Step>();
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let fake: FakeFetch<&'static str> = Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let rx = Arc::clone(&rx);
            Box::pin(async move {
                let step = rx.lock().await.recv().await;
                match step {
                    Some(Step::Answer(outcome)) => outcome,
                    Some(Step::Panic) => panic!("a made-up fetch panics"),
                    Some(Step::Hang) => std::future::pending().await,
                    None => Err(JwksError::Unavailable("no more steps".into())),
                }
            })
        });
        let mut cache = JwksCache::with_parser(
            fetch_client(Duration::from_secs(1), &[]).unwrap(),
            "scripted".into(),
            Some("https://keys.invalid/jwks".into()),
            ttl,
            on_failure,
            |_, _| Err("not fetched over HTTP".into()),
        );
        Arc::get_mut(&mut cache.inner).expect("not shared yet").fake = Some(fake);
        (cache, calls, tx)
    }

    fn keys(kids: &[&'static str]) -> Step {
        Step::Answer(Ok(kids.to_vec()))
    }

    fn down() -> Step {
        Step::Answer(Err(JwksError::Unavailable("down".into())))
    }

    /// Look `kid` up in a scripted cache.
    async fn lookup(
        cache: &JwksCache<&'static str>,
        kid: &'static str,
    ) -> Result<&'static str, JwksError> {
        cache
            .find(Some(kid), |keys| {
                Ok(keys.iter().copied().find(|k| *k == kid))
            })
            .bounded()
            .await
    }

    async fn calls_reach(calls: &std::sync::atomic::AtomicUsize, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while calls.load(std::sync::atomic::Ordering::SeqCst) < n {
            assert!(Instant::now() < deadline, "fetch {n} never started");
            tokio::task::yield_now().await;
        }
    }

    /// Wait until `n` callers wait for a fetch of `cache` (each holds a receiver of its end).
    async fn callers_wait(cache: &JwksCache<&'static str>, n: usize) {
        let deadline = Instant::now() + BOUND;
        while cache.inner.done.receiver_count() < n {
            assert!(Instant::now() < deadline, "{n} callers never waited");
            tokio::task::yield_now().await;
        }
    }

    /// The task of the fetch running in `cache`, once its spawn has stored it.
    async fn fetch_task(cache: &JwksCache<&'static str>) -> tokio::task::AbortHandle {
        let deadline = Instant::now() + BOUND;
        loop {
            if let Some(task) = cache.inner.lock().task.take() {
                return task;
            }
            assert!(Instant::now() < deadline, "no fetch task was stored");
            tokio::task::yield_now().await;
        }
    }

    const CLIENT: FailurePolicy = FailurePolicy {
        backoff: Duration::ZERO,
        keep_fresh_keys: true,
        warn: false,
    };

    /// A caller woken by the end of an earlier fetch keeps waiting for its own: here the
    /// wake-up that fetch 1 sends after fetch 2 has started.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stale_wake_up_does_not_answer_from_an_earlier_fetch() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), FailurePolicy::default());
        let cache = Arc::new(cache);
        steps.send(down()).unwrap();
        assert!(matches!(
            lookup(&cache, "a").await,
            Err(JwksError::Unavailable(_))
        ));
        let mut second = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { lookup(&cache, "a").await })
        };
        calls_reach(&calls, 2).await;
        // What the end of fetch 1 did, late: wake every waiter.
        cache.inner.done.send_modify(|n| *n = n.wrapping_add(1));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut second)
                .await
                .is_err(),
            "the caller took the end of fetch 1 for the end of its own"
        );
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(second.bounded().await.unwrap(), Ok("a"));
    }

    /// A caller that waited for a fetch takes the set it got, even when the TTL has passed by
    /// the time it looks (here a TTL of zero).
    #[tokio::test]
    async fn a_waiter_takes_the_set_its_fetch_got_even_past_the_ttl() {
        let (cache, _, steps) = scripted(Duration::ZERO, FailurePolicy::default());
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
    }

    /// A client cache: a refetch for an unknown `kid` that fails keeps the fresh keys, so
    /// made-up `kid`s and a flaky key host cannot lock the real client out.
    #[tokio::test]
    async fn a_failed_unknown_kid_refetch_keeps_fresh_client_keys() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), CLIENT);
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        steps.send(down()).unwrap();
        assert!(matches!(
            lookup(&cache, "made-up").await,
            Err(JwksError::Unavailable(_))
        ));
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        // The refetch allowance is used up: no fetch, and the key in force still works.
        assert_eq!(lookup(&cache, "other").await, Err(JwksError::UnknownKid));
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A client cache still fails closed when the refresh of keys past their TTL fails.
    #[tokio::test]
    async fn a_failed_refresh_past_the_ttl_drops_client_keys() {
        let (cache, _, steps) = scripted(Duration::ZERO, CLIENT);
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        steps.send(down()).unwrap();
        assert!(matches!(
            lookup(&cache, "a").await,
            Err(JwksError::Unavailable(_))
        ));
        assert!(cache.inner.lock().keys.is_empty());
    }

    /// Without the client policy (IdPs, `[[actor_trust]]`), a failed refetch for an unknown
    /// `kid` drops the keys, as before.
    #[tokio::test]
    async fn without_the_client_policy_a_failed_refetch_drops_the_keys() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), FailurePolicy::default());
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        steps.send(down()).unwrap();
        assert!(lookup(&cache, "made-up").await.is_err());
        assert!(cache.inner.lock().keys.is_empty());
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// A fetch task that panics ends its fetch: the waiters get an error, and the next call
    /// fetches again. The panic is sent only once all four callers wait for fetch 1: a caller
    /// that came later would rightly start fetch 2, which waits for a step this script sends
    /// only after every caller has its answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_task_that_panics_ends_the_fetch() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), FailurePolicy::default());
        let cache = Arc::new(cache);
        let waiters: Vec<_> = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);
                tokio::spawn(async move { lookup(&cache, "a").await })
            })
            .collect();
        calls_reach(&calls, 1).await;
        callers_wait(&cache, 4).await;
        steps.send(Step::Panic).unwrap();
        for w in waiters {
            let Err(JwksError::Unavailable(msg)) = w.bounded().await.unwrap() else {
                panic!("a waiter of a panicked fetch must get an error");
            };
            assert!(msg.contains("stopped"), "{msg}");
        }
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A fetch task that is stopped (aborted) ends its fetch the same way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopped_fetch_task_ends_the_fetch() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), FailurePolicy::default());
        let cache = Arc::new(cache);
        steps.send(Step::Hang).unwrap();
        let waiter = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { lookup(&cache, "a").await })
        };
        calls_reach(&calls, 1).await;
        fetch_task(&cache).await.abort();
        let Err(JwksError::Unavailable(msg)) = waiter.bounded().await.unwrap() else {
            panic!("a waiter of a stopped fetch must get an error");
        };
        assert!(msg.contains("stopped"), "{msg}");
        steps.send(keys(&["a"])).unwrap();
        assert_eq!(lookup(&cache, "a").await, Ok("a"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A fetch keeps the place of the request that started it until it ends, also when that
    /// request is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_key_fetch_keeps_the_place_of_the_request_that_started_it() {
        let (cache, calls, steps) = scripted(Duration::from_secs(300), FailurePolicy::default());
        let cache = Arc::new(cache);
        steps.send(Step::Hang).unwrap();
        let place = Arc::new(());
        let request = {
            let (cache, place) = (Arc::clone(&cache), Arc::clone(&place));
            tokio::spawn(crate::place::holding(place, async move {
                lookup(&cache, "a").await
            }))
        };
        calls_reach(&calls, 1).await;
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(Arc::strong_count(&place), 2);
        fetch_task(&cache).await.abort();
        async {
            while Arc::strong_count(&place) > 1 {
                tokio::task::yield_now().await;
            }
        }
        .bounded()
        .await;
    }

    /// A fetch started while the runtime shuts down: tokio drops the new task where it is
    /// spawned, and the task's guard takes the state lock to end the fetch. Were the task
    /// spawned under that lock, this thread would hang on it; instead the fetch ends as failed
    /// and `find` answers. The runtime here is shut down before the call, so every spawn is
    /// dropped at once; the lookup is polled by hand, since no runtime runs it.
    #[test]
    fn a_fetch_started_while_the_runtime_shuts_down_does_not_hang() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        drop(rt);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _entered = handle.enter();
            let (cache, _, _steps) = scripted(Duration::from_secs(300), CLIENT);
            let mut lookup = std::pin::pin!(lookup(&cache, "a"));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let deadline = Instant::now() + Duration::from_secs(20);
            let out = loop {
                if let std::task::Poll::Ready(out) =
                    std::future::Future::poll(lookup.as_mut(), &mut cx)
                {
                    break Some(out);
                }
                if Instant::now() > deadline {
                    break None;
                }
                std::thread::yield_now();
            };
            let _ = tx.send(out);
        });
        let out = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the lookup hung: the fetch task was dropped under the state lock")
            .expect("the lookup never ended");
        let Err(JwksError::Unavailable(msg)) = out else {
            panic!("a fetch the runtime dropped must fail: {out:?}");
        };
        assert!(msg.contains("stopped"), "{msg}");
    }

    /// A server at `https://127.0.0.1` with a certificate made here, and that certificate as PEM:
    /// only a client that trusts it reaches the server.
    async fn with_own_certificate() -> (String, String) {
        use rustls::pki_types::PrivateKeyDer;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = tls.read(&mut [0; 1024]).await;
                        let answer = b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n";
                        let _ = tls.write_all(answer).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        (url, cert.pem())
    }

    /// The entries that name one CA file share its client, and no entry has a client with the
    /// roots of another file, nor with those its file had at an earlier load.
    #[tokio::test]
    async fn an_entrys_client_trusts_the_file_it_names_as_it_is_now() {
        let (at_a, ca_a) = with_own_certificate().await;
        let (at_b, ca_b) = with_own_certificate().await;
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.pem"), dir.path().join("b.pem"));
        std::fs::write(&a, &ca_a).unwrap();
        std::fs::write(&b, &ca_b).unwrap();
        let reaches =
            |client: FetchClient, url: String| async move { client.get(&url).send().await.is_ok() };
        let digest = |pem: &str| {
            use sha2::{Digest as _, Sha256};
            hex::encode(Sha256::digest(pem))
        };
        let made = || CA_CLIENTS_MADE.with(std::cell::Cell::get);

        for only in [false, true] {
            std::fs::write(&a, &ca_a).unwrap();
            let fresh = || CaClients {
                only,
                ..CaClients::new(BOUND)
            };
            let (before, mut load) = (made(), fresh());
            for (path, own, other, pem) in [
                (&a, &at_a, &at_b, &ca_a),
                (&b, &at_b, &at_a, &ca_b),
                (&a, &at_a, &at_b, &ca_a),
                (&b, &at_b, &at_a, &ca_b),
            ] {
                let (client, sha256) = load.client(path).unwrap();
                assert_eq!(sha256, digest(pem));
                assert!(reaches(client.clone(), own.clone()).await, "{path:?}");
                assert!(!reaches(client, other.clone()).await, "{path:?}");
            }
            assert_eq!(made(), before + 2);
            // The same path with other content: the next load reads it again.
            std::fs::write(&a, &ca_b).unwrap();
            let (client, sha256) = fresh().client(&a).unwrap();
            assert_eq!(sha256, digest(&ca_b));
            assert!(reaches(client.clone(), at_b.clone()).await);
            assert!(!reaches(client, at_a.clone()).await);
            assert_eq!(made(), before + 3);
        }

        // An entry without a file has the built-in roots, which are neither, also beside one
        // with a file.
        let (before, mut load) = (made(), EntryClients::new(BOUND));
        for _ in 0..2 {
            let (client, sha256) = load.client(Some(&b)).unwrap();
            assert_eq!(sha256, Some(digest(&ca_b)));
            assert!(reaches(client, at_b.clone()).await);
            let (client, sha256) = load.client(None).unwrap();
            assert_eq!(sha256, None);
            assert!(!reaches(client.clone(), at_a.clone()).await);
            assert!(!reaches(client, at_b.clone()).await);
        }
        assert_eq!(made(), before + 1);
    }

    /// A `ca_pem_path` file over 1 MiB, or one that is not a regular file, is refused with
    /// a message that says why; one at the limit is read.
    #[test]
    fn the_ca_file_read_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        let limit = usize::try_from(MAX_CA_FILE_BYTES).unwrap();
        std::fs::write(&path, vec![b' '; limit + 1]).unwrap();
        let e = read_ca_pem(&path).unwrap_err();
        assert!(e.contains("larger than 1 MiB"), "{e}");
        // Some settings trust the file's CAs and no built-in one: the text fits both.
        assert!(!e.contains("built-in"), "{e}");
        let mut clients = EntryClients::new(Duration::from_secs(1));
        let e = clients.client(Some(&path)).unwrap_err();
        assert!(
            e.contains("ca.pem") && e.contains("larger than 1 MiB"),
            "{e}"
        );
        // At the limit the size is not the problem: an empty (all-space) file is.
        std::fs::write(&path, vec![b' '; limit]).unwrap();
        assert!(read_ca_pem(&path).unwrap_err().contains("empty"));
        let e = read_ca_pem(dir.path()).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
    }

    /// While a tenant's state is built, a CA file is the bytes that its reload checked, and a
    /// file that is not among them is not read from the disk.
    #[test]
    fn a_tenants_ca_file_is_the_one_its_reload_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, "on disk, and no certificate").unwrap();
        let mut files = crate::tenancy::files::CheckedFiles::default();
        files.insert_bytes(path.clone(), b" ", 0, 0o100_644);
        crate::tenancy::files::with_checked(Arc::new(files), || {
            assert!(read_ca_pem(&path).unwrap_err().contains("empty"));
            let e = read_ca_pem(&dir.path().join("other.pem")).unwrap_err();
            assert!(e.contains("not among the tenant's checked files"), "{e}");
        });
        let e = read_ca_pem(&path).unwrap_err();
        assert!(e.contains("no PEM certificate"), "{e}");
    }

    #[test]
    fn parse_skips_symmetric_encryption_and_garbage_keys() {
        let doc = json!({"keys": [
            ed_jwk("a"),
            {"kty": "oct", "k": "c2VjcmV0", "kid": "hmac"},
            {"kty": "RSA", "use": "enc", "kid": "enc", "n": "AQAB", "e": "AQAB"},
            {"kty": "nope"},
        ]});
        let keys = parse_jwks(&doc, "i");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid.as_deref(), Some("a"));
    }

    #[test]
    fn parse_keeps_spiffe_jwt_svid_keys_only() {
        let mut svid = ed_jwk("svid");
        svid["use"] = json!("jwt-svid");
        svid.as_object_mut().unwrap().remove("alg");
        let mut x509 = ed_jwk("x509");
        x509["use"] = json!("x509-svid");
        let keys = parse_jwks(&json!({"spiffe_sequence": 1, "keys": [svid, x509]}), "i");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid.as_deref(), Some("svid"));
    }

    #[test]
    fn parse_is_bounded() {
        let many: Vec<Value> = (0..100).map(|i| ed_jwk(&format!("k{i}"))).collect();
        assert_eq!(
            parse_jwks(&json!({ "keys": many }), "i").len(),
            MAX_JWKS_KEYS
        );
    }

    #[test]
    fn select_by_kid_and_without_kid() {
        let keys = parse_jwks(&json!({"keys": [ed_jwk("a"), ed_jwk("b")]}), "i");
        assert!(select(&keys, Some("a"), Algorithm::EdDSA)
            .unwrap()
            .is_some());
        assert!(select(&keys, Some("z"), Algorithm::EdDSA)
            .unwrap()
            .is_none());
        assert!(matches!(
            select(&keys, Some("a"), Algorithm::RS256),
            Err(JwksError::AlgMismatch { .. })
        ));
        assert!(matches!(
            select(&keys, None, Algorithm::EdDSA),
            Err(JwksError::MissingKid)
        ));
        assert!(select(&keys[..1], None, Algorithm::EdDSA)
            .unwrap()
            .is_some());
    }
}
