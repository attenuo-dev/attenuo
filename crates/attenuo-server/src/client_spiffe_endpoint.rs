//! The SPIFFE Federation `https_spiffe` profile of a bundle endpoint (ADR-0034), for the
//! sources of [`crate::client_spiffe`] whose entries set `tls_client_spiffe_bundle_profile =
//! "https_spiffe"`.
//!
//! In this profile the bundle endpoint presents an X.509-SVID, not a web certificate. The
//! TLS check of every fetch ([`SvidVerifier`]) is:
//!
//! 1. The chain. rustls's own server path check
//!    ([`rustls::client::verify_server_cert_signed_by_trust_anchor`], rustls-webpki with
//!    [`webpki::KeyUsage::server_auth`]) from the SVID, through at most
//!    [`MAX_INTERMEDIATES`](crate::client_cert::MAX_INTERMEDIATES) intermediates the endpoint
//!    sent, to a root of the bundle held ([`Trust`]) that is within its dates. That checks every
//!    signature, the dates of the SVID and of every intermediate, `basicConstraints` (the SVID
//!    must not be a CA, every issuer must be one), `serverAuth` in the extended key usage when
//!    the SVID has that extension, and unknown critical extensions. The built-in web PKI roots
//!    are never trusted here, and neither is a `tls_client_spiffe_bundle_ca_pem_path`.
//! 2. The SVID. It is not a CA certificate (`CA:TRUE` is refused here too); it has a
//!    `keyUsage` extension with `digitalSignature` and without `keyCertSign` and `cRLSign`
//!    (X509-SVID §4.3); and it carries exactly one URI name, counted in the DER as well, equal
//!    byte for byte to `tls_client_spiffe_bundle_endpoint_spiffe_id`.
//! 3. No host name check: the configured SPIFFE ID is the endpoint's name in this profile.
//!
//! The signature of the handshake is checked by rustls's own functions
//! ([`rustls::crypto::verify_tls12_signature`], [`rustls::crypto::verify_tls13_signature`]),
//! with the algorithms of the server's `ring` provider. TLS session resumption is off, and no
//! connection is kept between fetches ([`crate::idp::jwks::fetch_client_with_tls`]): every
//! fetch makes a full handshake, checked against the bundle held at that time. Every date is
//! the server's clock.
//!
//! # The bundle held
//!
//! At start (and when an agents reload builds a new source) the bundle held is the one of the
//! state file (`tls_client_spiffe_bundle_state_path`) when that file exists, else the one of
//! the bootstrap file (`tls_client_spiffe_bundle_bootstrap_path`). Every bundle a fetch puts
//! in force, by the rules of [`crate::client_spiffe`] (sequence floor included), becomes the
//! bundle held at once, and is written to the state file ([`write_state`]). Only its roots
//! within their dates check the endpoint. Its age does not matter here: past the maximum age
//! a bundle authenticates no client, but it still checks the endpoint, as the specification
//! asks a consumer to keep the last bundle.
//!
//! The bootstrap and state bundles are read by the rules of a fetched one
//! ([`crate::client_spiffe::parse`]). They only check the endpoint: no client is
//! authenticated with them, so the first request after a start still waits for a fetch.
//!
//! # The state file
//!
//! Written atomically (a new file of mode 0600 in the same directory, flushed, renamed over
//! the old one, and the directory flushed) by one writer at a time per source, after a
//! fetch put a bundle with other roots or another sequence in force. Read as data an
//! attacker may have changed, though only someone who can write the server's state directory
//! can: a regular file (not a symbolic link) of at most [`MAX_STATE_BYTES`], on Unix owned
//! by the server's user and not writable by group or others, with exactly the members
//! [`state_document`] writes, for this URL, trust domain and endpoint SPIFFE ID, and a bundle
//! that passes [`crate::client_spiffe::parse`]. A file that breaks any rule refuses the
//! start (or the reload): the message says to remove it, which makes the bootstrap bundle the
//! one held again.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::client_spiffe::{Parsed, Roots, MAX_BUNDLE_BYTES};

/// The `attenuo_spiffe_bundle_state` version [`state_document`] writes, and the only one read.
pub(crate) const STATE_FORMAT: u64 = 1;
/// Largest state file read: a bundle and a few names.
pub(crate) const MAX_STATE_BYTES: usize = MAX_BUNDLE_BYTES + 64 * 1024;
/// The longest presented URI name a refusal names in the log.
const LOGGED_NAME_CHARS: usize = 256;

/// Where the bundle held came from, for the log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustFrom {
    /// `tls_client_spiffe_bundle_bootstrap_path`.
    Bootstrap,
    /// `tls_client_spiffe_bundle_state_path`, read at start or reload.
    StateFile,
    /// A fetch of this process.
    Fetched,
}

impl TrustFrom {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap file",
            Self::StateFile => "state file",
            Self::Fetched => "last fetch",
        }
    }
}

/// The bundle held for the endpoint: the roots that check its SVID. Shared by the source and
/// its TLS verifier.
pub(crate) struct Trust(Mutex<(Arc<Roots>, TrustFrom)>);

impl Trust {
    pub(crate) fn new(roots: Arc<Roots>, from: TrustFrom) -> Self {
        Self(Mutex::new((roots, from)))
    }

    /// The roots held, and where they came from.
    pub(crate) fn get(&self) -> (Arc<Roots>, TrustFrom) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set(&self, roots: Arc<Roots>, from: TrustFrom) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = (roots, from);
    }
}

/// The `https_spiffe` settings of one source, and its endpoint trust.
pub(crate) struct Endpoint {
    /// `tls_client_spiffe_bundle_endpoint_spiffe_id`.
    pub(crate) id: String,
    /// `tls_client_spiffe_bundle_bootstrap_path` as written, and the SHA-256 of its bytes.
    pub(crate) bootstrap_path: PathBuf,
    pub(crate) bootstrap_sha256: String,
    /// `tls_client_spiffe_bundle_state_path` as written.
    pub(crate) state_path: PathBuf,
    pub(crate) trust: Arc<Trust>,
    /// The roots digest and sequence the state file holds, as far as this source knows; one
    /// writer at a time.
    pub(crate) persisted: tokio::sync::Mutex<Option<(String, Option<u64>)>>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a source of `key` (the normalised URL) for `trust_domain` is checked by.
pub(crate) struct Settings<'a> {
    pub(crate) id: &'a str,
    pub(crate) bootstrap_path: &'a Path,
    pub(crate) state_path: &'a Path,
}

impl Endpoint {
    /// Read the bootstrap file and the state file (when it exists) of `settings`, for the
    /// source of `key` and `trust_domain`, at `now`. A message without the entry's name.
    pub(crate) fn load(
        settings: &Settings<'_>,
        key: &str,
        trust_domain: &str,
        now: i64,
    ) -> Result<Self, String> {
        let (bootstrap, bootstrap_sha256) =
            read_bootstrap(settings.bootstrap_path).map_err(|e| {
                format!(
                    "tls_client_spiffe_bundle_bootstrap_path {:?}: {e}",
                    settings.bootstrap_path.display().to_string()
                )
            })?;
        let state =
            read_state(settings.state_path, key, trust_domain, settings.id).map_err(|e| {
                format!(
                "tls_client_spiffe_bundle_state_path {:?}: {e}. Remove the file to start again \
                 from the bundle of tls_client_spiffe_bundle_bootstrap_path",
                settings.state_path.display().to_string()
            )
            })?;
        let (roots, from, persisted) = match state {
            Some((parsed, roots)) => {
                let mark = (roots.sha256().to_owned(), parsed.sequence);
                (roots, TrustFrom::StateFile, Some(mark))
            }
            None => (bootstrap, TrustFrom::Bootstrap, None),
        };
        if roots.in_date_count(now) == 0 {
            tracing::warn!(
                trust_domain,
                endpoint_trust = from.label(),
                "no root of the SPIFFE bundle held for the https_spiffe bundle endpoint is \
                 within its dates: no fetch can succeed. Put the trust domain's current bundle \
                 in tls_client_spiffe_bundle_bootstrap_path, remove the state file, and reload"
            );
        }
        Ok(Self {
            id: settings.id.to_owned(),
            bootstrap_path: settings.bootstrap_path.to_path_buf(),
            bootstrap_sha256,
            state_path: settings.state_path.to_path_buf(),
            trust: Arc::new(Trust::new(roots, from)),
            persisted: tokio::sync::Mutex::new(persisted),
        })
    }

    /// The settings that must be equal for a reload to keep a source's bundle.
    pub(crate) fn reload_key(&self) -> (&str, &str, &Path) {
        (&self.id, &self.bootstrap_sha256, &self.state_path)
    }
}

/// The bytes of a small regular file (a symbolic link to one is followed when `follow`),
/// checked on the open file, read with a bound.
fn read_small(path: &Path, max: usize, follow: bool) -> Result<(Vec<u8>, std::fs::File), String> {
    use std::io::Read;
    let unreadable = |e: std::io::Error| format!("cannot read the file ({e})");
    if !follow {
        let meta = std::fs::symlink_metadata(path).map_err(unreadable)?;
        if !meta.file_type().is_file() {
            return Err("not a regular file (a symbolic link is refused)".into());
        }
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let too_big = || format!("the file is larger than {} KiB", max / 1024);
    if meta.len() > max as u64 {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    (&file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > max {
        return Err(too_big());
    }
    Ok((bytes, file))
}

/// A bundle document read by the rules of a fetched one, as roots.
fn bundle_roots(doc: &Value) -> Result<(Parsed, Arc<Roots>), String> {
    let parsed = crate::client_spiffe::parse(doc)?;
    let roots = Roots::new(parsed.roots.clone())?;
    Ok((parsed, Arc::new(roots)))
}

/// The bootstrap bundle file: a SPIFFE bundle document, by the rules of a fetched one; its
/// roots and the SHA-256 of the file's bytes.
pub(crate) fn read_bootstrap(path: &Path) -> Result<(Arc<Roots>, String), String> {
    let (bytes, _) = read_small(path, MAX_BUNDLE_BYTES, true)?;
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "not a JSON document (a SPIFFE bundle, as `spire-server bundle show -format spiffe` prints it)".to_owned())?;
    let (_, roots) = bundle_roots(&doc)?;
    Ok((roots, hex::encode(Sha256::digest(&bytes))))
}

/// The state file, `None` when it does not exist. See the module docs for the rules.
pub(crate) fn read_state(
    path: &Path,
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
) -> Result<Option<(Parsed, Arc<Roots>)>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read the file ({e})")),
        Ok(_) => {}
    }
    let (bytes, file) = read_small(path, MAX_STATE_BYTES, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot read the file ({e})"))?;
        if meta.mode() & 0o022 != 0 {
            return Err(
                "the file is writable by its group or by others; the server writes \
                        it with mode 0600"
                    .into(),
            );
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(
                "the file is not owned by the user the server runs as, which writes it".into(),
            );
        }
    }
    #[cfg(not(unix))]
    drop(file);
    let doc: Value =
        serde_json::from_slice(&bytes).map_err(|_| "not a JSON document".to_owned())?;
    let Some(obj) = doc.as_object() else {
        return Err("not a JSON object".into());
    };
    const MEMBERS: [&str; 6] = [
        "attenuo_spiffe_bundle_state",
        "bundle_url",
        "trust_domain",
        "endpoint_spiffe_id",
        "fetched_at",
        "bundle",
    ];
    if obj.len() != MEMBERS.len() || !MEMBERS.iter().all(|m| obj.contains_key(*m)) {
        return Err(format!(
            "not a state file of this server: it must hold exactly the members {}",
            MEMBERS.join(", ")
        ));
    }
    if obj["attenuo_spiffe_bundle_state"].as_u64() != Some(STATE_FORMAT) {
        return Err(format!(
            "attenuo_spiffe_bundle_state is not {STATE_FORMAT}, the only version read"
        ));
    }
    let matches = |member: &str, want: &str| obj[member].as_str() == Some(want);
    if !matches("bundle_url", key)
        || !matches("trust_domain", trust_domain)
        || !matches("endpoint_spiffe_id", endpoint_id)
    {
        return Err(
            "it was written for another bundle URL, trust domain or endpoint SPIFFE \
                    ID than the entry's"
                .into(),
        );
    }
    if obj["fetched_at"].as_i64().is_none() {
        return Err("fetched_at is not an integer".into());
    }
    bundle_roots(&obj["bundle"])
        .map(Some)
        .map_err(|e| format!("its bundle is refused: {e}"))
}

/// The state file's content for a bundle of `roots` and `sequence` that a fetch at
/// `fetched_at` put in force, for the source of `key`, `trust_domain` and `endpoint_id`. The
/// bundle holds one `x509-svid` key per root, with the root alone in `x5c`, and the
/// `spiffe_sequence`: what [`crate::client_spiffe::parse`] reads back.
pub(crate) fn state_document(
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
    fetched_at: i64,
    roots: &[CertificateDer<'_>],
    sequence: Option<u64>,
) -> Vec<u8> {
    let keys: Vec<Value> = roots
        .iter()
        .map(|r| {
            json!({"use": "x509-svid",
                   "x5c": [base64::engine::general_purpose::STANDARD.encode(r.as_ref())]})
        })
        .collect();
    let mut bundle = json!({ "keys": keys });
    if let Some(s) = sequence {
        bundle["spiffe_sequence"] = s.into();
    }
    let doc = json!({
        "attenuo_spiffe_bundle_state": STATE_FORMAT,
        "bundle_url": key,
        "trust_domain": trust_domain,
        "endpoint_spiffe_id": endpoint_id,
        "fetched_at": fetched_at,
        "bundle": bundle,
    });
    let mut out = serde_json::to_vec_pretty(&doc).unwrap_or_default();
    out.push(b'\n');
    out
}

/// Write `bytes` to `path` atomically: a new file of mode 0600 (on Unix) next to it, flushed,
/// renamed over `path`, and the directory flushed. The temporary file is removed on failure.
pub(crate) fn write_state(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut file = o.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return written;
    }
    #[cfg(unix)]
    std::fs::File::open(&dir)?.sync_all()?;
    Ok(())
}

/// Whether the state file's directory exists: checked at start, since the file is written
/// only after a fetch.
pub(crate) fn check_state_dir(path: &Path) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    if path.file_name().is_none() {
        return Err("names no file".into());
    }
    match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err("its directory is not a directory".into()),
        Err(e) => Err(format!("its directory cannot be read ({e})")),
    }
}

/// Why the endpoint's certificate was refused, in the fetch error of the log. Its `Debug` is
/// its text, since rustls shows the cause of a refused certificate with `Debug`.
struct Refused(String);

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the bundle endpoint's X.509-SVID is refused (https_spiffe): {}",
            self.0
        )
    }
}

impl std::error::Error for Refused {}

/// The `keyUsage` (2.5.29.15) rule of X509-SVID §4.3 for a leaf: present, with
/// `digitalSignature`, without `keyCertSign` and `cRLSign`.
fn key_usage_ok(cert: &[u8]) -> Result<(), &'static str> {
    let unreadable = "its keyUsage extension cannot be read";
    let Some(ext) = crate::client_pki::extension(cert, &[0x55, 0x1d, 0x0f]) else {
        return Err(unreadable);
    };
    let Some(value) = ext else {
        return Err("it has no keyUsage extension (an X.509-SVID has one, with digitalSignature)");
    };
    let Some((bits, rest)) = crate::client_pki::expect(value, 0x03) else {
        return Err(unreadable);
    };
    let Some((&unused, bytes)) = bits.split_first() else {
        return Err(unreadable);
    };
    if !rest.is_empty() || unused > 7 {
        return Err(unreadable);
    }
    let first = bytes.first().copied().unwrap_or(0);
    if first & 0x80 == 0 {
        return Err("its keyUsage has no digitalSignature");
    }
    // keyCertSign (bit 5) and cRLSign (bit 6).
    if first & 0x06 != 0 {
        return Err(
            "its keyUsage has keyCertSign or cRLSign, which an X.509-SVID leaf must not have",
        );
    }
    Ok(())
}

/// The check of the module docs: `end_entity` (with `intermediates`) is an X.509-SVID for
/// `id` that chains to a root of `roots` within its dates at `now` (Unix seconds).
pub(crate) fn check_svid(
    id: &str,
    roots: &Roots,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: i64,
) -> Result<(), String> {
    if intermediates.len() > crate::client_cert::MAX_INTERMEDIATES {
        return Err(format!(
            "it was sent with {} intermediates; at most {} are read",
            intermediates.len(),
            crate::client_cert::MAX_INTERMEDIATES
        ));
    }
    let Some(anchors) = roots.in_date(now) else {
        return Err("no root of the bundle held for the endpoint is within its dates".into());
    };
    let store = rustls::RootCertStore {
        roots: anchors.trust_anchors().to_vec(),
    };
    let parsed = rustls::server::ParsedCertificate::try_from(end_entity)
        .map_err(|e| format!("it cannot be read ({e})"))?;
    let useful = crate::client_pki::useful_intermediates(end_entity.as_ref(), intermediates);
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(now).unwrap_or(0),
    ));
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &store,
        &useful,
        at,
        crate::client_cert::provider()
            .signature_verification_algorithms
            .all,
    )
    .map_err(|e| format!("it does not chain to a root of the bundle held ({e})"))?;
    if crate::client_pki::is_ca(end_entity.as_ref()) {
        return Err("it is a CA certificate (basicConstraints CA:TRUE)".into());
    }
    key_usage_ok(end_entity.as_ref()).map_err(str::to_owned)?;
    let ee =
        webpki::EndEntityCert::try_from(end_entity).map_err(|_| "it cannot be read".to_owned())?;
    let names: Vec<&str> = ee.valid_uri_names().collect();
    if names.len() != 1 || crate::client_pki::uri_name_count(end_entity.as_ref()) != Some(1) {
        return Err(format!(
            "it carries {} URI names; an X.509-SVID carries exactly one",
            crate::client_pki::uri_name_count(end_entity.as_ref()).unwrap_or(names.len())
        ));
    }
    if names[0] != id {
        let shown: String = names[0].chars().take(LOGGED_NAME_CHARS).collect();
        return Err(format!(
            "its SPIFFE ID {shown:?} is not tls_client_spiffe_bundle_endpoint_spiffe_id {id:?}"
        ));
    }
    Ok(())
}

/// The TLS check of an `https_spiffe` bundle endpoint ([`check_svid`] against the bundle
/// held), with rustls's own handshake signature checks.
pub(crate) struct SvidVerifier {
    id: String,
    trust: Arc<Trust>,
    clock: Arc<dyn attenuo_core::Clock>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl std::fmt::Debug for SvidVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvidVerifier")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for SvidVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // No host name check in this profile: the SPIFFE ID is the endpoint's name.
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        // The server's clock, as for every other date of the bundle source.
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let now = self.clock.now_utc().unix_timestamp();
        let (roots, _) = self.trust.get();
        check_svid(&self.id, &roots, end_entity, intermediates, now).map_err(|e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(Refused(e)),
            )))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The HTTP client of an `https_spiffe` source: [`SvidVerifier`] for `id` against `trust`,
/// no session resumption, a new connection per fetch, `https://` only.
pub(crate) fn client(
    id: &str,
    trust: Arc<Trust>,
    clock: Arc<dyn attenuo_core::Clock>,
) -> Result<reqwest::Client, String> {
    let provider = crate::client_cert::provider();
    let verifier = Arc::new(SvidVerifier {
        id: id.to_owned(),
        trust,
        clock,
        provider: provider.clone(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("the TLS configuration cannot be made ({e})"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // A resumed session skips the certificate check: every fetch is checked against the
    // bundle held at that time.
    config.resumption = rustls::client::Resumption::disabled();
    crate::idp::jwks::fetch_client_with_tls(crate::client_spiffe::FETCH_TIMEOUT, config)
}

#[cfg(test)]
mod tests {
    //! Real TLS sockets: a bundle endpoint on 127.0.0.1 whose certificate and bundle a test
    //! swaps, and certificates made here.

    use super::*;
    use crate::client_spiffe::{BundleSource, Profile, Sources, NEVER_FETCHED};
    use attenuo_core::Clock as _;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TD: &str = "example.org";
    const ENDPOINT_ID: &str = "spiffe://example.org/spire/server";

    /// A CA made for one test.
    struct TestCa {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl TestCa {
        fn new(name: &str) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let cert = params.self_signed(&key).unwrap();
            Self { params, key, cert }
        }

        /// A certificate this CA issues, as SPIRE issues its server's X.509-SVID (the
        /// endpoint's SPIFFE ID as the one URI name, `digitalSignature`, `serverAuth` and
        /// `clientAuth`, valid from a day ago for 30 days), then `edit`; with its key.
        fn svid(
            &self,
            edit: impl FnOnce(&mut rcgen::CertificateParams),
        ) -> (
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ) {
            let key = rcgen::KeyPair::generate().unwrap();
            let now = time::OffsetDateTime::now_utc();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.subject_alt_names = vec![uri(ENDPOINT_ID)];
            p.is_ca = rcgen::IsCa::ExplicitNoCa;
            p.key_usages = vec![
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::KeyEncipherment,
                rcgen::KeyUsagePurpose::KeyAgreement,
            ];
            p.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::days(30);
            edit(&mut p);
            let cert = p
                .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
                .unwrap();
            (
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
        }
    }

    fn uri(u: &str) -> rcgen::SanType {
        rcgen::SanType::URI(u.try_into().unwrap())
    }

    /// The bundle document of `roots`.
    fn doc(roots: &[&TestCa], sequence: u64) -> Value {
        let keys: Vec<Value> = roots
            .iter()
            .map(|r| {
                json!({"use": "x509-svid", "kty": "EC", "crv": "P-256",
                       "x5c": [base64::engine::general_purpose::STANDARD.encode(r.cert.der())]})
            })
            .collect();
        json!({"keys": keys, "spiffe_sequence": sequence})
    }

    type Identity = (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    );

    /// A bundle endpoint on 127.0.0.1: TLS with the identity set last, answering every
    /// request with the document set last. Counts the handshakes that succeeded.
    struct TestEndpoint {
        port: u16,
        now: Arc<Mutex<(Arc<rustls::ServerConfig>, Vec<u8>)>>,
        handshakes: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestEndpoint {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn server_config(id: Identity) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(id.0, id.1)
                .unwrap(),
        )
    }

    fn answer(doc: &Value) -> Vec<u8> {
        let body = doc.to_string();
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    impl TestEndpoint {
        async fn start(id: Identity, doc: &Value) -> Self {
            let now = Arc::new(Mutex::new((server_config(id), answer(doc))));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let handshakes = Arc::new(AtomicUsize::new(0));
            let (n, h) = (now.clone(), handshakes.clone());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let (config, answer) = n.lock().unwrap().clone();
                    let h = h.clone();
                    tokio::spawn(async move {
                        let acceptor = tokio_rustls::TlsAcceptor::from(config);
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        h.fetch_add(1, Ordering::SeqCst);
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let _ = tls.write_all(&answer).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            Self {
                port,
                now,
                handshakes,
                task,
            }
        }

        fn set(&self, id: Identity, doc: &Value) {
            *self.now.lock().unwrap() = (server_config(id), answer(doc));
        }

        fn url(&self) -> String {
            format!("https://127.0.0.1:{}/bundle", self.port)
        }

        fn handshakes(&self) -> usize {
            self.handshakes.load(Ordering::SeqCst)
        }
    }

    /// The files of an `https_spiffe` source.
    struct Files {
        dir: tempfile::TempDir,
    }

    impl Files {
        fn new(bootstrap: &[&TestCa]) -> Self {
            let f = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            f.bootstrap(bootstrap);
            f
        }

        fn bootstrap(&self, roots: &[&TestCa]) {
            std::fs::write(self.bootstrap_path(), doc(roots, 1).to_string()).unwrap();
        }

        fn bootstrap_path(&self) -> PathBuf {
            self.dir.path().join("bootstrap.json")
        }

        fn state_path(&self) -> PathBuf {
            self.dir.path().join("state.json")
        }
    }

    /// The `https_spiffe` source of `url` with `files`, as a start (or a restart) makes it.
    fn source(
        clock: &Arc<attenuo_core::ManualClock>,
        url: &str,
        files: &Files,
    ) -> Result<BundleSource, String> {
        let (b, s) = (files.bootstrap_path(), files.state_path());
        let settings = Settings {
            id: ENDPOINT_ID,
            bootstrap_path: &b,
            state_path: &s,
        };
        Sources::new(clock.clone(), None, Vec::new()).source(url, TD, Profile::Spiffe(&settings))
    }

    fn now(clock: &attenuo_core::ManualClock) -> i64 {
        clock.now_utc().unix_timestamp()
    }

    fn sha(roots: &[&TestCa]) -> String {
        crate::client_spiffe::roots_sha256(
            &roots
                .iter()
                .map(|r| r.cert.der().clone())
                .collect::<Vec<_>>(),
        )
    }

    /// The roots the source's endpoint trust holds, and where they came from.
    fn held(s: &BundleSource) -> (String, TrustFrom) {
        let (roots, from) = s.inner.endpoint.as_ref().unwrap().trust.get();
        (roots.sha256().to_owned(), from)
    }

    /// One fetch of the source's endpoint with its own client, outside the source's timers:
    /// the error text of a refusal.
    async fn fetch(s: &BundleSource) -> Result<Value, String> {
        crate::idp::jwks::fetch_json(&s.inner.client, &s.inner.url, MAX_BUNDLE_BYTES).await
    }

    /// Whether the state file holds the roots `want` for `s`, once a write reached it (the
    /// write runs after the fetch answered its callers).
    async fn state_roots(files: &Files, s: &BundleSource, want: &str) -> bool {
        for _ in 0..250 {
            if let Ok(Some((_, roots))) =
                read_state(&files.state_path(), &s.inner.key, TD, ENDPOINT_ID)
            {
                if roots.sha256() == want {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_good_svid_is_accepted_and_its_bundle_kept() {
        let root = TestCa::new("example.org SPIRE root");
        let endpoint = TestEndpoint::start(root.svid(|_| {}), &doc(&[&root], 1)).await;
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::Bootstrap));
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&root]));
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::Fetched));
        assert!(state_roots(&files, &s, &sha(&[&root])).await);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(files.state_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temporary file is left next to it.
        let names: Vec<String> = std::fs::read_dir(files.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        // TLS 1.2 too: the handshake signature is checked by rustls's own function.
        let provider = crate::client_cert::provider();
        let verifier = Arc::new(SvidVerifier {
            id: ENDPOINT_ID.into(),
            trust: s.inner.endpoint.as_ref().unwrap().trust.clone(),
            clock: clock.clone(),
            provider: provider.clone(),
        });
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        let tls12 =
            crate::idp::jwks::fetch_client_with_tls(Duration::from_secs(5), config).unwrap();
        assert!(
            crate::idp::jwks::fetch_json(&tls12, &endpoint.url(), MAX_BUNDLE_BYTES)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_endpoint_certificate_that_is_not_the_svid_is_refused() {
        let root = TestCa::new("example.org SPIRE root");
        let other_td = TestCa::new("other.org SPIRE root");
        let stranger = TestCa::new("a CA the bundle does not hold");
        let web = TestCa::new("stand-in web PKI CA");
        let endpoint = TestEndpoint::start(root.svid(|_| {}), &doc(&[&root], 1)).await;
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        // The stand-in web roots are where the built-in web PKI roots are: this profile never
        // trusts them.
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| {
            *r.borrow_mut() = vec![reqwest::Certificate::from_der(web.cert.der()).unwrap()];
        });
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| r.borrow_mut().clear());
        assert!(fetch(&s).await.is_ok(), "the good SVID first");
        let past = time::OffsetDateTime::now_utc() - time::Duration::days(2);
        let ip = rcgen::SanType::IpAddress([127, 0, 0, 1].into());
        let cases: Vec<(Identity, &str)> = vec![
            (
                root.svid(|p| p.subject_alt_names = vec![uri("spiffe://example.org/other")]),
                "is not tls_client_spiffe_bundle_endpoint_spiffe_id",
            ),
            (
                other_td.svid(|p| {
                    p.subject_alt_names = vec![uri("spiffe://other.org/spire/server")];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                other_td.svid(|_| {}),
                "does not chain to a root of the bundle held",
            ),
            (
                stranger.svid(|_| {}),
                "does not chain to a root of the bundle held",
            ),
            // A web certificate, valid for the host, from a web PKI CA.
            (
                web.svid(|p| p.subject_alt_names = vec![ip.clone()]),
                "does not chain to a root of the bundle held",
            ),
            // A web certificate for the host from the bundle's own root: not an SVID.
            (
                root.svid(|p| p.subject_alt_names = vec![ip.clone()]),
                "carries 0 URI names",
            ),
            (
                root.svid(|p| {
                    p.not_before = past - time::Duration::days(1);
                    p.not_after = past;
                }),
                "expired",
            ),
            (
                root.svid(|p| {
                    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                    p.key_usages = vec![
                        rcgen::KeyUsagePurpose::DigitalSignature,
                        rcgen::KeyUsagePurpose::KeyCertSign,
                    ];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                root.svid(|p| {
                    p.subject_alt_names = vec![uri(ENDPOINT_ID), uri("spiffe://example.org/x")];
                }),
                "carries 2 URI names",
            ),
            (
                root.svid(|p| {
                    p.subject_alt_names = vec![uri(ENDPOINT_ID), uri(ENDPOINT_ID)];
                }),
                "carries 2 URI names",
            ),
            (
                root.svid(|p| {
                    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                root.svid(|p| p.key_usages = Vec::new()),
                "has no keyUsage extension",
            ),
            (
                root.svid(|p| p.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment]),
                "has no digitalSignature",
            ),
            (
                root.svid(|p| {
                    p.key_usages = vec![
                        rcgen::KeyUsagePurpose::DigitalSignature,
                        rcgen::KeyUsagePurpose::CrlSign,
                    ];
                }),
                "keyCertSign or cRLSign",
            ),
        ];
        for (i, (id, want)) in cases.into_iter().enumerate() {
            endpoint.set(id, &doc(&[&root], 1));
            let e = fetch(&s).await.expect_err(&format!("case {i}"));
            assert!(e.contains("https_spiffe"), "case {i}: {e}");
            assert!(e.contains(want), "case {i}: {want}: {e}");
        }
        // Other names next to the one URI name are not a refusal.
        endpoint.set(
            root.svid(|p| p.subject_alt_names = vec![uri(ENDPOINT_ID), ip.clone()]),
            &doc(&[&root], 1),
        );
        assert!(fetch(&s).await.is_ok());
        // Through the source: refused, and no bundle is in force.
        endpoint.set(
            root.svid(|p| p.subject_alt_names = vec![uri("spiffe://example.org/other")]),
            &doc(&[&root], 1),
        );
        assert_eq!(
            s.bundle(now(&clock), |_| true).await.err(),
            Some(NEVER_FETCHED)
        );
        assert_eq!(held(&s).1, TrustFrom::Bootstrap);
        assert!(!files.state_path().exists());
    }

    #[test]
    fn the_svid_check_counts_intermediates_and_needs_a_root_in_date() {
        let root = TestCa::new("root");
        let (chain, _) = root.svid(|_| {});
        let roots = Roots::new(vec![root.cert.der().clone()]).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(check_svid(ENDPOINT_ID, &roots, &chain[0], &[], now).is_ok());
        let many = vec![root.cert.der().clone(); crate::client_cert::MAX_INTERMEDIATES + 1];
        let e = check_svid(ENDPOINT_ID, &roots, &chain[0], &many, now).unwrap_err();
        assert!(e.contains("intermediates"), "{e}");
        // Past the root's dates (rcgen's default end), no root checks the endpoint.
        let far = 5_000_000_000_000;
        let e = check_svid(ENDPOINT_ID, &roots, &chain[0], &[], far).unwrap_err();
        assert!(e.contains("within its dates"), "{e}");
        // An intermediate the endpoint sends is used.
        let mid_key = rcgen::KeyPair::generate().unwrap();
        let mut mid_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        mid_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        mid_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "intermediate");
        let mid_cert = mid_params
            .signed_by(
                &mid_key,
                &rcgen::Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let mid = TestCa {
            params: mid_params,
            key: mid_key,
            cert: mid_cert,
        };
        let (leaf, _) = mid.svid(|_| {});
        assert!(check_svid(ENDPOINT_ID, &roots, &leaf[0], &[], now).is_err());
        assert!(check_svid(
            ENDPOINT_ID,
            &roots,
            &leaf[0],
            &[mid.cert.der().clone()],
            now
        )
        .is_ok());
    }

    #[tokio::test]
    async fn a_rotation_is_followed_and_the_next_fetch_uses_the_new_bundle() {
        let (r1, r2, r3) = (
            TestCa::new("example.org root 1"),
            TestCa::new("example.org root 2"),
            TestCa::new("example.org root 3"),
        );
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1, &r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        let refresh = Duration::from_secs(crate::client_spiffe::MAX_REFRESH_SECS as u64);
        // Checked with the bootstrap bundle {r1}; the endpoint publishes r2 ahead.
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r1, &r2]));
        assert_eq!(held(&s), (sha(&[&r1, &r2]), TrustFrom::Fetched));
        assert_eq!(endpoint.handshakes(), 1);
        // The endpoint's SVID now comes from r2, and r1 leaves the bundle. The fetch is
        // checked with the bundle held, {r1, r2}, which holds r2.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r2], 3));
        clock.advance(refresh);
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::Fetched));
        assert_eq!(endpoint.handshakes(), 2, "a new handshake per fetch");
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        // The next fetch is checked with the new bundle {r2}: an SVID from r1 is refused now.
        endpoint.set(r1.svid(|_| {}), &doc(&[&r1, &r2], 4));
        let e = fetch(&s).await.unwrap_err();
        assert!(e.contains("does not chain"), "{e}");
        // An older sequence is refused while the bundle in force may be used, even over a
        // connection the bundle held vouches for: the bundle held stays.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r3], 1));
        clock.advance(refresh);
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        assert_eq!(held(&s).0, sha(&[&r2]));
        // A bundle that does not hold the root of the endpoint's own SVID is accepted (the
        // specification allows it); the next fetch then fails until the endpoint's SVID
        // changes.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r3], 5));
        clock.advance(Duration::from_secs(60));
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r3]));
        let e = fetch(&s).await.unwrap_err();
        assert!(e.contains("does not chain"), "{e}");
        endpoint.set(r3.svid(|_| {}), &doc(&[&r3], 6));
        assert!(fetch(&s).await.is_ok());
        // Past the maximum age the bundle authenticates no client, but it still checks the
        // endpoint: the next good fetch is accepted.
        clock.advance(Duration::from_secs(
            crate::client_spiffe::MAX_AGE_SECS as u64 + 1,
        ));
        endpoint.set(r3.svid(|_| {}), &doc(&[&r3], 7));
        assert!(s.bundle(now(&clock), |_| true).await.is_ok());
        assert_eq!(held(&s), (sha(&[&r3]), TrustFrom::Fetched));
    }

    #[tokio::test]
    async fn a_restart_checks_the_endpoint_against_the_state_file() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1, &r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        s.bundle(now(&clock), |_| true).await.unwrap();
        endpoint.set(r2.svid(|_| {}), &doc(&[&r2], 3));
        clock.advance(Duration::from_secs(
            crate::client_spiffe::MAX_REFRESH_SECS as u64,
        ));
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        drop(s);
        // A restart: the bootstrap file still holds only r1, which the endpoint no longer
        // uses. The state file holds r2.
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::StateFile));
        // No client is authenticated with the state file's bundle: the first request fetches.
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        drop(s);
        // Without the state file the bootstrap bundle is held again: stale after the
        // rotation, so the endpoint is refused, and no client is authenticated.
        std::fs::remove_file(files.state_path()).unwrap();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r1]), TrustFrom::Bootstrap));
        assert_eq!(
            s.bundle(now(&clock), |_| true).await.err(),
            Some(NEVER_FETCHED)
        );
        // The operator's way out: the current bundle in the bootstrap file.
        files.bootstrap(&[&r2]);
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert!(s.bundle(now(&clock), |_| true).await.is_ok());
    }

    #[tokio::test]
    async fn a_reload_keeps_the_endpoint_trust() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let old = source(&clock, &endpoint.url(), &files).unwrap();
        old.bundle(now(&clock), |_| true).await.unwrap();
        // Before the state file is written the reload builds its source from the bootstrap
        // file; inheriting gives it the bundle in force, and so the endpoint trust.
        std::fs::remove_file(files.state_path()).ok();
        let new = source(&clock, &endpoint.url(), &files).unwrap();
        new.inherit(&old);
        assert_eq!(held(&new), (sha(&[&r2]), TrustFrom::Fetched));
    }

    #[test]
    fn the_state_file_is_read_as_untrusted_data() {
        let root = TestCa::new("root");
        let files = Files::new(&[&root]);
        let url = "https://127.0.0.1:1/bundle";
        let clock = attenuo_core::ManualClock::new();
        let key = crate::clientauth::normalised_url(url);
        let good = |key: &str, td: &str, id: &str| {
            state_document(key, td, id, 1, &[root.cert.der().clone()], Some(3))
        };
        let write = |bytes: &[u8]| {
            let _ = std::fs::remove_file(files.state_path());
            write_state(&files.state_path(), bytes).unwrap();
        };
        write(&good(&key, TD, ENDPOINT_ID));
        let s = source(&clock, url, &files).unwrap();
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::StateFile));
        let leaf = TestCa::new("x").svid(|_| {}).0.remove(0);
        let not_ca = json!({"attenuo_spiffe_bundle_state": 1, "bundle_url": key,
            "trust_domain": TD, "endpoint_spiffe_id": ENDPOINT_ID, "fetched_at": 1,
            "bundle": {"keys": [{"use": "x509-svid",
                "x5c": [base64::engine::general_purpose::STANDARD.encode(&leaf)]}]}});
        let mut extra: Value = serde_json::from_slice(&good(&key, TD, ENDPOINT_ID)).unwrap();
        extra["more"] = true.into();
        let mut v2: Value = serde_json::from_slice(&good(&key, TD, ENDPOINT_ID)).unwrap();
        v2["attenuo_spiffe_bundle_state"] = 2.into();
        for (bytes, want) in [
            (b"not json".to_vec(), "not a JSON document"),
            (b"[]".to_vec(), "not a JSON object"),
            (
                good("https://127.0.0.1:2/bundle", TD, ENDPOINT_ID),
                "another bundle URL",
            ),
            (good(&key, "other.org", ENDPOINT_ID), "another bundle URL"),
            (
                good(&key, TD, "spiffe://example.org/other"),
                "another bundle URL",
            ),
            (extra.to_string().into_bytes(), "exactly the members"),
            (v2.to_string().into_bytes(), "the only version read"),
            (not_ca.to_string().into_bytes(), "its bundle is refused"),
            (vec![b' '; MAX_STATE_BYTES + 1], "larger than"),
        ] {
            write(&bytes);
            let e = source(&clock, url, &files).unwrap_err();
            assert!(
                e.contains("tls_client_spiffe_bundle_state_path"),
                "{want}: {e}"
            );
            assert!(e.contains("Remove the file"), "{want}: {e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write(&good(&key, TD, ENDPOINT_ID));
            for mode in [0o620, 0o602, 0o666] {
                std::fs::set_permissions(files.state_path(), std::fs::Permissions::from_mode(mode))
                    .unwrap();
                let e = source(&clock, url, &files).unwrap_err();
                assert!(e.contains("writable by its group or by others"), "{e}");
            }
            std::fs::set_permissions(files.state_path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(
                source(&clock, url, &files).is_ok(),
                "readable by others is fine"
            );
            // A symbolic link is refused, even to a good file.
            let real = files.dir.path().join("real.json");
            std::fs::rename(files.state_path(), &real).unwrap();
            std::os::unix::fs::symlink(&real, files.state_path()).unwrap();
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("symbolic link"), "{e}");
            std::fs::remove_file(files.state_path()).unwrap();
        }
        // A missing state file is the bootstrap bundle; a bad bootstrap file refuses.
        let _ = std::fs::remove_file(files.state_path());
        assert_eq!(
            held(&source(&clock, url, &files).unwrap()).1,
            TrustFrom::Bootstrap
        );
        for (bytes, want) in [
            (b"{".to_vec(), "not a JSON document"),
            (br#"{"keys": []}"#.to_vec(), "no x509-svid key"),
        ] {
            std::fs::write(files.bootstrap_path(), bytes).unwrap();
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("tls_client_spiffe_bundle_bootstrap_path"), "{e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        std::fs::remove_file(files.bootstrap_path()).unwrap();
        let e = source(&clock, url, &files).unwrap_err();
        assert!(e.contains("cannot read the file"), "{e}");
    }

    #[test]
    fn the_sources_refuse_what_cannot_work() {
        let root = TestCa::new("root");
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let (b, st) = (files.bootstrap_path(), files.state_path());
        fn settings<'a>(bootstrap_path: &'a Path, state_path: &'a Path) -> Settings<'a> {
            Settings {
                id: ENDPOINT_ID,
                bootstrap_path,
                state_path,
            }
        }
        let set = |state| settings(&b, state);
        let one = set(&st);
        let (other_state, no_dir, plain_state) = (
            files.dir.path().join("b"),
            files.dir.path().join("no/such/dir/state.json"),
            files.dir.path().join("c"),
        );
        let mut sources = Sources::new(clock.clone(), None, Vec::new());
        let url = "https://127.0.0.1:1/bundle";
        let first = sources.source(url, TD, Profile::Spiffe(&one)).unwrap();
        // The same URL, the same settings: the same source.
        assert!(sources
            .source("HTTPS://127.0.0.1:1/bundle", TD, Profile::Spiffe(&one))
            .unwrap()
            .is(&first));
        // The same URL with https_web, or other settings: refused.
        for e in [
            sources
                .source(url, TD, Profile::Web { ca_pem_path: None })
                .unwrap_err(),
            sources
                .source(url, TD, Profile::Spiffe(&set(&other_state)))
                .unwrap_err(),
        ] {
            assert!(e.contains("entries that share a bundle URL"), "{e}");
        }
        // Another URL with the same state file.
        let e = sources
            .source("https://127.0.0.1:2/bundle", TD, Profile::Spiffe(&one))
            .unwrap_err();
        assert!(
            e.contains("each bundle URL needs a state file of its own"),
            "{e}"
        );
        // The state file is not the bootstrap file, and its directory exists.
        let e = sources
            .source("https://127.0.0.1:3/bundle", TD, Profile::Spiffe(&set(&b)))
            .unwrap_err();
        assert!(e.contains("must not be"), "{e}");
        let e = sources
            .source(
                "https://127.0.0.1:4/bundle",
                TD,
                Profile::Spiffe(&set(&no_dir)),
            )
            .unwrap_err();
        assert!(e.contains("its directory cannot be read"), "{e}");
        // No TLS is no profile: plain http:// is refused, even on loopback.
        let e = sources
            .source(
                "http://127.0.0.1:5/bundle",
                TD,
                Profile::Spiffe(&set(&plain_state)),
            )
            .unwrap_err();
        assert!(e.contains("must be https://"), "{e}");
        // An https_web source keeps its own TLS client: no endpoint trust.
        let web = sources
            .source(
                "https://127.0.0.1:6/bundle",
                TD,
                Profile::Web { ca_pem_path: None },
            )
            .unwrap();
        assert!(web.inner.endpoint.is_none());
    }
}
