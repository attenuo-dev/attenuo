//! The issuer's own keys: the signing key and the verifying set, held as one snapshot
//! ([`SharedKeys`]) that `POST /admin/keys/reload` swaps in whole, the JWK Set of the public
//! keys (RFC 7517, OKP keys per RFC 8037) served at `GET /.well-known/jwks.json`, and the strict
//! reading of key files a reload does ([`read_key_files`]). The cache of identity-provider keys
//! is a different module, `idp::jwks`.
//!
//! # What follows a key reload
//!
//! Everything that signs or verifies with the issuer key reads it from the snapshot in force:
//! token minting and exchange, token verification (with the proxy's verified-token cache, whose
//! entries are tied to the snapshot that verified them), approval tokens, the JWKS, the keys
//! `GET /admin/audit/verify` checks with, and the signer of audit checkpoints and prune anchors.
//! A request takes one snapshot and uses it throughout: it signs and re-reads a token with the
//! same keys.
//!
//! With `[issuer.vault]` (ADR-0035) the signing key is held by Vault: a reload connects again,
//! reads the key's versions (the latest, unless `key_version` pins one), checks that it signs,
//! and puts it in force the same way. Every version Vault lists stays a verifying key, so a
//! rotation in Vault followed by a reload keeps the tokens of the earlier versions verifying.
//! With `[issuer.gcp_kms]` (ADR-0041) Google Cloud KMS holds it, and the versions are those the
//! config names.
//! With `[issuer.pkcs11]` (ADR-0041) an HSM holds it: a reload opens new sessions, finds the
//! key again and checks that it signs. An HSM has no versions, so a rotation there is another
//! key, and the old one's public file goes in `previous_key_paths`.
//!
//! # Two sets of keys
//!
//! An issuer that signs its tokens with delegated keys (ADR-0041 section 2,
//! [`attenuo_token::delegation`]) has another set of keys for tokens than for the audit log. The JWK
//! Set and [`IssuerKeys::verifier`] are of the first, [`IssuerKeys::audit_jwks`],
//! [`IssuerKeys::checkpoint_keys`] and [`IssuerKeys::kids`] of the second. With any other issuer
//! both are the same. A delegated key is listed until a time of its own, so the JWK Set is of a
//! time ([`IssuerKeys::jwks`]). What is served is made once for every second it is asked for in
//! (`IssuerKeys::jwks_body`).
//!
//! Two uses of the startup private key do not follow, until a restart: the key of the DPoP
//! nonces (`[token] dpop_nonce`) and of the subject digests (`[telemetry]`,
//! `[logging] redact_subjects`). Neither is published or checked by anyone else; re-keying
//! them on a reload would refuse every nonce handed out before it and break the join of logs
//! and traces by digest.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_audit::CheckpointKeys;
use attenuo_token::{Issuer, IssuerConfig, KeyCertificate, Verifier};
use axum::body::Bytes;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use time::OffsetDateTime;

/// The issuer's keys in force, as one value: requests take it whole, so a token is never
/// signed with one key and checked or published with another set.
pub struct IssuerKeys {
    /// Mints and exchanges tokens with the signing key.
    pub issuer: Issuer,
    /// Verifies delegation and approval tokens against the signing key and the retired ones.
    pub verifier: Verifier,
    /// The JWK Set of the keys that sign and signed the audit log: the issuer key first, then the
    /// retired ones. What tokens verify with is [`jwks`](Self::jwks).
    pub audit_jwks: Value,
    /// The same keys, by `kid`, for checking audit checkpoints and anchors.
    pub checkpoint_keys: CheckpointKeys,
    /// The certificates of the delegated token keys, and how they are published; `None` when no
    /// delegated key signs or verifies a token.
    delegated: Option<PublishedKeys>,
    /// The body of the JWK Set made last, and the second it is of
    /// ([`jwks_body`](Self::jwks_body)). It goes with these keys at a swap.
    served: Mutex<Option<(i64, Bytes)>>,
    /// `[issuer] max_ttl_seconds`: the longest lifetime of a root token minted with these
    /// keys. It travels with the issuer's other lifetimes (its `default_ttl`), so a keys reload
    /// puts both in force together. The issuer's `default_ttl` until
    /// [`with_max_ttl`](Self::with_max_ttl) sets it, so keys built without it never mint a
    /// root token longer than the default.
    max_ttl: time::Duration,
    /// Counts the swaps: what the proxy's verified-token cache ties its entries to.
    generation: u64,
    /// The key files these keys were read from, as configured.
    paths: KeyPaths,
}

/// How the delegated token keys of an [`IssuerKeys`] are published.
struct PublishedKeys {
    certificates: Vec<KeyCertificate>,
    publish_ahead: time::Duration,
}

/// The name of the format of [`IssuerKeys::certificates`], its `format` member. A change that a
/// reader of this one could take wrongly gets another name.
pub const KEY_CERTIFICATES_FORMAT: &str = "attenuo-key-certificates-v1";

/// The key sources of an [`IssuerKeys`], as the configuration named them (after environment
/// overrides): what an agents reload compares the file with, to tell that the keys there are
/// not the keys in force.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPaths {
    /// `[issuer] private_key_pem_path` (none for an ephemeral key or an external signer).
    pub signing: Option<PathBuf>,
    /// `[issuer] previous_key_paths`.
    pub previous: Vec<PathBuf>,
    /// `[issuer.vault]`, when Vault holds the signing key (ADR-0035).
    pub vault: Option<crate::config::VaultSignerSection>,
    /// `[issuer.gcp_kms]`, when Google Cloud KMS holds the signing key (ADR-0041).
    pub gcp_kms: Option<crate::config::GcpKmsSignerSection>,
    /// `[issuer.pkcs11]`, when an HSM holds the signing key (ADR-0041).
    pub pkcs11: Option<crate::config::Pkcs11SignerSection>,
}

impl KeyPaths {
    /// The key files `config` names.
    pub fn of(config: &crate::config::IssuerSection) -> Self {
        Self {
            signing: config.private_key_pem_path.clone(),
            previous: config.previous_key_paths.clone(),
            vault: config.vault.clone(),
            gcp_kms: config.gcp_kms.clone(),
            pkcs11: config.pkcs11.clone(),
        }
    }
}

impl std::fmt::Debug for IssuerKeys {
    /// The `kid`s only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKeys")
            .field("signing_kid", &self.issuer.key_id())
            .field("verifying_kids", &self.kids())
            .field("token_kid", &self.issuer.token_key_id())
            .finish_non_exhaustive()
    }
}

impl IssuerKeys {
    /// The verifier, audit JWK Set and checkpoint keys of `issuer`.
    ///
    /// # Errors
    ///
    /// When a JWK Set cannot be built from the issuer's keys, which its types do not allow in
    /// practice.
    pub fn new(issuer: Issuer) -> anyhow::Result<Self> {
        let verifier = issuer.verifier();
        let audit_jwks = jwks_from_keys(&issuer.trusted_public_keys())?;
        let checkpoint_keys = CheckpointKeys::from_jwks(&audit_jwks)?;
        let max_ttl = issuer.config().default_ttl;
        Ok(Self {
            issuer,
            verifier,
            audit_jwks,
            checkpoint_keys,
            delegated: None,
            served: Mutex::default(),
            max_ttl,
            generation: 0,
            paths: KeyPaths::default(),
        })
    }

    /// The same keys, read from `paths`.
    #[must_use]
    pub fn with_paths(mut self, paths: KeyPaths) -> Self {
        self.paths = paths;
        self
    }

    /// The same keys, with the certificates of the delegated ones among them and how long one is
    /// in the JWK Set before it signs (`jwks_publish_ahead_seconds`).
    #[must_use]
    pub fn with_certificates(
        mut self,
        certificates: Vec<KeyCertificate>,
        publish_ahead: time::Duration,
    ) -> Self {
        self.delegated = Some(PublishedKeys {
            certificates,
            publish_ahead,
        });
        self
    }

    /// The JWK Set at `now`: every key whose tokens are trusted then, the
    /// one that signs first. A delegated key is in it before it signs, and is not from its
    /// `verify_until` on.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn jwks(&self, now: OffsetDateTime) -> anyhow::Result<Value> {
        jwks_from_keys(&self.issuer.token_public_keys(now))
    }

    /// The `/.well-known/jwks.json` body at `now`: [`jwks`](Self::jwks), kept for as long as the
    /// clock shows the same second. Every time in it is a whole second, so nothing in it ends
    /// before that. Whoever asks for the document over and over has it made once a second.
    ///
    /// # Errors
    ///
    /// As [`jwks`](Self::jwks).
    pub(crate) fn jwks_body(&self, now: OffsetDateTime) -> anyhow::Result<Bytes> {
        let second = now.unix_timestamp();
        let mut served = self.served.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, body)) = served.as_ref().filter(|(of, _)| *of == second) {
            return Ok(body.clone());
        }
        let body = Bytes::from(serde_json::to_vec(&self.jwks(now)?)?);
        *served = Some((second, body.clone()));
        Ok(body)
    }

    /// Whether a delegated key signs or verifies a token here, whatever the time.
    pub(crate) fn has_delegated_keys(&self) -> bool {
        let signs = self.issuer.signs_with_delegated_keys() && self.issuer.token_key_id().is_some();
        signs
            || self
                .delegated
                .as_ref()
                .is_some_and(|d| !d.certificates.is_empty())
    }

    /// The certificates of the delegated keys that are in the JWK Set at `now`: none unless
    /// tokens are signed with such keys, or were until a short time ago.
    pub fn certificates(&self, now: OffsetDateTime) -> Vec<&KeyCertificate> {
        let now = now.unix_timestamp();
        self.delegated
            .iter()
            .flat_map(|d| &d.certificates)
            .filter(|c| now < c.verify_until)
            .collect()
    }

    /// How long what [`jwks`](Self::jwks) gives at `now` may be kept: half of the time a key is
    /// published before it signs, so that whoever keeps it that long has the next key before it
    /// meets a token of it, also behind one more cache; and never past the time the first of the
    /// keys listed is trusted no more. `None` when no delegated key is involved, also once the
    /// last one of a time before is past its time: the set then changes only by a reload, and
    /// says nothing about how long to keep it, as before.
    pub fn jwks_max_age(&self, now: OffsetDateTime) -> Option<time::Duration> {
        let half = self.delegated.as_ref()?.publish_ahead / 2;
        let first_end = self.certificates(now).iter().map(|c| c.verify_until).min();
        if first_end.is_none() && !self.issuer.signs_with_delegated_keys() {
            return None;
        }
        let left = first_end.map(|end| time::Duration::seconds(end - now.unix_timestamp()));
        Some(left.map_or(half, |left| left.min(half)))
    }

    /// The same keys, with `max_ttl` as the longest lifetime of a root token (the config's
    /// `[issuer] max_ttl_seconds`, checked at load to be at least `default_ttl_seconds`).
    #[must_use]
    pub fn with_max_ttl(mut self, max_ttl: time::Duration) -> Self {
        self.max_ttl = max_ttl;
        self
    }

    /// The longest lifetime of a root token minted with these keys (`[issuer]
    /// max_ttl_seconds`).
    pub fn max_ttl(&self) -> time::Duration {
        self.max_ttl
    }

    /// The lifetime of a root token (hop 0) asked for with `requested_seconds`: the issuer's
    /// default when none is asked for, and never more than [`max_ttl`](Self::max_ttl). A
    /// longer request is cut down, as an exchange's is to its parent's expiry; the caller
    /// caps it further by the credential it mints from.
    pub fn root_ttl(&self, requested_seconds: Option<u64>) -> time::Duration {
        requested_seconds
            .map(|s| time::Duration::seconds(i64::try_from(s).unwrap_or(i64::MAX)))
            .unwrap_or(self.issuer.config().default_ttl)
            .min(self.max_ttl)
    }

    /// The key files these keys were read from (empty unless set by
    /// [`with_paths`](Self::with_paths)).
    pub fn paths(&self) -> &KeyPaths {
        &self.paths
    }

    /// The `kid` of every key the audit log is checked with, which are those of the tokens too
    /// unless delegated keys sign them: the issuer key first, then the retired ones.
    pub fn kids(&self) -> Vec<String> {
        self.issuer
            .trusted_public_keys()
            .into_iter()
            .map(|(kid, _)| kid)
            .collect()
    }

    /// How many swaps came before this snapshot (0 at startup).
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// The [`IssuerKeys`] in force, swapped in whole by `POST /admin/keys/reload`. Clones share
/// the same keys.
#[derive(Clone)]
pub struct SharedKeys {
    /// Only a change checked by the node's term may swap them.
    current: Arc<crate::in_force::InForce<IssuerKeys>>,
    /// The highest generation ever put in force: a swap after [`put_back`](Self::put_back)
    /// never reuses the generation of the keys put back from.
    highest: Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for SharedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.snapshot().fmt(f)
    }
}

impl SharedKeys {
    /// Put `keys` in force.
    pub fn new(keys: IssuerKeys) -> Self {
        Self {
            highest: Arc::new(std::sync::atomic::AtomicU64::new(keys.generation)),
            current: Arc::new(crate::in_force::InForce::new(Arc::new(keys))),
        }
    }

    /// The keys in force now. They stay usable, unchanged, after a later swap.
    pub fn snapshot(&self) -> Arc<IssuerKeys> {
        self.current.snapshot()
    }

    /// Put `keys` in force, one generation after the keys they replace, and return those.
    pub(crate) fn swap(
        &self,
        mut keys: IssuerKeys,
        changing: &crate::in_force::Changing<'_>,
    ) -> Arc<IssuerKeys> {
        self.current.update(changing, |current| {
            let highest = self.highest.load(std::sync::atomic::Ordering::SeqCst);
            keys.generation = highest.max(current.generation) + 1;
            self.highest
                .store(keys.generation, std::sync::atomic::Ordering::SeqCst);
            std::mem::replace(current, Arc::new(keys))
        })
    }

    /// Put back `keys`, taken by [`snapshot`](Self::snapshot) before a swap that is undone (a
    /// refused takeover reload), with their own generation: what was verified with them stays
    /// valid, and what was verified with the keys undone never is again, since no later swap
    /// reuses their generation.
    pub(crate) fn put_back(&self, keys: Arc<IssuerKeys>, changing: &crate::in_force::Changing<'_>) {
        self.current.replace(changing, keys);
    }
}

/// Where a checker of tokens gets its [`Verifier`]: a fixed one, or the [`SharedKeys`] in
/// force at each check (the server's own, which a key reload swaps).
#[derive(Clone)]
pub enum VerifierSource {
    /// Always this verifier (tests, benches, embedders).
    Fixed(Arc<Verifier>),
    /// The verifier of the keys in force when a check starts.
    Shared(SharedKeys),
}

impl From<Verifier> for VerifierSource {
    fn from(v: Verifier) -> Self {
        Self::Fixed(Arc::new(v))
    }
}

impl From<SharedKeys> for VerifierSource {
    fn from(k: SharedKeys) -> Self {
        Self::Shared(k)
    }
}

impl VerifierSource {
    /// The verifier to check one token with, and the generation of its keys (0 for a fixed
    /// verifier).
    pub fn current(&self) -> CurrentVerifier {
        match self {
            Self::Fixed(v) => CurrentVerifier::Fixed(Arc::clone(v)),
            Self::Shared(k) => CurrentVerifier::Shared(k.snapshot()),
        }
    }
}

/// A [`Verifier`] from a [`VerifierSource`], held for one check.
pub enum CurrentVerifier {
    /// From [`VerifierSource::Fixed`].
    Fixed(Arc<Verifier>),
    /// From [`VerifierSource::Shared`]: the whole snapshot.
    Shared(Arc<IssuerKeys>),
}

impl CurrentVerifier {
    /// The generation of the keys (0 for a fixed verifier).
    pub fn generation(&self) -> u64 {
        match self {
            Self::Fixed(_) => 0,
            Self::Shared(k) => k.generation,
        }
    }
}

impl std::ops::Deref for CurrentVerifier {
    type Target = Verifier;
    fn deref(&self) -> &Verifier {
        match self {
            Self::Fixed(v) => v,
            Self::Shared(k) => &k.verifier,
        }
    }
}

/// Why a key file was refused by a reload (`key_file_unreadable`, `key_file_invalid`,
/// `key_duplicate`). Each names the file by its path and never quotes what is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    /// The file cannot be read (missing, no permission, not UTF-8): `key_file_unreadable`.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The I/O error, which says nothing of the content.
        why: String,
    },
    /// The file is not a key of the kind wanted (another type or curve, a public key where the
    /// signing key is wanted, no PEM block, a damaged one), or not a regular file of a key's
    /// size: `key_file_invalid`.
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong, in fixed words.
        why: &'static str,
        /// The parser's own reason, when there is one (`invalid PEM base64`, the DER fault).
        /// It is in fixed words too and never quotes the file.
        cause: Option<String>,
    },
    /// Two of the files hold the same key: `key_duplicate`.
    Duplicate {
        /// The key's `kid`.
        kid: String,
        /// The file listed first.
        first: PathBuf,
        /// The file that repeats it.
        second: PathBuf,
    },
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { path, why } => {
                write!(f, "the key file {} cannot be read: {why}", path.display())
            }
            Self::Invalid {
                path,
                why,
                cause: None,
            } => write!(f, "the key file {} {why}", path.display()),
            Self::Invalid {
                path,
                why,
                cause: Some(cause),
            } => write!(f, "the key file {} {why} ({cause})", path.display()),
            Self::Duplicate { kid, first, second } => write!(
                f,
                "the key files {} and {} hold the same key (kid `{kid}`); list each key once",
                first.display(),
                second.display()
            ),
        }
    }
}

impl std::error::Error for KeyFileError {}

/// PEM labels of keys that are not what the issuer takes, named in a refusal. Only these fixed
/// words are ever shown, never a label read from the file.
const OTHER_KEY_LABELS: [&str; 5] = [
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "CERTIFICATE",
];

/// Why `pem` holds no key the issuer takes, given that parsing it as one failed.
fn invalid_why(pem: &str, signing: bool) -> &'static str {
    let has = |label: &str| pem.contains(&format!("-----BEGIN {label}-----"));
    if has("PRIVATE KEY") {
        return "holds a `PRIVATE KEY` that is not an Ed25519 PKCS#8 key (a key of another \
                type or curve, or a damaged file)";
    }
    if has("PUBLIC KEY") {
        return if signing {
            "holds a public key only: the signing key must be an Ed25519 private key (PKCS#8 \
             `PRIVATE KEY`)"
        } else {
            "holds a `PUBLIC KEY` that is not an Ed25519 key (a key of another type or \
             curve, or a damaged file)"
        };
    }
    match OTHER_KEY_LABELS.into_iter().find(|l| has(l)) {
        Some("RSA PRIVATE KEY") => {
            "holds an RSA key: the issuer key must be Ed25519 (PKCS#8 `PRIVATE KEY`)"
        }
        Some("EC PRIVATE KEY") => {
            "holds an EC (ECDSA) key: the issuer key must be Ed25519 (PKCS#8 `PRIVATE KEY`)"
        }
        Some("OPENSSH PRIVATE KEY") => {
            "holds an OpenSSH key: convert it to PKCS#8 `PRIVATE KEY` PEM"
        }
        Some("ENCRYPTED PRIVATE KEY") => {
            "holds an encrypted key: the issuer reads unencrypted PKCS#8 `PRIVATE KEY` PEM only"
        }
        Some(_) => "holds a certificate, not a key",
        None if signing => "has no `PRIVATE KEY` PEM block",
        None => "has no `PRIVATE KEY` or `PUBLIC KEY` PEM block",
    }
}

/// The signing key of `path`, read from `pem`.
///
/// # Errors
///
/// [`KeyFileError::Invalid`] when `pem` is not an Ed25519 PKCS#8 `PRIVATE KEY`.
pub fn signing_key(config: IssuerConfig, path: &Path, pem: &str) -> Result<Issuer, KeyFileError> {
    Issuer::from_pem(config, pem).map_err(|e| KeyFileError::Invalid {
        path: path.to_owned(),
        why: invalid_why(pem, true),
        cause: Some(e.to_string()),
    })
}

/// The `kid` of the retired key in `pem` (a private or a public key) of `path`.
///
/// # Errors
///
/// [`KeyFileError::Invalid`] when `pem` holds no Ed25519 key the issuer takes.
pub fn previous_key_id(path: &Path, pem: &str) -> Result<String, KeyFileError> {
    Issuer::previous_key_id(pem).map_err(|e| KeyFileError::Invalid {
        path: path.to_owned(),
        why: invalid_why(pem, false),
        cause: Some(e.to_string()),
    })
}

/// The most a key file may hold. An Ed25519 PEM is under 200 bytes; this leaves room for
/// comments and a certificate chain someone kept beside the key, and stops a reload from
/// reading a large file someone pointed it at by mistake.
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Read one key file as text: a regular file (a link to one is fine) of at most
/// [`MAX_KEY_FILE_BYTES`]. Blocking.
pub(crate) fn read_key_file_blocking(path: &Path) -> Result<String, KeyFileError> {
    let file = std::fs::File::open(path).map_err(|e| KeyFileError::Unreadable {
        path: path.to_owned(),
        why: e.to_string(),
    })?;
    read_key_text(file, path)
}

/// [`read_key_file_blocking`] of a file already open, `path` naming it in errors.
pub(crate) fn read_key_text(file: std::fs::File, path: &Path) -> Result<String, KeyFileError> {
    use std::io::Read as _;
    let unreadable = |e: std::io::Error| KeyFileError::Unreadable {
        path: path.to_owned(),
        // The kind only: an `InvalidData` error of a file that is not UTF-8 says no more.
        why: e.to_string(),
    };
    let invalid = |why| KeyFileError::Invalid {
        path: path.to_owned(),
        why,
        cause: None,
    };
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(invalid("is not a regular file"));
    }
    let too_big = "is larger than 64 KiB, far more than a key";
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(invalid(too_big));
    }
    // Bounded again while reading, in case the file grows after the check.
    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(invalid(too_big));
    }
    String::from_utf8(bytes).map_err(|_| KeyFileError::Unreadable {
        path: path.to_owned(),
        why: "it is not UTF-8 text".into(),
    })
}

/// [`read_key_files_blocking`] off the async workers.
async fn on_blocking_pool<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, KeyFileError> + Send + 'static,
    path: &Path,
) -> Result<T, KeyFileError> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| {
        Err(KeyFileError::Unreadable {
            path,
            why: format!("the read was stopped: {e}"),
        })
    })
}

/// Read the signing key at `signing` and the retired keys at `previous` for a key reload,
/// more strictly than startup does: nothing is generated, and two files that hold the same
/// key (the signing key listed as retired too, or a retired key twice) are refused rather
/// than merged. The files are read in order and the first fault is returned.
///
/// # Errors
///
/// [`KeyFileError`]: a file that cannot be read, one that holds no key of the kind wanted,
/// or a key in two files.
pub async fn read_key_files(
    config: IssuerConfig,
    signing: &Path,
    previous: &[PathBuf],
) -> Result<Issuer, KeyFileError> {
    let (s, p) = (signing.to_path_buf(), previous.to_vec());
    on_blocking_pool(move || read_key_files_blocking(config, &s, &p), signing).await
}

/// [`read_key_files`], blocking.
///
/// # Errors
///
/// As [`read_key_files`].
pub fn read_key_files_blocking(
    config: IssuerConfig,
    signing: &Path,
    previous: &[PathBuf],
) -> Result<Issuer, KeyFileError> {
    let pem = read_key_file_blocking(signing)?;
    let issuer = signing_key(config, signing, &pem)?;
    let seen = vec![(issuer.key_id(), signing.to_path_buf())];
    trust_key_files(issuer, seen, previous)
}

/// Add the retired keys at `previous` to `issuer`, whose key an external signer holds (a keys
/// reload with `[issuer.vault]`): as [`read_key_files`], a key in two of the files is refused.
/// A file that holds one of the signer's own versions adds nothing.
///
/// # Errors
///
/// As [`read_key_files`].
pub async fn read_previous_key_files(
    issuer: Issuer,
    previous: &[PathBuf],
) -> Result<Issuer, KeyFileError> {
    let p = previous.to_vec();
    let at = previous.first().cloned().unwrap_or_default();
    on_blocking_pool(move || trust_key_files(issuer, Vec::new(), &p), &at).await
}

/// The verifying keys of the `[issuer]` section of `state`'s config file as it is now: the file
/// read again, then its key files or its external signer, by the rules of
/// `POST /admin/keys/reload` for that file (the reload may still refuse the keys for what is in
/// force), the one for a retired key that was a delegated token key among them. Nothing is installed, and only what the full rollback check reads is judged by them
/// ([`crate::rollback::FullCheck::read_issuer_keys_again_with`]).
///
/// A reconnect runs on the lease's thread, which waits on no key service: there only key files
/// are read. Every read has the time limit of a reload.
///
/// # Errors
///
/// Why the keys could not be read, or are refused, as text.
#[cfg(feature = "postgres")]
pub(crate) async fn read_again(
    state: &std::sync::Arc<crate::state::AppState>,
    when: crate::rollback::When,
) -> Result<CheckpointKeys, String> {
    use crate::external_signer::ExternalKey;
    use crate::reload_reads::{of_file, CHECK_LIMIT, READ_LIMIT};
    let path = state
        .config_path
        .clone()
        .ok_or("the server was not started from a config file")?;
    let text = state.reload_reads.text(&path).await?;
    let (file, _) = crate::config::Config::reparse_with_overrides(&text, std::env::vars_os())
        .map_err(|e| format!("{e:#}"))?;
    crate::state::check_key_source(&file.issuer)
        .and_then(|()| {
            let tenancy = state.tenancy().is_some();
            crate::external_signer::check_tenancy(&file.issuer, tenancy)
        })
        .and_then(|()| file.issuer.delegated_key_times().map(|_| ()))
        .map_err(|e| format!("{e:#}"))?;
    let sections = file.section_digests().map_err(|e| format!("{e:#}"))?;
    let differing = state.config_sections.differing(&sections);
    if let Some(section) = crate::routes::admin::IDENTITY_SECTIONS
        .into_iter()
        .find(|s| differing.iter().any(|d| d == s))
    {
        return Err(format!(
            "the file's {section} differs from the running config: it may be another server's file"
        ));
    }
    // The key files are all that is taken of them: the settings in force stay.
    let config = state
        .tenants()
        .default_tenant()
        .keys()
        .issuer
        .config()
        .clone();
    let previous = file.issuer.previous_key_paths.clone();
    // The reads are named after their files, as a reload's are.
    let key_files = (file.issuer.private_key_pem_path.iter())
        .chain(&previous)
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let issuer = match (
        ExternalKey::of(&file.issuer),
        file.issuer.private_key_pem_path.clone(),
    ) {
        (Some(key), _) => {
            let section = key.section();
            if when == crate::rollback::When::Reconnect {
                return Err(format!(
                    "a key of {section} is read again at a takeover only: restart this node"
                ));
            }
            let connecting = std::sync::Arc::clone(state);
            let issuer = state
                .reload_reads
                .within(&of_file(section, &text), CHECK_LIMIT, async move {
                    connecting
                        .blocking(move |s| {
                            // Under the limit in force: nothing of the file is installed here.
                            let tenant = crate::tenant::DEFAULT_TENANT;
                            key.issuer(config, tenant, &s.signature_limiter, &s.metrics)
                        })
                        .await
                        .map_err(|e| format!("{e:#}"))
                })
                .await
                .and_then(|connected| connected)
                .map_err(|e| format!("connecting to {section}: {e}"))?;
            state
                .reload_reads
                .within(&key_files, READ_LIMIT, async move {
                    read_previous_key_files(issuer, &previous).await
                })
                .await
                .map_err(|e| format!("reading the key files {key_files}: {e}"))?
        }
        (None, Some(signing)) => state
            .reload_reads
            .within(&key_files, READ_LIMIT, async move {
                read_key_files(config, &signing, &previous).await
            })
            .await
            .map_err(|e| format!("reading the key files {key_files}: {e}"))?,
        (None, None) => return Err("the file sets no [issuer] private_key_pem_path".to_owned()),
    }
    .map_err(|e| e.to_string())?;
    let keys = Arc::new(IssuerKeys::new(issuer).map_err(|e| format!("{e:#}"))?);
    // A delegated token key is never a key of the audit log.
    let (looking, new) = (Arc::clone(state), Arc::clone(&keys));
    let delegated = state
        .reload_reads
        .within("the delegated token keys", READ_LIMIT, async move {
            looking
                .blocking(move |s| s.delegated_keys().among_retired(&new))
                .await
                .map_err(|e| format!("{e:#}"))
        })
        .await
        .and_then(|read| read)
        .map_err(|e| format!("reading the delegated token keys: {e}"))?;
    if let Some(kid) = delegated {
        return Err(format!(
            "[issuer] previous_key_paths lists the key `{kid}`, which was a delegated token key"
        ));
    }
    Ok(keys.checkpoint_keys.clone())
}

pub(crate) fn trust_key_files(
    issuer: Issuer,
    seen: Vec<(String, PathBuf)>,
    previous: &[PathBuf],
) -> Result<Issuer, KeyFileError> {
    let mut pems = Vec::with_capacity(previous.len());
    for path in previous {
        pems.push((
            path.clone(),
            zeroize::Zeroizing::new(read_key_file_blocking(path)?),
        ));
    }
    trust_key_pems(issuer, seen, &pems)
}

/// [`trust_key_files`] of retired keys already read: each file's path and text.
pub(crate) fn trust_key_pems(
    mut issuer: Issuer,
    mut seen: Vec<(String, PathBuf)>,
    previous: &[(PathBuf, zeroize::Zeroizing<String>)],
) -> Result<Issuer, KeyFileError> {
    for (path, pem) in previous {
        let pem: &str = pem;
        let kid = previous_key_id(path, pem)?;
        if let Some((_, first)) = seen.iter().find(|(k, _)| *k == kid) {
            return Err(KeyFileError::Duplicate {
                kid,
                first: first.clone(),
                second: path.clone(),
            });
        }
        // Parsed just above, so this does not fail.
        issuer
            .trust_previous_key(pem)
            .map_err(|e| KeyFileError::Invalid {
                path: path.clone(),
                why: invalid_why(pem, false),
                cause: Some(e.to_string()),
            })?;
        seen.push((kid, path.clone()));
    }
    Ok(issuer)
}

/// Length of an Ed25519 SubjectPublicKeyInfo DER: a 12-byte prefix plus the 32-byte key.
const ED25519_SPKI_LEN: usize = 44;

/// Decode a `PUBLIC KEY` PEM to its SPKI DER bytes.
pub(crate) fn spki_der_from_pem(pem: &str) -> anyhow::Result<Vec<u8>> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = STANDARD.decode(b64)?;
    if der.len() != ED25519_SPKI_LEN {
        anyhow::bail!("not an Ed25519 SubjectPublicKeyInfo ({} bytes)", der.len());
    }
    Ok(der)
}

/// `{"keys": [ { kty: OKP, crv: Ed25519, alg: EdDSA, use: sig, kid, x } ]}` for each
/// `(kid, PUBLIC KEY PEM)`: the signing key first, then any retired keys still trusted.
pub(crate) fn jwks_from_keys(keys: &[(String, String)]) -> anyhow::Result<Value> {
    let mut out = Vec::with_capacity(keys.len());
    for (kid, pem) in keys {
        let der = spki_der_from_pem(pem)?;
        let raw = &der[ED25519_SPKI_LEN - 32..];
        out.push(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(raw),
        }));
    }
    Ok(json!({ "keys": out }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::{Issuer, IssuerConfig};

    fn issuer() -> Issuer {
        Issuer::generate(IssuerConfig {
            issuer: "i".into(),
            audience: "a".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    /// Keys built without a cap mint a root token no longer than the default: the cap is the
    /// default until set, and a request above it is cut down.
    #[test]
    fn keys_without_a_max_ttl_cap_a_root_token_at_the_default() {
        let keys = IssuerKeys::new(issuer()).unwrap();
        assert_eq!(keys.max_ttl(), time::Duration::minutes(5));
        assert_eq!(keys.root_ttl(Some(3600)), time::Duration::minutes(5));
        assert_eq!(keys.root_ttl(Some(60)), time::Duration::minutes(1));
        let keys = keys.with_max_ttl(time::Duration::minutes(30));
        assert_eq!(keys.root_ttl(None), time::Duration::minutes(5));
        assert_eq!(keys.root_ttl(Some(u64::MAX)), time::Duration::minutes(30));
    }

    #[test]
    fn jwk_x_matches_pem_key() {
        let issuer = issuer();
        let pem = issuer.public_key_pem();
        let jwks = jwks_from_keys(&issuer.trusted_public_keys()).unwrap();
        let k = &jwks["keys"][0];
        assert_eq!(k["crv"], "Ed25519");
        assert_eq!(k["kid"].as_str().unwrap(), issuer.key_id());
        assert_eq!(k["kid"].as_str().unwrap().len(), 22);
        let x = URL_SAFE_NO_PAD.decode(k["x"].as_str().unwrap()).unwrap();
        assert_eq!(x.len(), 32);
        assert_eq!(&spki_der_from_pem(&pem).unwrap()[12..], &x[..]);
        assert!(jwks_from_keys(&[(
            "k".into(),
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----".into()
        )])
        .is_err());
    }

    #[test]
    fn jwks_lists_current_then_retired_keys() {
        let old = issuer();
        let mut new = issuer();
        new.trust_previous_key(&old.public_key_pem()).unwrap();
        let jwks = jwks_from_keys(&new.trusted_public_keys()).unwrap();
        let kids: Vec<&str> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap())
            .collect();
        assert_eq!(kids, [new.key_id(), old.key_id()]);
    }

    /// The strict reading of a reload: a signing key and retired keys in order; a key in two
    /// files, a public key as the signing key, a file of another kind and a missing file are
    /// each refused with the file named and its content never quoted.
    #[tokio::test]
    async fn read_key_files_is_strict() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let (a, b) = (issuer(), issuer());
        std::fs::write(p("a.pem"), a.private_key_pem()).unwrap();
        std::fs::write(p("a.pub"), a.public_key_pem()).unwrap();
        std::fs::write(p("b.pem"), b.private_key_pem()).unwrap();
        std::fs::write(p("junk.pem"), "secret-junk").unwrap();
        let cfg = || a.config().clone();

        let got = read_key_files(cfg(), &p("b.pem"), &[p("a.pub")])
            .await
            .unwrap();
        let keys = IssuerKeys::new(got).unwrap();
        assert_eq!(keys.kids(), [b.key_id(), a.key_id()]);
        assert_eq!(kids_of(&keys.audit_jwks), keys.kids());
        assert_eq!(
            keys.jwks(OffsetDateTime::now_utc()).unwrap(),
            keys.audit_jwks
        );
        assert_eq!(keys.generation(), 0);

        let err = read_key_files(cfg(), &p("b.pem"), &[p("a.pem"), p("a.pub")])
            .await
            .unwrap_err();
        assert_eq!(
            err,
            KeyFileError::Duplicate {
                kid: a.key_id(),
                first: p("a.pem"),
                second: p("a.pub"),
            }
        );
        let err = read_key_files(cfg(), &p("b.pem"), &[p("b.pem")])
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Duplicate { .. }), "{err}");
        let err = read_key_files(cfg(), &p("a.pub"), &[]).await.unwrap_err();
        assert!(err.to_string().contains("public key only"), "{err}");
        let err = read_key_files(cfg(), &p("b.pem"), &[p("junk.pem")])
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Invalid { .. }), "{err}");
        assert!(err.to_string().contains("junk.pem"), "{err}");
        assert!(!err.to_string().contains("secret-junk"), "{err}");
        let err = read_key_files(cfg(), &p("nope.pem"), &[])
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Unreadable { .. }), "{err}");
    }

    /// A directory, a file over 64 KiB and a file that is not UTF-8 are refused before any
    /// parsing, and a damaged key keeps the parser's reason without quoting the file.
    #[tokio::test]
    async fn read_key_files_refuses_what_is_not_a_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let a = issuer();
        std::fs::write(p("a.pem"), a.private_key_pem()).unwrap();
        let mut big = a.private_key_pem();
        big.push_str(&"#".repeat(usize::try_from(MAX_KEY_FILE_BYTES).unwrap()));
        std::fs::write(p("big.pem"), big).unwrap();
        std::fs::write(p("bin.pem"), [0xff, 0xfe, 0x00]).unwrap();
        std::fs::write(
            p("bad64.pem"),
            "-----BEGIN PRIVATE KEY-----\nsecret!!\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let cfg = || a.config().clone();

        let err = read_key_files(cfg(), dir.path(), &[]).await.unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = read_key_files(cfg(), &p("a.pem"), &[p("big.pem")])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, KeyFileError::Invalid { path, .. } if *path == p("big.pem")),
            "{err}"
        );
        assert!(err.to_string().contains("64 KiB"), "{err}");
        let err = read_key_files(cfg(), &p("bin.pem"), &[]).await.unwrap_err();
        assert!(matches!(err, KeyFileError::Unreadable { .. }), "{err}");
        let err = read_key_files(cfg(), &p("bad64.pem"), &[])
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("(key error: invalid PEM base64)"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }

    fn kids_of(jwks: &Value) -> Vec<String> {
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_string())
            .collect()
    }

    /// A swap moves to the next generation; a snapshot taken before keeps the old keys.
    #[test]
    fn a_swap_keeps_earlier_snapshots() {
        let (a, b) = (issuer(), issuer());
        let (ka, kb) = (a.key_id(), b.key_id());
        let shared = SharedKeys::new(IssuerKeys::new(a).unwrap());
        let before = shared.snapshot();
        let old = shared.swap(
            IssuerKeys::new(b).unwrap(),
            &crate::cluster::Changing::for_tests(),
        );
        assert_eq!(old.issuer.key_id(), ka);
        assert_eq!(before.issuer.key_id(), ka);
        assert_eq!(shared.snapshot().issuer.key_id(), kb);
        assert_eq!(shared.snapshot().generation(), 1);
        assert!(!format!("{shared:?}").contains("PRIVATE"));
    }

    /// A verifier made of the published document alone takes what a delegated key signed, one hop
    /// on too, and nothing that the issuer key signed. A set that is read once the key is past
    /// its time takes neither.
    #[test]
    fn a_verifier_of_the_published_set_takes_the_tokens_of_delegated_keys() {
        use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
        let start = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let at = |s: i64| start + time::Duration::seconds(s);
        let authority = issuer();
        let same = Issuer::from_pem(authority.config().clone(), &authority.private_key_pem());
        let mut iss = same.unwrap().with_delegated_tokens();
        let key = Arc::new(attenuo_token::DelegatedKey::generate().unwrap());
        let certificate = iss
            .certify(&key, "default", "node", at(0), at(600), at(900))
            .unwrap();
        iss.use_delegated_key(key, &certificate, "default", at(0))
            .unwrap();
        let keys = IssuerKeys::new(iss)
            .unwrap()
            .with_certificates(vec![certificate], time::Duration::seconds(60));
        let caps = || CapabilitySet::from_iter([Capability::new("github", "*")]);
        let root = |issuer: &Issuer| {
            let user = OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: at(0),
                attributes: Default::default(),
            };
            let token = issuer.issue_root(user, AgentId::new("planner"), caps(), None, at(1));
            token.unwrap().token
        };
        let mine = root(&keys.issuer);
        let child = keys
            .issuer
            .exchange(&mine, AgentId::new("coder"), caps(), None, at(2))
            .unwrap()
            .token;
        let reader = |now| {
            let set: Value = serde_json::from_slice(&keys.jwks_body(now).unwrap()).unwrap();
            Verifier::from_jwks("i", "a", 4, &set).unwrap()
        };
        let now = reader(at(3));
        for token in [&mine, &child] {
            now.verify(token, at(3)).unwrap();
        }
        assert!(now.verify(&root(&authority), at(3)).is_err());
        assert!(reader(at(900)).verify(&mine, at(3)).is_err());
    }

    /// The JWK Set of an issuer with delegated keys is the token set at the time asked for, and
    /// says how long it may be kept; its certificates are those of the keys in it. The audit set
    /// stays the issuer key's.
    #[test]
    fn delegated_keys_are_listed_and_certified_until_their_time() {
        let start = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let at = |s: i64| start + time::Duration::seconds(s);
        let mut iss = issuer().with_delegated_tokens();
        let certify = |iss: &Issuer, until: i64| {
            let key = attenuo_token::DelegatedKey::generate().unwrap();
            iss.certify(&key, "default", "node", at(0), at(100), at(until))
                .unwrap()
        };
        let (short, long) = (certify(&iss, 200), certify(&iss, 1_000));
        for c in [&short, &long] {
            iss.trust_delegated_key(c, "default", &[]).unwrap();
        }
        let authority = iss.key_id();
        let keys = IssuerKeys::new(iss)
            .unwrap()
            .with_certificates(vec![short.clone(), long.clone()], at(300) - at(0));
        assert_eq!(keys.kids(), std::slice::from_ref(&authority));
        assert_eq!(kids_of(&keys.audit_jwks), [authority]);
        for (now, listed, age) in [
            (0, vec![&short, &long], 150),
            (199, vec![&short, &long], 1),
            (200, vec![&long], 150),
            (999, vec![&long], 1),
            (1_000, vec![], 150),
        ] {
            let kids: Vec<&String> = listed.iter().map(|c| &c.kid).collect();
            let jwks = kids_of(&keys.jwks(at(now)).unwrap());
            assert_eq!(jwks.iter().collect::<Vec<_>>(), kids, "{now}");
            assert_eq!(keys.certificates(at(now)), listed, "{now}");
            let max_age = keys.jwks_max_age(at(now)).unwrap();
            assert_eq!(max_age.whole_seconds(), age, "{now}");
        }
        // The body that is served is the set of its second, made once for all who ask in it.
        let body = |ms: i64| {
            let now = at(0) + time::Duration::milliseconds(ms);
            let body = keys.jwks_body(now).unwrap();
            let set: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(set, keys.jwks(now).unwrap(), "{ms}");
            body
        };
        let (first, again, next) = (body(199_000), body(199_999), body(200_000));
        assert_eq!(first.as_ptr(), again.as_ptr());
        assert_ne!(first, next);
        assert_eq!(
            body(199_999),
            first,
            "a clock that goes back has the set of then"
        );
        // Without delegated keys nothing is said, as before.
        let direct = IssuerKeys::new(issuer()).unwrap();
        assert_eq!(direct.jwks_max_age(start), None);
        assert!(direct.certificates(start).is_empty());
    }
}
