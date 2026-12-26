//! The issuer's own keys: the signing key and the verifying set, held as one snapshot
//! ([`SharedKeys`]) that `POST /admin/keys/reload` swaps in whole, the JWK Set of the public
//! keys (RFC 7517; `OKP` keys per RFC 8037, and `EC` ones) served at
//! `GET /.well-known/jwks.json`, and the strict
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
//! [`IssuerKeys::checkpoint_keys`] and [`IssuerKeys::audit_kids`] of the second. So has an issuer
//! with `[issuer] previous_audit_key_paths`, whose keys verify the audit log and no token, and one
//! with a P-256 key in `previous_key_paths` (ADR-0047), which verifies tokens and no audit log.
//! With any other issuer both are the same. A delegated key is listed until a time of its own, so the JWK
//! Set is of a time ([`IssuerKeys::jwks`]), and so is the document with the keys of the audit log
//! ([`IssuerKeys::audit_keys`]). What is served is made once for every second it is asked for in
//! (`IssuerKeys::jwks_body`, `IssuerKeys::audit_keys_body`).
//!
//! `kid`s are asked for by what they are for: [`IssuerKeys::audit_kids`] (what verifies the audit
//! log), [`IssuerKeys::token_config_kids`] (what the config trusts for tokens) and
//! [`IssuerKeys::all_kids`] (every key of the issuer, for "is this key somebody else's").
//!
//! Two uses of the startup private key do not follow, until a restart: the key of the DPoP
//! nonces (`[token] dpop_nonce`) and of the subject digests (`[telemetry]`,
//! `[logging] redact_subjects`). Neither is published or checked by anyone else; re-keying
//! them on a reload would refuse every nonce handed out before it and break the join of logs
//! and traces by digest.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_audit::CheckpointKeys;
use attenuo_token::{Issuer, IssuerConfig, KeyAlgorithm, KeyCertificate, Verifier, VerifyingKey};
use axum::body::Bytes;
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
    /// The body of the JWK Set ([`jwks_body`](Self::jwks_body)). It goes with these keys at a
    /// swap.
    served: OfSecond,
    /// The same for the keys of the audit log ([`audit_keys_body`](Self::audit_keys_body)).
    served_audit: OfSecond,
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

/// The body of a document made last, and the second it is of.
#[derive(Default)]
struct OfSecond(Mutex<Option<(i64, Bytes)>>);

impl OfSecond {
    /// The body of the second `now` is in: the one there is, or what `make` gives. Every time in
    /// these documents is a whole second, so nothing in one ends before that. Whoever asks for a
    /// document over and over has it made once a second.
    fn body(
        &self,
        now: OffsetDateTime,
        make: impl FnOnce() -> anyhow::Result<Value>,
    ) -> anyhow::Result<Bytes> {
        let second = now.unix_timestamp();
        let mut served = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, body)) = served.as_ref().filter(|(of, _)| *of == second) {
            return Ok(body.clone());
        }
        let body = Bytes::from(serde_json::to_vec(&make()?)?);
        *served = Some((second, body.clone()));
        Ok(body)
    }
}

/// How the delegated token keys of an [`IssuerKeys`] are published.
struct PublishedKeys {
    certificates: Vec<KeyCertificate>,
    publish_ahead: time::Duration,
}

/// The name of the format of [`IssuerKeys::certificates`], its `format` member. A change that a
/// reader of this one could take wrongly gets another name.
pub const KEY_CERTIFICATES_FORMAT: &str = "attenuo-key-certificates-v1";

/// The name of the format of [`IssuerKeys::audit_keys`], its `format` member. A change that a
/// reader of this one could take wrongly gets another name.
pub const AUDIT_KEYS_FORMAT: &str = "attenuo-audit-keys-v1";

/// The key sources of an [`IssuerKeys`], as the configuration named them (after environment
/// overrides): what an agents reload compares the file with, to tell that the keys there are
/// not the keys in force.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPaths {
    /// `[issuer] private_key_pem_path` (none for an ephemeral key or an external signer).
    pub signing: Option<PathBuf>,
    /// `[issuer] previous_key_paths`.
    pub previous: Vec<PathBuf>,
    /// `[issuer] previous_audit_key_paths`.
    pub previous_audit: Vec<PathBuf>,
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
            previous_audit: config.previous_audit_key_paths.clone(),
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
            .field("verifying_kids", &self.all_kids())
            .field("token_kid", &self.issuer.token_key_id())
            .finish_non_exhaustive()
    }
}

impl IssuerKeys {
    /// The verifier, audit JWK Set and checkpoint keys of `issuer`.
    ///
    /// # Errors
    ///
    /// When the keys of `issuer` do not go together ([`Issuer::check_keys`]). When a JWK Set
    /// cannot be built from them, which their types do not allow in practice.
    pub fn new(issuer: Issuer) -> anyhow::Result<Self> {
        issuer.check_keys()?;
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
            served: OfSecond::default(),
            served_audit: OfSecond::default(),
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
    /// clock shows the same second.
    ///
    /// # Errors
    ///
    /// As [`jwks`](Self::jwks).
    pub(crate) fn jwks_body(&self, now: OffsetDateTime) -> anyhow::Result<Bytes> {
        self.served.body(now, || self.jwks(now))
    }

    /// The keys that verify the audit log, as `GET /.well-known/attenuo-audit-keys.json` gives
    /// them at `now`: `keys` is [`audit_jwks`](Self::audit_jwks), the one that signs the log
    /// first, so the document is a JWK Set that every reader of one takes. `authorities` are the
    /// keys that signed the [`certificates`](Self::certificates) of the delegated keys at `now`.
    /// They are apart because such a key says who may sign tokens, and vouches for no audit log
    /// unless it is in `keys` too. Empty when no delegated key is in the JWK Set.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn audit_keys(&self, now: OffsetDateTime) -> anyhow::Result<Value> {
        let certified_by: BTreeSet<&str> = self
            .certificates(now)
            .into_iter()
            .map(|c| c.certified_by.as_str())
            .collect();
        let authorities: Vec<Value> = self
            .issuer
            .issuer_public_keys()
            .iter()
            .filter(|key| certified_by.contains(key.kid().as_str()))
            .map(VerifyingKey::to_jwk)
            .collect();
        Ok(json!({
            "format": AUDIT_KEYS_FORMAT,
            "keys": self.audit_jwks["keys"],
            "authorities": authorities,
        }))
    }

    /// The `/.well-known/attenuo-audit-keys.json` body at `now`: [`audit_keys`](Self::audit_keys),
    /// kept as [`jwks_body`](Self::jwks_body) is.
    ///
    /// # Errors
    ///
    /// As [`audit_keys`](Self::audit_keys).
    pub(crate) fn audit_keys_body(&self, now: OffsetDateTime) -> anyhow::Result<Bytes> {
        self.served_audit.body(now, || self.audit_keys(now))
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

    /// The `kid` of every key the audit log is checked with, the one that signs it first. Those
    /// of `[issuer] previous_audit_key_paths` are among them. Never ask it whether a token
    /// verifies, nor whether a key is one of this issuer's.
    pub fn audit_kids(&self) -> Vec<String> {
        self.issuer
            .trusted_public_keys()
            .into_iter()
            .map(|(kid, _)| kid)
            .collect()
    }

    /// The `kid`s that the config trusts for tokens: the issuer key first, then the retired ones
    /// of `previous_key_paths` and of the key service. With delegated keys these are the keys
    /// that may have certified one, and the P-256 ones, which certify none. A key for the audit
    /// log only is never among them.
    pub fn token_config_kids(&self) -> Vec<String> {
        let keys = self.issuer.issuer_public_keys();
        keys.iter().map(VerifyingKey::kid).collect()
    }

    /// The `kid` of every key of this issuer, whatever it is for, each once and the issuer key
    /// first: those of [`token_config_kids`](Self::token_config_kids), then what
    /// [`audit_kids`](Self::audit_kids) has besides. Whether a key is somebody else's is asked of
    /// these. The delegated keys are not among them.
    pub fn all_kids(&self) -> Vec<String> {
        let mut kids = self.token_config_kids();
        for kid in self.audit_kids() {
            if !kids.contains(&kid) {
                kids.push(kid);
            }
        }
        kids
    }

    /// The `[issuer]` list that names the retired key `kid`, for a message.
    pub(crate) fn list_of(&self, kid: &str) -> &'static str {
        if self.token_config_kids().iter().any(|k| k == kid) {
            "previous_key_paths"
        } else {
            "previous_audit_key_paths"
        }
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
    /// A file of `[issuer] previous_audit_key_paths` holds another version of the issuer key,
    /// which the key service lists and which verifies tokens: `key_duplicate`.
    AuditKeyInUse {
        /// The key's `kid`.
        kid: String,
        /// The file.
        path: PathBuf,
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
            Self::AuditKeyInUse { kid, path } => write!(
                f,
                "the key file {} of [issuer] previous_audit_key_paths holds another version of \
                 the issuer key (kid `{kid}`), which verifies tokens and the audit log: leave the \
                 version out of the section of the key service, or take the file out of the list",
                path.display()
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

/// Which keys a list of retired keys takes, in files that hold a `PUBLIC KEY` or an Ed25519
/// `PRIVATE KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    /// `[issuer] previous_key_paths`: a key that signed tokens, Ed25519 or P-256.
    Tokens,
    /// The same with tenancy on, and the `previous` directory of a tenant: Ed25519 only.
    TenantTokens,
    /// `[issuer] previous_audit_key_paths`: a key that signed the audit log, so an Ed25519 one.
    Audit,
}

/// The object identifier of the curve P-256 (`prime256v1`), in DER.
const P256_OID: [u8; 10] = [6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];

/// Does a `PRIVATE KEY` or `EC PRIVATE KEY` block of `pem` name the curve P-256? Only the block of
/// the key is read: OpenSSL can write others before it (`EC PARAMETERS`), and lines of text.
fn names_p256(pem: &str) -> bool {
    use base64::Engine as _;
    ["PRIVATE KEY", "EC PRIVATE KEY"].into_iter().any(|label| {
        let Some((body, _)) = pem
            .split_once(&format!("-----BEGIN {label}-----"))
            .and_then(|(_, rest)| rest.split_once(&format!("-----END {label}-----")))
        else {
            return false;
        };
        // Overwritten after use, and with room for all of it, so that it is never moved.
        let mut b64 = zeroize::Zeroizing::new(String::with_capacity(body.len()));
        b64.extend(body.chars().filter(|c| !c.is_whitespace()));
        let der = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes());
        der.is_ok_and(|der| {
            let der = zeroize::Zeroizing::new(der);
            der.windows(P256_OID.len()).any(|w| w == P256_OID)
        })
    })
}

/// Why `pem` holds no key the issuer takes, given that parsing it as one failed: as the signing
/// key, or as a retired one of a list that `takes` some.
fn invalid_why(pem: &str, takes: Option<Takes>) -> &'static str {
    let has = |label: &str| pem.contains(&format!("-----BEGIN {label}-----"));
    let signing = takes.is_none();
    if (has("PRIVATE KEY") || has("EC PRIVATE KEY")) && names_p256(pem) {
        return match takes {
            None => {
                "holds a P-256 key, which is of another type or curve than a signing key in a \
                 file: that is an Ed25519 key (PKCS#8 `PRIVATE KEY`)"
            }
            Some(Takes::Tokens) => P256_PRIVATE_HALF,
            Some(Takes::TenantTokens) => P256_WITH_TENANCY,
            Some(Takes::Audit) => P256_FOR_THE_LOG,
        };
    }
    if has("PRIVATE KEY") {
        return "holds a `PRIVATE KEY` that is not an Ed25519 PKCS#8 key (a key of another \
                type or curve, or a damaged file)";
    }
    if has("PUBLIC KEY") {
        return if signing {
            "holds a public key only: the signing key must be an Ed25519 private key (PKCS#8 \
             `PRIVATE KEY`)"
        } else if takes == Some(Takes::Tokens) {
            "holds a `PUBLIC KEY` that is not an Ed25519 or P-256 key as it is read here (a key of \
             another type or curve, a P-256 key with a compressed point or with the parameters \
             of its curve in place of the name, or a damaged file)"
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
        why: invalid_why(pem, None),
        cause: Some(e.to_string()),
    })
}

/// The `kid` of the retired key in `pem` (a private or a public key) of `path`, a file of a list
/// that `takes` such keys.
///
/// A public key does not hide a private one beside it that has no place in a file: that of a P-256
/// key, and one encrypted in the traditional form, which no Ed25519 key has. An `ENCRYPTED PRIVATE
/// KEY` block does not say the kind of its key: beside a P-256 public key it is refused as the
/// other half, and beside an Ed25519 public key it is passed over, as it has always been.
///
/// # Errors
///
/// [`KeyFileError::Invalid`] when `pem` holds no key that the list takes, or such a private key.
pub fn previous_key_id(path: &Path, pem: &str, takes: Takes) -> Result<String, KeyFileError> {
    let invalid = |why, cause| KeyFileError::Invalid {
        path: path.to_owned(),
        why,
        cause,
    };
    if names_p256(pem) {
        return Err(invalid(invalid_why(pem, Some(takes)), None));
    }
    if encrypted_in_the_traditional_form(pem) {
        return Err(invalid(ENCRYPTED_PRIVATE_HALF, None));
    }
    let key = Issuer::previous_key(pem)
        .map_err(|e| invalid(invalid_why(pem, Some(takes)), Some(e.to_string())))?;
    // Private keys of which the curve is not told above. Beside a P-256 public key, one of them is
    // taken to be its other half.
    let private = [
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ]
    .iter()
    .any(|label| pem.contains(&format!("-----BEGIN {label}-----")));
    match (key.algorithm(), takes) {
        (KeyAlgorithm::Es256, Takes::Tokens) if private => Err(invalid(P256_PRIVATE_HALF, None)),
        (KeyAlgorithm::Es256, Takes::TenantTokens) => Err(invalid(P256_WITH_TENANCY, None)),
        (KeyAlgorithm::Es256, Takes::Audit) => Err(invalid(P256_FOR_THE_LOG, None)),
        _ => Ok(key.kid()),
    }
}

/// Does `pem` hold a key encrypted in the traditional form of OpenSSL (`Proc-Type: 4,ENCRYPTED`
/// under the `BEGIN` line)?
fn encrypted_in_the_traditional_form(pem: &str) -> bool {
    pem.lines()
        .filter_map(|line| line.trim().strip_prefix("Proc-Type:"))
        .any(|kind| kind.contains("ENCRYPTED"))
}

/// Why [`Takes::Tokens`] takes no P-256 private key.
const P256_PRIVATE_HALF: &str =
    "holds the private half of a P-256 key: list its public half (a `PUBLIC KEY` PEM), which is \
     all that verifying takes";

/// Why no list takes a file with a private key that is encrypted in the traditional form.
const ENCRYPTED_PRIVATE_HALF: &str =
    "holds an encrypted private key: take it out of the file, a retired key needs only its public \
     half (a `PUBLIC KEY` PEM)";

/// Why [`Takes::TenantTokens`] takes no P-256 key.
const P256_WITH_TENANCY: &str =
    "holds a P-256 key: with tenancy on, only Ed25519 keys can be listed as retired keys, so take \
     this one out";

/// Why [`Takes::Audit`] takes no P-256 key.
const P256_FOR_THE_LOG: &str =
    "holds a P-256 key, which signs tokens and never the audit log (a key of the log is an \
     Ed25519 key, not one of another type or curve): take it out of this list. With tenancy off, \
     [issuer] previous_key_paths takes its public half";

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

/// The files of the retired keys that `[issuer]` names. Both lists travel together, so that no
/// reader of one forgets the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetiredKeyFiles {
    /// `previous_key_paths`: keys that verify tokens and, but for a P-256 key, the audit log.
    pub previous: Vec<PathBuf>,
    /// `previous_audit_key_paths`: keys that verify the audit log only.
    pub audit: Vec<PathBuf>,
    /// Whether tenancy is on. No P-256 key is taken then.
    pub tenancy: bool,
}

impl RetiredKeyFiles {
    /// The files `config` names, for a server with `tenancy` on or off.
    pub fn of(config: &crate::config::IssuerSection, tenancy: bool) -> Self {
        Self {
            previous: config.previous_key_paths.clone(),
            audit: config.previous_audit_key_paths.clone(),
            tenancy,
        }
    }

    /// Which keys `previous` takes.
    pub(crate) fn takes(&self) -> Takes {
        if self.tenancy {
            Takes::TenantTokens
        } else {
            Takes::Tokens
        }
    }

    /// Every file, in the order it is read.
    pub(crate) fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.previous.iter().chain(&self.audit)
    }
}

/// Read the signing key at `signing` and the retired keys of `retired` for a key reload,
/// more strictly than startup does: nothing is generated, and two files that hold the same
/// key (the signing key listed as retired too, or a retired key twice) are refused rather
/// than merged. The signing key may be in the list for the audit log. The files are read in
/// order and the first fault is returned.
///
/// # Errors
///
/// [`KeyFileError`]: a file that cannot be read, one that holds no key of the kind wanted,
/// or a key in two files.
pub async fn read_key_files(
    config: IssuerConfig,
    signing: &Path,
    retired: &RetiredKeyFiles,
) -> Result<Issuer, KeyFileError> {
    let (s, p) = (signing.to_path_buf(), retired.clone());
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
    retired: &RetiredKeyFiles,
) -> Result<Issuer, KeyFileError> {
    let pem = read_key_file_blocking(signing)?;
    let issuer = signing_key(config, signing, &pem)?;
    let seen = vec![(issuer.key_id(), signing.to_path_buf())];
    trust_key_files(issuer, seen, retired)
}

/// Add the retired keys of `retired` to `issuer`, whose key an external signer holds (a keys
/// reload with `[issuer.vault]`): as [`read_key_files`], a key in two of the files is refused.
/// A file of `previous_key_paths` that holds one of the signer's own versions adds nothing.
///
/// # Errors
///
/// As [`read_key_files`].
pub async fn read_previous_key_files(
    issuer: Issuer,
    retired: &RetiredKeyFiles,
) -> Result<Issuer, KeyFileError> {
    let p = retired.clone();
    let at = retired.paths().next().cloned().unwrap_or_default();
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
    crate::issuer_load::check_key_source(&file.issuer)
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
    let retired = RetiredKeyFiles::of(&file.issuer, state.tenancy().is_some());
    // The reads are named after their files, as a reload's are.
    let key_files = (file.issuer.private_key_pem_path.iter())
        .chain(retired.paths())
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
                    read_previous_key_files(issuer, &retired).await
                })
                .await
                .map_err(|e| format!("reading the key files {key_files}: {e}"))?
        }
        (None, Some(signing)) => state
            .reload_reads
            .within(&key_files, READ_LIMIT, async move {
                read_key_files(config, &signing, &retired).await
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
            "[issuer] {} lists the key `{kid}`, which was a delegated token key",
            keys.list_of(&kid)
        ));
    }
    Ok(keys.checkpoint_keys.clone())
}

/// The keys of `retired` added to `issuer`. `seen` is what the signing key is read from.
fn trust_key_files(
    issuer: Issuer,
    seen: Vec<(String, PathBuf)>,
    retired: &RetiredKeyFiles,
) -> Result<Issuer, KeyFileError> {
    let mut pems = Vec::with_capacity(retired.previous.len());
    for path in &retired.previous {
        pems.push((
            path.clone(),
            zeroize::Zeroizing::new(read_key_file_blocking(path)?),
        ));
    }
    let issuer = trust_key_pems(issuer, seen, &pems, retired.takes())?;
    if retired.audit.is_empty() {
        return Ok(issuer);
    }
    let kid_of = |(path, pem): &(PathBuf, zeroize::Zeroizing<String>)| {
        Ok((previous_key_id(path, pem, retired.takes())?, path.clone()))
    };
    let listed = pems.iter().map(kid_of).collect::<Result<_, _>>()?;
    trust_audit_key_files(issuer, listed, &retired.audit)
}

/// The keys of the files at `audit` (`[issuer] previous_audit_key_paths`) added to `issuer`: they
/// verify the audit log and no token. The same at a start and at a reload. `listed` has the `kid`
/// of each file of `previous_key_paths`. The issuer key may be in one of the files: it is the
/// issuer key all the same.
///
/// # Errors
///
/// [`KeyFileError`]: a file that cannot be read or holds no Ed25519 key, a key that is in two of
/// the files of both lists, or another version of the issuer key.
pub(crate) fn trust_audit_key_files(
    mut issuer: Issuer,
    mut listed: Vec<(String, PathBuf)>,
    audit: &[PathBuf],
) -> Result<Issuer, KeyFileError> {
    for path in audit {
        let pem = zeroize::Zeroizing::new(read_key_file_blocking(path)?);
        let kid = previous_key_id(path, &pem, Takes::Audit)?;
        if let Some((_, first)) = listed.iter().find(|(k, _)| *k == kid) {
            return Err(KeyFileError::Duplicate {
                kid,
                first: first.clone(),
                second: path.clone(),
            });
        }
        // The key was parsed just above, and no delegated key is known yet: what is left is a
        // version of the issuer key that the key service gave.
        if issuer.trust_previous_audit_key(&pem).is_err() {
            return Err(KeyFileError::AuditKeyInUse {
                kid,
                path: path.clone(),
            });
        }
        listed.push((kid, path.clone()));
    }
    Ok(issuer)
}

/// The retired keys of `previous`, already read (each file's path and text), added to `issuer`:
/// they verify tokens and the audit log, but a P-256 key, where the list `takes` one, tokens only.
pub(crate) fn trust_key_pems(
    mut issuer: Issuer,
    mut seen: Vec<(String, PathBuf)>,
    previous: &[(PathBuf, zeroize::Zeroizing<String>)],
    takes: Takes,
) -> Result<Issuer, KeyFileError> {
    for (path, pem) in previous {
        let pem: &str = pem;
        let kid = previous_key_id(path, pem, takes)?;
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
                why: invalid_why(pem, Some(takes)),
                cause: Some(e.to_string()),
            })?;
        seen.push((kid, path.clone()));
    }
    Ok(issuer)
}

/// `{"keys": [ ... ]}` with the [`VerifyingKey::to_jwk`] of each `(kid, PUBLIC KEY PEM)`, as the
/// issuer lists them: the signing key first, then any retired keys still trusted.
pub(crate) fn jwks_from_keys(keys: &[(String, String)]) -> anyhow::Result<Value> {
    let mut out = Vec::with_capacity(keys.len());
    for (_, pem) in keys {
        out.push(VerifyingKey::from_public_pem(pem)?.to_jwk());
    }
    Ok(json!({ "keys": out }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::testing::{Es256Key, Es256Signer};
    use attenuo_token::{Issuer, IssuerConfig};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;

    fn issuer() -> Issuer {
        Issuer::generate(IssuerConfig {
            issuer: "i".into(),
            audience: "a".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    /// The files of `previous_key_paths`, with none for the audit log only.
    fn retired(previous: &[PathBuf]) -> RetiredKeyFiles {
        RetiredKeyFiles {
            previous: previous.to_vec(),
            ..Default::default()
        }
    }

    /// The public documents of an Ed25519 key and a retired one, to the byte: a deployment that
    /// keeps its Ed25519 key publishes what it published before there was another kind of key.
    #[test]
    fn the_documents_of_ed25519_keys_are_what_they_were() {
        let pem = |seed: u8| {
            let head = [
                0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
            ];
            let body = STANDARD.encode([&head[..], &[seed; 32]].concat());
            format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
        };
        let mut iss = Issuer::from_pem(issuer().config().clone(), &pem(7)).unwrap();
        iss.trust_previous_key(&pem(8)).unwrap();
        let raw = |seed: u8| {
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let raw: [u8; 32] = ring::signature::KeyPair::public_key(&pair)
                .as_ref()
                .try_into()
                .unwrap();
            raw
        };
        let entry = |seed: u8| {
            let (kid, x) = (
                Issuer::public_key_id(raw(seed)),
                URL_SAFE_NO_PAD.encode(raw(seed)),
            );
            format!(
                r#"{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"{kid}","x":"{x}"}}"#
            )
        };
        let list = format!("[{},{}]", entry(7), entry(8));
        let keys = IssuerKeys::new(iss).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            keys.jwks_body(now).unwrap(),
            format!(r#"{{"keys":{list}}}"#).as_bytes()
        );
        assert_eq!(
            keys.audit_keys_body(now).unwrap(),
            format!(r#"{{"format":"attenuo-audit-keys-v1","keys":{list},"authorities":[]}}"#)
                .as_bytes()
        );
    }

    /// A P-256 public key in `previous_key_paths` verifies tokens: it is in the JWK Set, after the
    /// signing key, and in no set of the audit log.
    #[tokio::test]
    async fn a_p256_key_joins_the_jwks_and_no_audit_set() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let (own, old, p256) = (issuer(), issuer(), Es256Key::generate());
        std::fs::write(p("own.pem"), own.private_key_pem()).unwrap();
        std::fs::write(p("old.pub"), old.public_key_pem()).unwrap();
        std::fs::write(p("p256.pub"), p256.public().to_public_pem()).unwrap();
        let files = retired(&[p("p256.pub"), p("old.pub")]);
        let read = read_key_files(own.config().clone(), &p("own.pem"), &files).await;
        let keys = IssuerKeys::new(read.unwrap()).unwrap();

        let kid = p256.public().kid();
        let token_kids = [own.key_id(), kid.clone(), old.key_id()];
        assert_eq!(keys.token_config_kids(), token_kids);
        assert_eq!(keys.all_kids(), token_kids);
        assert_eq!(keys.audit_kids(), [own.key_id(), old.key_id()]);
        assert_eq!(kids_of(&keys.audit_jwks), keys.audit_kids());
        assert_eq!(keys.checkpoint_keys.kids().count(), 2);
        assert_eq!(keys.list_of(&kid), "previous_key_paths");

        let now = OffsetDateTime::UNIX_EPOCH;
        let jwks: Value = serde_json::from_slice(&keys.jwks_body(now).unwrap()).unwrap();
        assert_eq!(kids_of(&jwks), token_kids);
        let coordinate = |at: usize| URL_SAFE_NO_PAD.encode(&p256.point()[at..at + 32]);
        assert_eq!(
            jwks["keys"][1],
            json!({
                "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                "x": coordinate(1), "y": coordinate(33),
            })
        );
        let audit = keys.audit_keys(now).unwrap();
        assert_eq!(kids_of(&audit), keys.audit_kids());
        assert!(!audit.to_string().contains(&kid), "{audit}");
    }

    /// Where a P-256 key is refused, and what is said: as the signing key, its private half as a
    /// retired one, in the list for the audit log, and with tenancy on.
    #[tokio::test]
    async fn a_p256_key_is_refused_where_it_does_not_belong() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let own = issuer();
        std::fs::write(p("own.pem"), own.private_key_pem()).unwrap();
        let public = Es256Key::generate().public().to_public_pem();
        std::fs::write(p("p256.pub"), public).unwrap();
        // The two forms OpenSSL writes a private key in: PKCS#8, and SEC 1, which is what is in it.
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let pem = |label: &str, der: &[u8]| {
            let body = STANDARD.encode(der);
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        std::fs::write(p("p256.pem"), pem("PRIVATE KEY", pkcs8.as_ref())).unwrap();
        let sec1 = [&[0xa0, 10][..], &P256_OID, &pkcs8.as_ref()[36..68]].concat();
        std::fs::write(p("sec1.pem"), pem("EC PRIVATE KEY", &sec1)).unwrap();

        let audit = |files: &[PathBuf]| RetiredKeyFiles {
            audit: files.to_vec(),
            ..Default::default()
        };
        let tenancy = |files: RetiredKeyFiles| RetiredKeyFiles {
            tenancy: true,
            ..files
        };
        let list = |file: &str| retired(&[p(file)]);
        let none = retired(&[]);
        for (signing, files, file, says) in [
            (
                "p256.pem",
                none.clone(),
                "p256.pem",
                "that is an Ed25519 key",
            ),
            (
                "sec1.pem",
                none.clone(),
                "sec1.pem",
                "that is an Ed25519 key",
            ),
            (
                "p256.pub",
                none,
                "p256.pub",
                "must be an Ed25519 private key",
            ),
            (
                "own.pem",
                list("p256.pem"),
                "p256.pem",
                "list its public half",
            ),
            (
                "own.pem",
                list("sec1.pem"),
                "sec1.pem",
                "list its public half",
            ),
            (
                "own.pem",
                audit(&[p("p256.pub")]),
                "p256.pub",
                "signs tokens and never the audit log",
            ),
            (
                "own.pem",
                audit(&[p("p256.pem")]),
                "p256.pem",
                "signs tokens and never the audit log",
            ),
            (
                "own.pem",
                tenancy(list("p256.pub")),
                "p256.pub",
                "with tenancy on, only Ed25519 keys",
            ),
            (
                "own.pem",
                tenancy(list("p256.pem")),
                "p256.pem",
                "with tenancy on, only Ed25519 keys can be listed as retired keys, so take this",
            ),
            (
                "own.pem",
                tenancy(audit(&[p("p256.pub")])),
                "p256.pub",
                "take it out of this list. With tenancy off, [issuer] previous_key_paths takes",
            ),
        ] {
            let e = read_key_files(own.config().clone(), &p(signing), &files).await;
            let e = e.map(|_| ()).unwrap_err();
            assert!(
                matches!(&e, KeyFileError::Invalid { path, .. } if *path == p(file)),
                "{e}"
            );
            assert!(e.to_string().contains(says), "{says}: {e}");
            assert!(
                e.to_string().contains("P-256") || says.contains("private"),
                "{e}"
            );
        }
        // A key once, also a P-256 one, and also in both lists.
        let twice = retired(&[p("p256.pub"), p("p256.pub")]);
        let e = read_key_files(own.config().clone(), &p("own.pem"), &twice).await;
        assert!(matches!(e, Err(KeyFileError::Duplicate { .. })));
        // With tenancy on, an Ed25519 key is taken as before.
        let ed25519 = tenancy(retired(&[]));
        assert!(
            read_key_files(own.config().clone(), &p("own.pem"), &ed25519)
                .await
                .is_ok()
        );
    }

    /// What OpenSSL writes for a new P-256 key (`openssl ecparam -genkey`): the name of the curve in
    /// a block of its own, then the key. And a key with lines of text before it, as `openssl pkcs12`
    /// writes. Each is told apart like the other forms, and no line of the key is in the message.
    #[test]
    fn a_p256_key_file_with_its_parameters_is_told_apart() {
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let sec1 = [&[0xa0, 10][..], &P256_OID, &pkcs8.as_ref()[36..68]].concat();
        let block = |label: &str, der: &[u8]| {
            let body = STANDARD.encode(der);
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        let path = Path::new("k.pem");
        let parameters = block("EC PARAMETERS", &P256_OID);
        let attributes =
            "Bag Attributes\n    friendlyName: tokens\nKey Attributes: <No Attributes>\n";
        for (before, key) in [
            (parameters.as_str(), block("EC PRIVATE KEY", &sec1)),
            (attributes, block("PRIVATE KEY", pkcs8.as_ref())),
        ] {
            let file = format!("{before}{key}");
            for (takes, says) in [
                (Takes::Tokens, "list its public half"),
                (Takes::TenantTokens, "with tenancy on, only Ed25519 keys"),
                (Takes::Audit, "signs tokens and never the audit log"),
            ] {
                let e = previous_key_id(path, &file, takes).unwrap_err().to_string();
                assert!(!e.contains(key.lines().nth(1).unwrap()), "{e}");
                assert!(e.contains(says), "{takes:?}: {e}");
            }
            let e = signing_key(issuer().config().clone(), path, &file);
            let e = e.map(|_| ()).unwrap_err().to_string();
            assert!(e.contains("holds a P-256 key"), "{e}");
        }
    }

    /// The private half of a P-256 key is refused also when its public half is in the same file, in
    /// either form OpenSSL writes and in either order.
    #[test]
    fn a_p256_private_key_beside_its_public_half_is_refused() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (pkcs8, public) = (key.serialize_pem(), key.public_key_pem());
        let sec1 = [&[0xa0, 10][..], &P256_OID, &key.serialize_der()[36..68]].concat();
        let sec1 = STANDARD.encode(sec1);
        let sec1 =
            format!("-----BEGIN EC PRIVATE KEY-----\n{sec1}\n-----END EC PRIVATE KEY-----\n");
        let path = Path::new("k.pem");
        assert!(previous_key_id(path, &public, Takes::Tokens).is_ok());
        let ed25519 = issuer().public_key_pem();
        for private in [pkcs8, sec1] {
            for file in [format!("{private}{public}"), format!("{public}{private}")] {
                let e = previous_key_id(path, &file, Takes::Tokens).unwrap_err();
                assert!(e.to_string().contains("list its public half"), "{e}");
            }
            // Nor does the public half of another key hide it, in any of the lists.
            for (takes, says) in [
                (Takes::Tokens, "list its public half"),
                (Takes::TenantTokens, "with tenancy on, only Ed25519 keys"),
                (Takes::Audit, "signs tokens and never the audit log"),
            ] {
                assert!(previous_key_id(path, &ed25519, takes).is_ok());
                let e = previous_key_id(path, &format!("{ed25519}{private}"), takes).unwrap_err();
                assert!(e.to_string().contains(says), "{takes:?}: {e}");
            }
        }
        // One of which the curve is not read: with its parameters written out, OpenSSH's form, or
        // encrypted.
        for label in [
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            let file = format!("{public}-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
            let e = previous_key_id(path, &file, Takes::Tokens).unwrap_err();
            assert!(e.to_string().contains("list its public half"), "{e}");
        }
    }

    /// A private key that is encrypted in the traditional form is refused beside a public key of
    /// either kind, in every list. A file with an `ENCRYPTED PRIVATE KEY` block (PKCS#8) and an
    /// Ed25519 public key is taken as before.
    #[test]
    fn an_encrypted_private_key_beside_a_public_one() {
        let path = Path::new("k.pem");
        let block = |label: &str, head: &str| {
            format!("-----BEGIN {label}-----\n{head}AAAA\n-----END {label}-----\n")
        };
        let traditional = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n";
        let ed25519 = issuer().public_key_pem();
        let p256 = Es256Key::generate().public().to_public_pem();
        for takes in [Takes::Tokens, Takes::TenantTokens, Takes::Audit] {
            for public in [&ed25519, &p256] {
                for label in ["EC PRIVATE KEY", "RSA PRIVATE KEY"] {
                    let private = block(label, traditional);
                    for file in [format!("{private}{public}"), format!("{public}{private}")] {
                        let e = previous_key_id(path, &file, takes).unwrap_err();
                        assert!(e.to_string().contains("take it out of the file"), "{e}");
                    }
                }
            }
            let file = format!("{}{ed25519}", block("ENCRYPTED PRIVATE KEY", ""));
            assert!(previous_key_id(path, &file, takes).is_ok(), "{takes:?}");
        }
    }

    /// A P-256 public key that is not written with the name of the curve and the uncompressed point
    /// is refused, and the message says which form is meant.
    #[test]
    fn a_p256_public_key_in_another_form_is_refused_and_says_so() {
        // A SEQUENCE of short parts, as in a SubjectPublicKeyInfo.
        let seq = |tag: u8, parts: &[&[u8]]| {
            let body = parts.concat();
            [&[tag, u8::try_from(body.len()).unwrap()][..], &body].concat()
        };
        let key = Es256Key::generate();
        let point = key.point();
        let x = &point[1..33];
        let compressed = [&[2 + (point[64] & 1)][..], x].concat();
        let ec: [u8; 9] = [6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
        let spki = |parameters: &[u8], point: &[u8]| {
            let algorithm = seq(0x30, &[&ec, parameters]);
            seq(0x30, &[&algorithm, &seq(3, &[&[0], point])])
        };
        let pem = |der: &[u8]| {
            let body = STANDARD.encode(der);
            format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
        };
        let path = Path::new("k.pub");
        let id = |der: &[u8]| previous_key_id(path, &pem(der), Takes::Tokens);
        assert_eq!(id(&spki(&P256_OID, point)).unwrap(), key.public().kid());
        let parameters = seq(0x30, &[&[2, 1, 1], &[4, 1, 0]]);
        for der in [spki(&P256_OID, &compressed), spki(&parameters, point)] {
            let e = id(&der).unwrap_err().to_string();
            assert!(e.contains("a P-256 key with a compressed point"), "{e}");
            assert!(e.contains("in place of the name"), "{e}");
        }
    }

    /// Keys of an issuer with a P-256 key are published once it has an audit key: its key for
    /// tokens, the audit key for the log. Without one there are no keys to serve.
    #[test]
    fn a_p256_issuer_is_served_with_an_audit_key_only() {
        let signer = Arc::new(Es256Signer::new());
        let p256 =
            || Issuer::with_external_signer(issuer().config().clone(), signer.clone()).unwrap();
        let e = IssuerKeys::new(p256()).map(|_| ()).unwrap_err();
        assert!(e.to_string().contains("Ed25519 audit key"), "{e}");
        let audit = issuer();
        let audit_kid = audit.key_id();
        let keys = IssuerKeys::new(p256().with_audit_key(audit).unwrap()).unwrap();
        let now = OffsetDateTime::now_utc();
        let kid = signer.key().public().kid();
        let jwks = keys.jwks(now).unwrap();
        assert_eq!(kids_of(&jwks), std::slice::from_ref(&kid));
        assert_eq!(jwks["keys"][0]["alg"], "ES256");
        assert_eq!(kids_of(&keys.audit_keys(now).unwrap()), [audit_kid]);
        assert_eq!(keys.token_config_kids(), [kid]);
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
        let der = STANDARD.decode(pem.lines().nth(1).unwrap()).unwrap();
        assert_eq!(&der[12..], &x[..]);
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

        let got = read_key_files(cfg(), &p("b.pem"), &retired(&[p("a.pub")]))
            .await
            .unwrap();
        let keys = IssuerKeys::new(got).unwrap();
        assert_eq!(keys.audit_kids(), [b.key_id(), a.key_id()]);
        assert_eq!(kids_of(&keys.audit_jwks), keys.audit_kids());
        assert_eq!(
            keys.jwks(OffsetDateTime::now_utc()).unwrap(),
            keys.audit_jwks
        );
        assert_eq!(keys.generation(), 0);

        let err = read_key_files(cfg(), &p("b.pem"), &retired(&[p("a.pem"), p("a.pub")]))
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
        let err = read_key_files(cfg(), &p("b.pem"), &retired(&[p("b.pem")]))
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Duplicate { .. }), "{err}");
        let err = read_key_files(cfg(), &p("a.pub"), &retired(&[]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("public key only"), "{err}");
        let err = read_key_files(cfg(), &p("b.pem"), &retired(&[p("junk.pem")]))
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Invalid { .. }), "{err}");
        assert!(err.to_string().contains("junk.pem"), "{err}");
        assert!(!err.to_string().contains("secret-junk"), "{err}");
        let err = read_key_files(cfg(), &p("nope.pem"), &retired(&[]))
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

        let err = read_key_files(cfg(), dir.path(), &retired(&[]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = read_key_files(cfg(), &p("a.pem"), &retired(&[p("big.pem")]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, KeyFileError::Invalid { path, .. } if *path == p("big.pem")),
            "{err}"
        );
        assert!(err.to_string().contains("64 KiB"), "{err}");
        let err = read_key_files(cfg(), &p("bin.pem"), &retired(&[]))
            .await
            .unwrap_err();
        assert!(matches!(err, KeyFileError::Unreadable { .. }), "{err}");
        let err = read_key_files(cfg(), &p("bad64.pem"), &retired(&[]))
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

    /// `kid`s by what they are for. Without a key for the audit log only the three lists are the
    /// same, in the order they always had.
    #[test]
    fn kids_are_told_apart_by_what_they_verify() {
        let (own, old, next, audit) = (issuer(), issuer(), issuer(), issuer());
        let (o, p, n, a) = (own.key_id(), old.key_id(), next.key_id(), audit.key_id());
        let own_pem = own.private_key_pem();
        let base = || {
            let mut i = Issuer::from_pem(own.config().clone(), &own_pem).unwrap();
            i.trust_previous_key(&old.public_key_pem()).unwrap();
            i
        };
        let now = OffsetDateTime::now_utc();
        let keys = IssuerKeys::new(base()).unwrap();
        for kids in [keys.audit_kids(), keys.token_config_kids(), keys.all_kids()] {
            assert_eq!(kids, [o.clone(), p.clone()]);
        }
        assert_eq!(keys.jwks(now).unwrap(), keys.audit_jwks);

        let mut listed = base();
        listed
            .trust_previous_audit_key(&next.public_key_pem())
            .unwrap();
        let keys = IssuerKeys::new(listed).unwrap();
        assert_eq!(keys.audit_kids(), [o.clone(), p.clone(), n.clone()]);
        assert_eq!(keys.all_kids(), keys.audit_kids());
        assert_eq!(keys.token_config_kids(), [o.clone(), p.clone()]);
        assert_eq!(kids_of(&keys.jwks(now).unwrap()), [o.clone(), p.clone()]);
        assert!(keys.checkpoint_keys.contains(&n));
        assert_eq!(keys.list_of(&p), "previous_key_paths");
        assert_eq!(keys.list_of(&n), "previous_audit_key_paths");

        // With an audit key: the issuer key vouches for no log, and is this issuer's all the same.
        let keys = IssuerKeys::new(base().with_audit_key(audit).unwrap()).unwrap();
        assert_eq!(keys.audit_kids(), [a.clone(), p.clone()]);
        assert_eq!(keys.token_config_kids(), [o.clone(), p.clone()]);
        assert_eq!(keys.all_kids(), [o.clone(), p.clone(), a.clone()]);
        assert_eq!(kids_of(&keys.jwks(now).unwrap()), [o.clone(), p.clone()]);
        assert!(!keys.checkpoint_keys.contains(&o));
        let document = keys.audit_keys(now).unwrap();
        assert_eq!(kids_of(&document), [a, p]);
        assert_eq!(document["authorities"], json!([]));
    }

    /// The document with the keys of the audit log, for an issuer that certifies its token keys
    /// and has an audit key: what signs the log is in `keys`, what certified a key in force is in
    /// `authorities` alone, and what reads the document as a JWK Set takes the first only.
    #[test]
    fn an_authority_is_listed_apart_from_the_keys_of_the_audit_log() {
        let start = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let at = |s: i64| start + time::Duration::seconds(s);
        let (own, old, audit) = (issuer(), issuer(), issuer());
        let (o, p, a) = (own.key_id(), old.key_id(), audit.key_id());
        let certify = |iss: &Issuer, until: i64| {
            let key = attenuo_token::DelegatedKey::generate().unwrap();
            iss.certify(&key, "default", "node", at(0), at(100), at(until))
                .unwrap()
        };
        let certificates = vec![certify(&old, 200), certify(&own, 1_000)];
        let mut iss = own.with_delegated_tokens().with_audit_key(audit).unwrap();
        iss.trust_previous_token_key(&old.public_key_pem()).unwrap();
        let earlier = iss.previous_public_keys();
        for c in &certificates {
            iss.trust_delegated_key(c, "default", &earlier).unwrap();
        }
        let keys = IssuerKeys::new(iss)
            .unwrap()
            .with_certificates(certificates.clone(), at(300) - at(0));
        let authorities = |now| {
            let document = keys.audit_keys(now).unwrap();
            assert_eq!(document["format"], "attenuo-audit-keys-v1");
            assert_eq!(kids_of(&document), std::slice::from_ref(&a));
            let read = CheckpointKeys::from_jwks(&document).unwrap();
            assert_eq!(read.kids().collect::<Vec<_>>(), [a.as_str()]);
            let jwks = kids_of(&keys.jwks(now).unwrap());
            assert!(![&a, &o].iter().any(|k| jwks.contains(k)), "{jwks:?}");
            kids_of(&json!({ "keys": document["authorities"] }))
        };
        assert_eq!(authorities(at(0)), [o.clone(), p.clone()]);
        assert_eq!(
            authorities(at(200)),
            std::slice::from_ref(&o),
            "its certificate is past its time"
        );
        assert!(authorities(at(1_000)).is_empty());
        // The body that is served is made once for its second.
        let body = |ms: i64| {
            let now = at(0) + time::Duration::milliseconds(ms);
            let body = keys.audit_keys_body(now).unwrap();
            let read: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(read, keys.audit_keys(now).unwrap(), "{ms}");
            body
        };
        let (first, again, next) = (body(199_000), body(199_999), body(200_000));
        assert_eq!(first.as_ptr(), again.as_ptr());
        assert_ne!(first, next);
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
        assert_eq!(keys.audit_kids(), std::slice::from_ref(&authority));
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
