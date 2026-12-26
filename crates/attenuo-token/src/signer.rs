//! External signers: the issuer key held outside this process, in a KMS or an HSM (ADR-0035).
//!
//! An [`ExternalSigner`] knows its public key and signs with the private half. [`crate::Issuer::with_external_signer`]
//! builds an issuer on one; it then signs tokens, the originating-user block, approval tokens,
//! statements for a token broker ([`crate::user_statement`]) and detached signatures (audit
//! checkpoints and anchors) by asking the signer, and checks every signature it gets back
//! against the public key before using it. A signer that answers
//! with a signature that does not verify is an error ([`SignerErrorKind::BadSignature`]), never
//! a token.
//!
//! The kind of the public key says how the key signs (ADR-0047):
//!
//! | Key | What the signer is asked | What it answers |
//! |---|---|---|
//! | Ed25519 | [`ExternalSigner::sign_class`] with the message | the 64 bytes of the signature |
//! | P-256 | [`ExternalSigner::sign_digest`] with the [`Sha256Digest`] of the message, never the message | an [`EcdsaSignature`], in DER or as `R` and `S` |
//!
//! With Ed25519 the scheme is the pure one (RFC 8032, no pre-hash, no context), so a token or
//! checkpoint signed by an external signer is the same bytes a file key holding the same
//! private key would have made, and every verifier (the server, the SDKs, `audit verify`) checks
//! it with nothing new. The `kid` is the one of the public key, as for a file key.
//!
//! A P-256 key signs tokens and what goes with them, and nothing of the audit log: an issuer with
//! one needs an Ed25519 audit key ([`crate::Issuer::with_audit_key`]). Its signature becomes the
//! 64 bytes of a JWS here, with the lower `S`, before it is checked.
//!
//! Every signature has a [`SignatureClass`], which the issuer hands to the signer
//! ([`ExternalSigner::sign_class`]), so that a signer can keep signing the audit log while it
//! refuses tokens.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::TokenError;
use crate::es256::{EcdsaSignature, Sha256Digest};
use crate::keys::{PublicKey, SigningKey};
use crate::verifying_key::{KeyAlgorithm, VerifyingKey};

/// What a signature is for. An external signer may treat the classes apart: the audit log's
/// signatures are few and every decision depends on them, while tokens are asked for by
/// callers, as many as they like (ADR-0041 section 3).
///
/// The issuer signs a checkpoint, an anchor and every other signature of a
/// [`crate::DetachedSigner`] as [`SignatureClass::Audit`], the certificates of delegated keys
/// too ([`crate::Issuer::certify`]), and everything else (tokens, the originating-user
/// signature, approval tokens, user statements, the self-test, the secret material) as
/// [`SignatureClass::Token`]. Once a key is the audit key of an issuer
/// ([`crate::Issuer::with_audit_key`]) that issuer asks it for signatures of the class `Audit`
/// only, those of its self-test included. A signature whose class nobody states counts as
/// `Token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureClass {
    /// The audit log's own signatures: checkpoints, prune anchors and the records that say
    /// which keys and configuration are in force. Also the certificate of a delegated key,
    /// which is as rare and must not wait for tokens.
    Audit,
    /// Everything else.
    Token,
}

impl SignatureClass {
    /// Every class, in a fixed order (for metrics).
    pub const ALL: [SignatureClass; 2] = [SignatureClass::Audit, SignatureClass::Token];

    /// The label of the class (`audit`, `token`), as metrics and logs show it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Token => "token",
        }
    }
}

/// A signer of the issuer key that lives outside this process.
///
/// The issuer reads [`ExternalSigner::public_key`] once and then asks in the one way that is for
/// that kind of key: an Ed25519 signer implements [`ExternalSigner::sign`] (and
/// [`ExternalSigner::sign_class`] when it tells the classes apart), a P-256 signer implements
/// [`ExternalSigner::sign_digest`]. The other way is never asked for, and its default answers with
/// an error. The two take and give different types, so neither can be put in the other's place.
///
/// Signing may block (a network call): the issuer calls it from the thread that mints the
/// token, so callers in an async runtime run minting on a blocking thread (the server does).
pub trait ExternalSigner: Send + Sync {
    /// A short name of the backend, for logs and errors (`vault`, `gcp_kms`, `pkcs11`).
    fn backend(&self) -> &'static str;

    /// The public key whose private half signs. Its kind fixes the algorithm.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the key the backend has is none to trust
    /// ([`VerifyingKey::from_ed25519`], [`VerifyingKey::from_p256_point`]). No issuer is made then.
    fn public_key(&self) -> Result<VerifyingKey, TokenError>;

    /// Sign `message` with pure Ed25519 and return the 64-byte signature. Every signer of an
    /// Ed25519 key has this. The default is for a signer of another kind of key and answers
    /// [`SignerErrorKind::BadResponse`].
    ///
    /// # Errors
    ///
    /// [`SignerError`] when no signature could be had: the backend cannot be reached, timed
    /// out, refused the credential, or answered with something that is not a signature. The
    /// caller checks the signature it gets; an implementation may check it too.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let _ = message;
        Err(SignerError::new(
            self.backend(),
            SignerErrorKind::BadResponse,
            "this signer signs no messages with Ed25519; it was not asked",
        ))
    }

    /// Sign `digest`, the SHA-256 digest of a message, with ECDSA over P-256: what an ES256
    /// signature of the message is. Every signer of a P-256 key has this, and gives the signature
    /// in the form its service answers with. The issuer converts it, takes the lower `S` and
    /// checks it. The service must sign the 32 bytes as a digest, and not hash them again.
    ///
    /// `class` is always [`SignatureClass::Token`] today, and there is no wait past `deadline`
    /// when there is one, as for [`ExternalSigner::sign_class`]. The default is for a signer of an
    /// Ed25519 key and answers [`SignerErrorKind::BadResponse`].
    ///
    /// # Errors
    ///
    /// As [`ExternalSigner::sign`].
    fn sign_digest(
        &self,
        class: SignatureClass,
        digest: &Sha256Digest,
        deadline: Option<std::time::Instant>,
    ) -> Result<EcdsaSignature, SignerError> {
        let _ = (class, digest, deadline);
        Err(SignerError::new(
            self.backend(),
            SignerErrorKind::BadResponse,
            "this signer signs no digests with P-256; it was not asked",
        ))
    }

    /// [`ExternalSigner::sign`], with no wait past `deadline`: an audit transaction gives all
    /// the signatures it makes one budget ([`crate::DetachedSigner::within`]), so that a slow
    /// backend cannot hold the database's write lock for longer than that budget. The issuer
    /// never calls this once the deadline has passed.
    ///
    /// The default ignores the deadline and calls [`ExternalSigner::sign`]: right for a signer
    /// that never waits. A signer that may wait (on the network) should end its wait by
    /// `deadline` and answer [`SignerErrorKind::Timeout`].
    ///
    /// # Errors
    ///
    /// As [`ExternalSigner::sign`].
    fn sign_by(
        &self,
        message: &[u8],
        deadline: std::time::Instant,
    ) -> Result<Vec<u8>, SignerError> {
        let _ = deadline;
        self.sign(message)
    }

    /// The signature the issuer asks an Ed25519 key for: of `class`, and with no wait past
    /// `deadline` when there is one. This is the only method the issuer calls to sign with such a
    /// key.
    ///
    /// The default ignores the class: [`ExternalSigner::sign_by`], or [`ExternalSigner::sign`]
    /// with no deadline. A signer that treats the classes apart overrides it, and treats what
    /// comes through the other two as [`SignatureClass::Token`].
    ///
    /// # Errors
    ///
    /// As [`ExternalSigner::sign`].
    fn sign_class(
        &self,
        class: SignatureClass,
        message: &[u8],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<u8>, SignerError> {
        let _ = class;
        match deadline {
            Some(deadline) => self.sign_by(message, deadline),
            None => self.sign(message),
        }
    }

    /// Whether signing one message twice gives the same bytes, as RFC 8032 says it does. The
    /// default is `true`, and [`crate::Issuer::self_test`] holds the signer to it.
    ///
    /// A key service that mixes randomness into the nonce signs just as well, but
    /// [`crate::Issuer::secret_material`] cannot be made from its signatures: the caller has to
    /// bring a secret of its own. This is a fact about the service, so a constant of the
    /// implementation, never something found out by trying.
    ///
    /// For a P-256 key it is not asked: ECDSA takes a random nonce, so those signatures always
    /// count as different ones.
    fn is_deterministic(&self) -> bool {
        true
    }
}

/// Why an [`ExternalSigner`] gave no usable signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} signer: {}: {detail}", .backend, .kind.describe())]
pub struct SignerError {
    /// The backend ([`ExternalSigner::backend`]).
    pub backend: &'static str,
    /// What went wrong, as a fixed category.
    pub kind: SignerErrorKind,
    /// More about it, in words that hold no secret (no credential, no signed bytes).
    pub detail: String,
}

impl SignerError {
    /// A [`SignerError`] of `kind` from `backend`.
    pub fn new(backend: &'static str, kind: SignerErrorKind, detail: impl Into<String>) -> Self {
        Self {
            backend,
            kind,
            detail: detail.into(),
        }
    }
}

/// The category of a [`SignerError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignerErrorKind {
    /// The backend cannot be reached, or answered that it cannot serve now (a `5xx`).
    Unavailable,
    /// The backend did not answer in time.
    Timeout,
    /// The backend refused the credential or the key (`401`, `403`).
    Denied,
    /// The backend answered with something that is not what was asked for.
    BadResponse,
    /// The backend answered with a signature that does not verify under the key's public key.
    BadSignature,
    /// Too many signatures: the backend said so (a `429`), or the client's own limit did.
    Throttled,
    /// The message is longer than the backend signs. The backend was not asked, and asking
    /// again does not help.
    MessageTooLarge,
}

impl SignerErrorKind {
    /// Every kind, in a fixed order (for metrics).
    pub const ALL: [SignerErrorKind; 7] = [
        SignerErrorKind::Unavailable,
        SignerErrorKind::Timeout,
        SignerErrorKind::Denied,
        SignerErrorKind::BadResponse,
        SignerErrorKind::BadSignature,
        SignerErrorKind::Throttled,
        SignerErrorKind::MessageTooLarge,
    ];

    /// The snake_case label of the kind (`bad_signature`), as metrics and logs show it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Denied => "denied",
            Self::BadResponse => "bad_response",
            Self::BadSignature => "bad_signature",
            Self::Throttled => "throttled",
            Self::MessageTooLarge => "message_too_large",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Unavailable => "the backend is unavailable",
            Self::Timeout => "the backend did not answer in time",
            Self::Denied => "the backend refused the credential or the key",
            Self::BadResponse => "the backend's answer is not a signature",
            Self::BadSignature => "the backend's signature does not verify under the key",
            Self::Throttled => "too many signatures were asked for",
            Self::MessageTooLarge => "the message is longer than the backend signs",
        }
    }
}

/// Context of the startup self-test signature ([`crate::Issuer::self_test`]). Reserved: no
/// caller of [`crate::DetachedSigner::sign`] may use a context that starts with
/// `attenuo-signer-`.
pub(crate) const SELF_TEST_CONTEXT: &str = "attenuo-signer-self-test-v1";

/// Context of the signature an external key's secret material is made of
/// ([`crate::Issuer::secret_material`]). Reserved as [`SELF_TEST_CONTEXT`]. The signature is
/// never published: it keys the DPoP nonces and the subject digests.
pub(crate) const SECRET_CONTEXT: &str = "attenuo-signer-secret-v1";

/// Why an issuer with a P-256 key and no audit key, or such a key on its own, signs nothing.
pub(crate) const NEEDS_AUDIT_KEY: &str =
    "the issuer key is a P-256 key, which signs tokens and never the audit log: give the issuer \
     an Ed25519 audit key too (Issuer::with_audit_key)";

/// The issuer's signing key: a file key in memory, or an external signer and its public key.
pub(crate) enum IssuerKey {
    /// A key read from a file or generated (the default).
    File(SigningKey),
    /// A key held by an external signer.
    External {
        signer: Arc<dyn ExternalSigner>,
        public: VerifyingKey,
    },
}

impl std::fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_) => f.write_str("IssuerKey::File"),
            Self::External { signer, public } => f
                .debug_struct("IssuerKey::External")
                .field("backend", &signer.backend())
                .field("public", public)
                .finish(),
        }
    }
}

impl IssuerKey {
    /// An external key. Its public key is asked for once, here.
    pub(crate) fn external(signer: Arc<dyn ExternalSigner>) -> Result<Self, TokenError> {
        let public = signer.public_key()?;
        Ok(Self::External { signer, public })
    }

    /// The public half.
    pub(crate) fn public_key(&self) -> VerifyingKey {
        match self {
            Self::File(k) => VerifyingKey::ed25519(k.public_key()),
            Self::External { public, .. } => public.clone(),
        }
    }

    /// The public half, when it is an Ed25519 key: the only kind that signs for the audit log.
    pub(crate) fn ed25519(&self) -> Option<PublicKey> {
        self.public_key().as_ed25519().cloned()
    }

    /// The file key, if this is one.
    pub(crate) fn file(&self) -> Option<&SigningKey> {
        match self {
            Self::File(k) => Some(k),
            Self::External { .. } => None,
        }
    }

    /// The backend of an external key.
    pub(crate) fn backend(&self) -> Option<&'static str> {
        match self {
            Self::File(_) => None,
            Self::External { signer, .. } => Some(signer.backend()),
        }
    }

    /// Whether one message signed twice gives the same bytes: always for a file key, as the
    /// signer says for an external one ([`ExternalSigner::is_deterministic`]), never for a P-256
    /// key, whatever its signer says.
    pub(crate) fn is_deterministic(&self) -> bool {
        match self {
            Self::File(_) => true,
            Self::External { signer, public } => {
                public.as_ed25519().is_some() && signer.is_deterministic()
            }
        }
    }

    /// The key's signature over `message`, of [`SignatureClass::Token`]: 64 bytes, by the
    /// algorithm of the key. An external signer's answer is checked against the public key before
    /// it is returned.
    pub(crate) fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, TokenError> {
        self.sign_raw_as(SignatureClass::Token, message, None)
    }

    /// [`IssuerKey::sign_raw`] of `class` and within `deadline`, when there is one: an
    /// external signer is not asked once it has passed ([`SignerErrorKind::Timeout`]), and is
    /// asked to end its wait by it ([`ExternalSigner::sign_class`]). A file key signs at once
    /// and ignores both.
    ///
    /// A P-256 key makes no signature of [`SignatureClass::Audit`]: nothing of the audit log, and
    /// no certificate, is signed with ES256. Its signer is not asked.
    pub(crate) fn sign_raw_as(
        &self,
        class: SignatureClass,
        message: &[u8],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<u8>, TokenError> {
        match self {
            Self::File(k) => Ok(k.sign_raw(message)),
            Self::External { signer, public } => {
                let algorithm = public.algorithm();
                if class == SignatureClass::Audit && algorithm != KeyAlgorithm::EdDsa {
                    return Err(TokenError::Key(NEEDS_AUDIT_KEY.into()));
                }
                let error = |kind, detail: &str| {
                    TokenError::Signer(SignerError::new(signer.backend(), kind, detail))
                };
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    return Err(error(
                        SignerErrorKind::Timeout,
                        "the signing budget of this audit signature is spent; the signer was \
                         not asked",
                    ));
                }
                let sig = match algorithm {
                    KeyAlgorithm::EdDsa => signer
                        .sign_class(class, message, deadline)
                        .map_err(TokenError::Signer)?,
                    KeyAlgorithm::Es256 => signer
                        .sign_digest(class, &Sha256Digest::of(message), deadline)
                        .map_err(TokenError::Signer)?
                        .to_jws()
                        .ok_or_else(|| {
                            error(
                                SignerErrorKind::BadSignature,
                                "the answer is not a P-256 signature in the form of this key \
                                 service; nothing was signed with it",
                            )
                        })?
                        .to_vec(),
                };
                if !public.verify(message, &sig) {
                    return Err(error(
                        SignerErrorKind::BadSignature,
                        "the signature was checked against the key's public key and refused; \
                         nothing was signed with it",
                    ));
                }
                Ok(sig)
            }
        }
    }

    /// [`IssuerKey::sign_detached_as`] of [`SignatureClass::Token`].
    pub(crate) fn sign_detached(
        &self,
        message: &[u8],
        deadline: Option<std::time::Instant>,
    ) -> Result<String, TokenError> {
        self.sign_detached_as(SignatureClass::Token, message, deadline)
    }

    /// [`IssuerKey::sign_raw_as`], base64url (no padding).
    pub(crate) fn sign_detached_as(
        &self,
        class: SignatureClass,
        message: &[u8],
        deadline: Option<std::time::Instant>,
    ) -> Result<String, TokenError> {
        match self {
            // The file path exactly as before external signers.
            Self::File(k) => Ok(k.sign_detached(message)),
            Self::External { .. } => {
                Ok(URL_SAFE_NO_PAD.encode(self.sign_raw_as(class, message, deadline)?))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;

    /// What [`LocalSigner`] answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Mode {
        Good,
        /// A signature by another key.
        OtherKey,
        /// A signature with one bit flipped.
        Flipped,
        /// 63 bytes.
        Short,
        Fail(SignerErrorKind),
    }

    /// An external signer backed by an in-memory key, for tests.
    pub(crate) struct LocalSigner {
        pub(crate) key: SigningKey,
        other: SigningKey,
        pub(crate) mode: Mutex<Mode>,
        pub(crate) calls: AtomicU32,
        /// The deadline of the last [`ExternalSigner::sign_by`] call.
        pub(crate) deadline: Mutex<Option<std::time::Instant>>,
        /// The class of each signature asked for, in order.
        pub(crate) classes: Mutex<Vec<SignatureClass>>,
    }

    impl LocalSigner {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                key: SigningKey::generate().unwrap(),
                other: SigningKey::generate().unwrap(),
                mode: Mutex::new(Mode::Good),
                calls: AtomicU32::new(0),
                deadline: Mutex::new(None),
                classes: Mutex::new(Vec::new()),
            })
        }

        /// The classes of the signatures asked for since the last call.
        pub(crate) fn take_classes(&self) -> Vec<SignatureClass> {
            std::mem::take(&mut *self.classes.lock().unwrap())
        }

        /// The raw public key.
        pub(crate) fn raw(&self) -> [u8; 32] {
            self.key.public_key().to_raw()
        }

        pub(crate) fn set(&self, mode: Mode) {
            *self.mode.lock().unwrap() = mode;
        }
    }

    impl ExternalSigner for LocalSigner {
        fn backend(&self) -> &'static str {
            "local"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(VerifyingKey::ed25519(self.key.public_key()))
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mode = *self.mode.lock().unwrap();
            match mode {
                Mode::Good => Ok(self.key.sign_raw(message)),
                Mode::OtherKey => Ok(self.other.sign_raw(message)),
                Mode::Flipped => {
                    let mut s = self.key.sign_raw(message);
                    s[10] ^= 1;
                    Ok(s)
                }
                Mode::Short => Ok(self.key.sign_raw(message)[..63].to_vec()),
                Mode::Fail(kind) => Err(SignerError::new("local", kind, "test")),
            }
        }
        fn sign_by(
            &self,
            message: &[u8],
            deadline: std::time::Instant,
        ) -> Result<Vec<u8>, SignerError> {
            *self.deadline.lock().unwrap() = Some(deadline);
            self.sign(message)
        }
        fn sign_class(
            &self,
            class: SignatureClass,
            message: &[u8],
            deadline: Option<std::time::Instant>,
        ) -> Result<Vec<u8>, SignerError> {
            self.classes.lock().unwrap().push(class);
            match deadline {
                Some(d) => self.sign_by(message, d),
                None => self.sign(message),
            }
        }
    }

    /// A signer that knows nothing of classes, as one written before they existed: it notes
    /// which of its two methods was called.
    struct Older(SigningKey, Mutex<Vec<&'static str>>);

    impl ExternalSigner for Older {
        fn backend(&self) -> &'static str {
            "older"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(VerifyingKey::ed25519(self.0.public_key()))
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.1.lock().unwrap().push("sign");
            Ok(self.0.sign_raw(message))
        }
        fn sign_by(&self, message: &[u8], _: std::time::Instant) -> Result<Vec<u8>, SignerError> {
            self.1.lock().unwrap().push("sign_by");
            Ok(self.0.sign_raw(message))
        }
    }

    /// The defaults of the trait: a signer without classes is still asked through the method
    /// it has, with its deadline, and counts as deterministic.
    #[test]
    fn a_signer_without_classes_is_asked_as_before() {
        let older = Arc::new(Older(SigningKey::generate().unwrap(), Mutex::default()));
        let key = IssuerKey::external(older.clone()).unwrap();
        assert!(key.is_deterministic());
        let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
        key.sign_detached_as(SignatureClass::Audit, b"m", Some(later))
            .unwrap();
        key.sign_detached_as(SignatureClass::Audit, b"m", None)
            .unwrap();
        key.sign_raw(b"m").unwrap();
        assert_eq!(*older.1.lock().unwrap(), ["sign_by", "sign", "sign"]);
    }

    #[test]
    fn classes_have_distinct_labels() {
        assert_eq!(
            SignatureClass::ALL.map(SignatureClass::label),
            ["audit", "token"]
        );
    }

    #[test]
    fn an_external_signature_is_checked_before_use() {
        let local = LocalSigner::new();
        let key = IssuerKey::external(local.clone()).unwrap();
        assert_eq!(key.ed25519(), Some(local.key.public_key()));
        let good = key.sign_detached(b"msg", None).unwrap();
        assert_eq!(good, local.key.sign_detached(b"msg"));
        for mode in [Mode::OtherKey, Mode::Flipped, Mode::Short] {
            local.set(mode);
            match key.sign_detached(b"msg", None) {
                Err(TokenError::Signer(e)) => {
                    assert_eq!(e.kind, SignerErrorKind::BadSignature, "{mode:?}")
                }
                other => panic!("{mode:?}: {other:?}"),
            }
        }
        local.set(Mode::Fail(SignerErrorKind::Timeout));
        match key.sign_raw(b"msg") {
            Err(TokenError::Signer(e)) => assert_eq!(e.kind, SignerErrorKind::Timeout),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn kinds_have_distinct_labels() {
        let labels: std::collections::BTreeSet<_> =
            SignerErrorKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(labels.len(), SignerErrorKind::ALL.len());
        let e = SignerError::new("vault", SignerErrorKind::Denied, "403");
        assert_eq!(
            e.to_string(),
            "vault signer: the backend refused the credential or the key: 403"
        );
    }
}
