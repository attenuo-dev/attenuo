//! Domain-separated detached signatures, for things that are signed but are not tokens
//! (audit checkpoints, see `attenuo-audit`).
//!
//! The signed message is `len(context) as u32 big-endian || context || payload`, so a signature
//! made for one `context` string never verifies under another, and never verifies as a token
//! signature (a JWS signing input starts with base64url text, never with a length prefix). The
//! originating-user signature `ou_sig` uses the same framing under the reserved context
//! [`crate::claims::OU_SIG_CONTEXT`], which [`DetachedSigner::sign`] refuses, so no other
//! caller of the issuer key can produce one. The contexts that start with `attenuo-signer-`
//! are reserved the same way, for the self-test and the secret material of an external signer
//! ([`crate::signer`]), and those that start with `attenuo-delegation-` for the certificates of
//! delegated token keys ([`crate::delegation`]). The key is the issuer's own Ed25519 key (in a
//! file or held by an external signer), so a verifier needs nothing beyond the JWKS the server
//! already publishes; or the audit key, when the issuer has one
//! ([`crate::Issuer::with_audit_key`]), which that JWKS does not list. The keys to verify with are
//! [`crate::Issuer::trusted_public_keys`] in both cases. They are Ed25519 keys: with a P-256 issuer
//! key, which signs tokens only (ADR-0047), the issuer has an audit key.

use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ED25519};

use crate::error::TokenError;
use crate::signer::{IssuerKey, SignatureClass};

/// Context prefix reserved for `ou_sig` (see [`crate::claims::OU_SIG_CONTEXT`]).
const RESERVED_PREFIX: &str = "attenuo-ou-";

/// Context prefix reserved for the external signer's own signatures (see [`crate::signer`]).
const SIGNER_PREFIX: &str = "attenuo-signer-";

/// Context prefix reserved for the certificates of delegated keys (see
/// [`crate::delegation::DELEGATION_CONTEXT`]).
const DELEGATION_PREFIX: &str = "attenuo-delegation-";

pub(crate) fn frame(context: &str, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(4 + context.len() + payload.len());
    // Contexts are short constants; a longer one is clamped, never wrapped.
    let len = u32::try_from(context.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(context.as_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// A cloneable handle that signs with the issuer's audit key, or with the issuer key when it has
/// none (see [`crate::Issuer::detached_signer`]).
///
/// It is the audit log's signer, so each of its signatures is asked of an external signer as
/// [`SignatureClass::Audit`]. Nothing that a caller can ask for at will may be signed with it:
/// that would let token load use up what is kept for the audit log.
#[derive(Clone)]
pub struct DetachedSigner {
    key: Arc<IssuerKey>,
    /// [`DetachedSigner::within`]: no signature is asked of an external signer after it.
    deadline: Option<Instant>,
}

impl std::fmt::Debug for DetachedSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedSigner")
            .field("kid", &self.kid())
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl DetachedSigner {
    pub(crate) fn new(key: Arc<IssuerKey>) -> Self {
        Self {
            key,
            deadline: None,
        }
    }

    /// This signer, with one budget for every signature it makes: an external signer is asked
    /// to answer by `deadline` ([`crate::ExternalSigner::sign_by`]) and is not asked at all
    /// once it has passed, which fails the signature with
    /// [`crate::SignerErrorKind::Timeout`]. A file key signs at once and ignores it. The audit
    /// log gives each checkpoint and anchor signature one such budget, and asks none inside a
    /// transaction, so that a slow signer holds no lock (ADR-0037 section 6).
    #[must_use]
    pub fn within(&self, deadline: Instant) -> Self {
        Self {
            key: Arc::clone(&self.key),
            deadline: Some(deadline),
        }
    }

    /// `kid` of the signing key, as in [`crate::Issuer::trusted_public_keys`].
    pub fn kid(&self) -> String {
        self.key.public_key().kid()
    }

    /// The signing key's raw 32-byte Ed25519 public key (the `x` of a JWK), to check
    /// a signature with [`verify_detached`]. Empty for a P-256 issuer key without an audit key,
    /// which signs nothing here: no signature verifies under it.
    pub fn public_key(&self) -> Vec<u8> {
        self.key.ed25519().map_or(Vec::new(), |k| k.raw().to_vec())
    }

    /// Sign `payload` under `context`. Returns base64url (no padding).
    ///
    /// # Errors
    ///
    /// [`TokenError::Signer`] when the key is held by an external signer that gave no
    /// signature, or gave one that does not verify under the key, or when the budget of
    /// [`DetachedSigner::within`] is spent. A file key never fails. [`TokenError::Key`] when the
    /// key is a P-256 issuer key, because the issuer has no audit key: the signer is not asked.
    ///
    /// # Panics
    /// Panics if `context` starts with `attenuo-ou-`: those contexts are reserved for the
    /// originating-user signature, which only [`crate::Issuer::issue_root`] makes. Panics too
    /// if it starts with `attenuo-signer-`, the contexts of the issuer's own self-test and
    /// secret material ([`crate::Issuer::self_test`], [`crate::Issuer::secret_material`]), or
    /// with `attenuo-delegation-`, the context of what [`crate::Issuer::certify`] signs.
    pub fn sign(&self, context: &str, payload: &[u8]) -> Result<String, TokenError> {
        assert!(
            !context.starts_with(RESERVED_PREFIX),
            "detached signature context `{context}` is reserved for ou_sig"
        );
        assert!(
            !context.starts_with(SIGNER_PREFIX),
            "detached signature context `{context}` is reserved for the issuer's signer"
        );
        assert!(
            !context.starts_with(DELEGATION_PREFIX),
            "detached signature context `{context}` is reserved for the certificates of \
             delegated keys"
        );
        self.key.sign_detached_as(
            SignatureClass::Audit,
            &frame(context, payload),
            self.deadline,
        )
    }

    /// The backend of the external signer that holds the key, or `None` for a file key.
    pub fn backend(&self) -> Option<&'static str> {
        self.key.backend()
    }
}

/// Verify a signature made by [`DetachedSigner::sign`] against a raw 32-byte Ed25519 public key
/// (the `x` of a JWKS entry, base64url-decoded).
pub fn verify_detached(
    public_key: &[u8],
    context: &str,
    payload: &[u8],
    signature_b64: &str,
) -> bool {
    let Ok(sig) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&frame(context, payload), &sig)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> (DetachedSigner, Vec<u8>) {
        let key = Arc::new(IssuerKey::File(
            crate::keys::SigningKey::generate().unwrap(),
        ));
        let raw = key.ed25519().unwrap().raw().to_vec();
        (DetachedSigner::new(key), raw)
    }

    #[test]
    fn signature_is_bound_to_context_payload_and_key() {
        let (s, pk) = signer();
        let (_, other) = signer();
        let sig = s.sign("ctx-a", b"payload").unwrap();
        assert!(verify_detached(&pk, "ctx-a", b"payload", &sig));
        assert!(!verify_detached(&pk, "ctx-b", b"payload", &sig));
        assert!(!verify_detached(&pk, "ctx-a", b"payloae", &sig));
        assert!(!verify_detached(&other, "ctx-a", b"payload", &sig));
        assert!(!verify_detached(&pk, "ctx-a", b"payload", "***"));
    }

    #[test]
    #[should_panic(expected = "reserved for ou_sig")]
    fn ou_sig_contexts_are_reserved() {
        let (s, _) = signer();
        let _ = s.sign(crate::claims::OU_SIG_CONTEXT, b"payload");
    }

    #[test]
    #[should_panic(expected = "reserved for the issuer's signer")]
    fn signer_contexts_are_reserved() {
        let (s, _) = signer();
        let _ = s.sign(crate::signer::SECRET_CONTEXT, b"");
    }

    #[test]
    #[should_panic(expected = "reserved for the certificates of delegated keys")]
    fn delegation_contexts_are_reserved() {
        let (s, _) = signer();
        // The next version of the context, so that the prefix is what counts.
        assert_eq!(
            crate::delegation::DELEGATION_CONTEXT,
            "attenuo-delegation-v1"
        );
        let _ = s.sign("attenuo-delegation-v2", b"payload");
    }

    /// An external key signs the same bytes as the file key it holds, and a wrong answer is an
    /// error, not a signature.
    #[test]
    fn an_external_key_signs_as_the_file_key_and_is_checked() {
        use crate::signer::tests::{LocalSigner, Mode};
        let local = LocalSigner::new();
        let external = DetachedSigner::new(Arc::new(IssuerKey::external(local.clone()).unwrap()));
        let pk = local.key.public_key().raw().to_vec();
        let sig = external.sign("ctx-a", b"payload").unwrap();
        assert_eq!(sig, local.key.sign_detached(&frame("ctx-a", b"payload")));
        assert!(verify_detached(&pk, "ctx-a", b"payload", &sig));
        assert_eq!(external.backend(), Some("local"));
        local.set(Mode::OtherKey);
        assert!(matches!(
            external.sign("ctx-a", b"payload"),
            Err(TokenError::Signer(_))
        ));
    }

    /// The audit log's signatures are of the audit class, with a budget or without.
    #[test]
    fn detached_signatures_are_of_the_audit_class() {
        use crate::signer::tests::LocalSigner;
        let local = LocalSigner::new();
        let external = DetachedSigner::new(Arc::new(IssuerKey::external(local.clone()).unwrap()));
        external.sign("ctx-a", b"payload").unwrap();
        external
            .within(Instant::now() + std::time::Duration::from_secs(60))
            .sign("ctx-a", b"payload")
            .unwrap();
        assert_eq!(local.take_classes(), [SignatureClass::Audit; 2]);
    }

    /// `within`: the deadline reaches the external signer while it lasts; once it has passed
    /// the signer is not asked and the signature fails as a timeout. A file key ignores it.
    #[test]
    fn a_spent_budget_asks_the_external_signer_nothing() {
        use crate::signer::tests::LocalSigner;
        use std::sync::atomic::Ordering;
        let local = LocalSigner::new();
        let external = DetachedSigner::new(Arc::new(IssuerKey::external(local.clone()).unwrap()));
        let later = Instant::now() + std::time::Duration::from_secs(60);
        external.within(later).sign("ctx-a", b"payload").unwrap();
        assert_eq!(*local.deadline.lock().unwrap(), Some(later));
        let calls = local.calls.load(Ordering::SeqCst);
        match external.within(Instant::now()).sign("ctx-a", b"payload") {
            Err(TokenError::Signer(e)) => {
                assert_eq!(e.kind, crate::SignerErrorKind::Timeout, "{e}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(local.calls.load(Ordering::SeqCst), calls);
        // Without `within`, no deadline is given.
        *local.deadline.lock().unwrap() = None;
        external.sign("ctx-a", b"payload").unwrap();
        assert_eq!(*local.deadline.lock().unwrap(), None);
        let (file, pk) = signer();
        let sig = file
            .within(Instant::now())
            .sign("ctx-a", b"payload")
            .unwrap();
        assert!(verify_detached(&pk, "ctx-a", b"payload", &sig));
    }

    #[test]
    fn context_and_payload_cannot_trade_bytes() {
        let (s, pk) = signer();
        let sig = s.sign("ab", b"c").unwrap();
        assert!(!verify_detached(&pk, "a", b"bc", &sig));
    }
}
