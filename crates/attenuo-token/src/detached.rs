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
//! ([`crate::signer`]). The key is the issuer's own Ed25519 key (in a file or held by an
//! external signer), so a verifier needs nothing beyond the JWKS the server already publishes.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ED25519};

use crate::error::TokenError;
use crate::signer::IssuerKey;

/// Context prefix reserved for `ou_sig` (see [`crate::claims::OU_SIG_CONTEXT`]).
const RESERVED_PREFIX: &str = "attenuo-ou-";

/// Context prefix reserved for the external signer's own signatures (see [`crate::signer`]).
const SIGNER_PREFIX: &str = "attenuo-signer-";

pub(crate) fn frame(context: &str, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(4 + context.len() + payload.len());
    // Contexts are short constants; a longer one is clamped, never wrapped.
    let len = u32::try_from(context.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(context.as_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// A cloneable handle that signs with the issuer's current key (see `Issuer::detached_signer`).
#[derive(Clone)]
pub struct DetachedSigner {
    key: Arc<IssuerKey>,
}

impl std::fmt::Debug for DetachedSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedSigner")
            .field("kid", &self.kid())
            .finish()
    }
}

impl DetachedSigner {
    pub(crate) fn new(key: Arc<IssuerKey>) -> Self {
        Self { key }
    }

    /// `kid` of the signing key, as it appears in the JWKS.
    pub fn kid(&self) -> String {
        self.key.public_key().kid()
    }

    /// Sign `payload` under `context`. Returns base64url (no padding).
    ///
    /// # Errors
    ///
    /// [`TokenError::Signer`] when the key is held by an external signer that gave no
    /// signature, or gave one that does not verify under the key. A file key never fails.
    ///
    /// # Panics
    /// Panics if `context` starts with `attenuo-ou-`: those contexts are reserved for the
    /// originating-user signature, which only [`crate::Issuer::issue_root`] makes. Panics too
    /// if it starts with `attenuo-signer-`, the contexts of the issuer's own self-test and
    /// secret material ([`crate::Issuer::self_test`], [`crate::Issuer::secret_material`]).
    pub fn sign(&self, context: &str, payload: &[u8]) -> Result<String, TokenError> {
        assert!(
            !context.starts_with(RESERVED_PREFIX),
            "detached signature context `{context}` is reserved for ou_sig"
        );
        assert!(
            !context.starts_with(SIGNER_PREFIX),
            "detached signature context `{context}` is reserved for the issuer's signer"
        );
        self.key.sign_detached(&frame(context, payload))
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
        let raw = key.public_key().raw().to_vec();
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

    #[test]
    fn context_and_payload_cannot_trade_bytes() {
        let (s, pk) = signer();
        let sig = s.sign("ab", b"c").unwrap();
        assert!(!verify_detached(&pk, "a", b"bc", &sig));
    }
}
