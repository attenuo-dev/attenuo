//! Error type for token minting and verification.

use attenuo_core::ChainError;
use thiserror::Error;

/// Why a token could not be minted, exchanged, or verified.
///
/// Verification checks run in a fixed order (signature, type, issuer, audience, expiry,
/// originating-user signature, chain), and the first failing check determines the variant.
/// The order means a caller never learns anything about the payload of a token whose signature
/// does not verify.
#[derive(Debug, Error)]
pub enum TokenError {
    /// The token's `exp` is at or before the verification time.
    #[error("token has expired")]
    Expired,
    /// The JWT signature does not verify under any trusted key, or the originating-user block
    /// signature (`ou_sig`) does not verify.
    #[error("token signature is invalid")]
    InvalidSignature,
    /// The token's `ou_sig` uses a construction this verifier no longer accepts (the
    /// `ou_sig_v` claim is missing, which means version 1, or names another version).
    /// Version 1 signed only the user block, with no issuer, root hop or domain separation
    /// (SR-14); version 2 encoded it with non-canonical JSON (SR-20). Such tokens must be
    /// re-issued from the root.
    #[error(
        "ou_sig version {0} is not supported (only version 3 is accepted); re-issue the root token"
    )]
    UnsupportedOuSig(u32),
    /// The header names a `kid` that is not among the trusted keys.
    #[error("token was signed with an unknown key id `{0}`")]
    UnknownKeyId(String),
    /// `iss` does not match the configured issuer.
    #[error("token issuer is not trusted")]
    WrongIssuer,
    /// `aud` does not match the configured audience.
    #[error("token audience does not match")]
    WrongAudience,
    /// The header `typ` or the `typ` claim is not `attenuo+jwt` (for [`crate::Verifier::verify`]),
    /// or the header `typ` is not `attenuo-approval+jwt` (for
    /// [`crate::Verifier::verify_approval`]).
    #[error("token type (`typ`) is not the one expected here")]
    WrongType,
    /// The token is not a well-formed JWT, or its claims do not have the expected shape.
    #[error("malformed token: {0}")]
    Malformed(String),
    /// The embedded delegation chain violates an invariant (attenuation, depth, expiry order).
    #[error("delegation chain is invalid: {0}")]
    Chain(#[from] ChainError),
    /// The parent token carries `may_act` and the requested actor is not listed in it.
    #[error("agent `{0}` is not permitted to act on this token (may_act)")]
    ActorNotPermitted(String),
    /// A cap on the new token's lifetime (for example the actor token's `exp`) leaves none.
    #[error("no lifetime left for the new token: {0}")]
    NoLifetimeLeft(String),
    /// The parent token is sender-constrained (`cnf.jkt`) and the exchange did not bind the
    /// child to a key: a bound delegation can only produce bound children.
    #[error("the subject token is bound to a key (cnf.jkt); the new token must be bound too")]
    BindingRequired,
    /// The parent token is bound in one way and the exchange asked to bind the child in
    /// another: a key-bound (`cnf.jkt`) parent gets a key-bound child only, and a
    /// certificate-bound (`cnf.x5t#S256`) parent gets a child bound to the same certificate
    /// only.
    #[error(
        "the subject token's binding (cnf) allows no such binding for the new token: a \
         key-bound token has key-bound children, a certificate-bound token has children bound \
         to the same certificate"
    )]
    BindingMismatch,
    /// A resource the new token was to be bound to (RFC 8707, ADR-0032) breaks a rule of the
    /// token format: empty, too long, the audience itself, or one too many
    /// ([`crate::claims::MAX_RESOURCES`]). Which resources a server binds tokens to is the
    /// server's check, made before the issuer is asked.
    #[error("invalid resource: {0}")]
    InvalidResource(String),
    /// The exchange asked to bind the new token to a resource the subject token is not bound
    /// to: a child of a resource-bound token keeps or narrows its parent's resources, and never
    /// adds one.
    #[error("the subject token is not bound to the resource `{0}`; a new token keeps or narrows its parent's resources")]
    ResourceNotInParent(String),
    /// The token is bound to RFC 8707 resources and the caller of [`crate::Verifier::verify`]
    /// named none, or named one the token is not bound to
    /// ([`crate::Verifier::verify_for`]). `None`: no resource was named.
    #[error("{}", match .0 { Some(r) => format!("the token is not bound to the resource `{r}`"), None => "the token is bound to resources; verify it for one of them (Verifier::verify_for)".to_owned() })]
    ResourceBound(Option<String>),
    /// A key could not be generated, parsed, or used.
    #[error("key error: {0}")]
    Key(String),
    /// The issuer's key is held by an external signer ([`crate::ExternalSigner`]) and it gave
    /// no usable signature: nothing was signed (ADR-0035).
    #[error("{0}")]
    Signer(#[from] crate::signer::SignerError),
}

impl From<jsonwebtoken::errors::Error> for TokenError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        use jsonwebtoken::errors::ErrorKind;
        match err.kind() {
            ErrorKind::InvalidSignature => TokenError::InvalidSignature,
            ErrorKind::ExpiredSignature => TokenError::Expired,
            ErrorKind::InvalidIssuer => TokenError::WrongIssuer,
            ErrorKind::InvalidAudience => TokenError::WrongAudience,
            ErrorKind::InvalidEcdsaKey
            | ErrorKind::InvalidEddsaKey
            | ErrorKind::InvalidRsaKey(_)
            | ErrorKind::RsaFailedSigning
            | ErrorKind::Signing(_)
            | ErrorKind::InvalidKeyFormat => TokenError::Key(err.to_string()),
            _ => TokenError::Malformed(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::errors::{new_error, ErrorKind};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    /// A key that cannot sign is a key error, of whichever type the key is.
    #[test]
    fn a_key_that_cannot_sign_is_a_key_error() {
        for (alg, key) in [
            (Algorithm::EdDSA, EncodingKey::from_ed_der(b"no key")),
            (Algorithm::ES256, EncodingKey::from_ec_der(b"no key")),
            (Algorithm::RS256, EncodingKey::from_rsa_der(b"no key")),
        ] {
            let e = jsonwebtoken::encode(&Header::new(alg), &(), &key).unwrap_err();
            let e = TokenError::from(e);
            assert!(matches!(e, TokenError::Key(_)), "{alg:?}: {e:?}");
        }
    }

    #[test]
    fn each_kind_of_jwt_error_has_its_token_error() {
        let of = |kind| TokenError::from(new_error(kind));
        assert!(matches!(
            of(ErrorKind::InvalidSignature),
            TokenError::InvalidSignature
        ));
        assert!(matches!(
            of(ErrorKind::ExpiredSignature),
            TokenError::Expired
        ));
        assert!(matches!(
            of(ErrorKind::InvalidIssuer),
            TokenError::WrongIssuer
        ));
        assert!(matches!(
            of(ErrorKind::InvalidAudience),
            TokenError::WrongAudience
        ));
        for kind in [
            ErrorKind::InvalidEcdsaKey,
            ErrorKind::InvalidEddsaKey,
            ErrorKind::InvalidRsaKey("why".into()),
            ErrorKind::RsaFailedSigning,
            ErrorKind::Signing("why".into()),
            ErrorKind::InvalidKeyFormat,
        ] {
            assert!(matches!(of(kind.clone()), TokenError::Key(_)), "{kind:?}");
        }
        for kind in [
            ErrorKind::InvalidToken,
            ErrorKind::InvalidAlgorithm,
            ErrorKind::InvalidAlgorithmName,
            ErrorKind::MissingAlgorithm,
            ErrorKind::UnsupportedAlgorithm,
            ErrorKind::MissingRequiredClaim("exp".into()),
            ErrorKind::InvalidClaimFormat("exp".into()),
        ] {
            assert!(
                matches!(of(kind.clone()), TokenError::Malformed(_)),
                "{kind:?}"
            );
        }
    }
}
