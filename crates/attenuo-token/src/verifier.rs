//! Strict verification of delegation tokens.

use attenuo_core::DelegationChain;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use time::OffsetDateTime;

use crate::claims::{ou_sig_message, ActClaim, Claims, OU_SIG_VERSION, TOKEN_TYPE};
use crate::error::TokenError;
use crate::jose::CompactJws;
use crate::keys::PublicKey;
use crate::verifying_key::{KeyAlgorithm, VerifyingKey};

/// A successfully verified token: the chain to authorize against and the full claim set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// The delegation chain, already validated at the verification time.
    pub chain: DelegationChain,
    /// All claims as they appeared in the token.
    pub claims: Claims,
    /// The time from which one of the keys that verified the token is trusted no more: the
    /// earlier `verify_until` of the key that signed it and of the key `ou_kid` names. `None`
    /// when neither has such a time, as every key but a delegated one ([`crate::delegation`]) and
    /// one that [`crate::Issuer::trust_directly_until`] gave an end, which counts here in the same
    /// way. Whoever keeps a verified token to use it again must stop here,
    /// whatever its `exp` says, since no later check of the signature is made for it.
    pub trusted_until: Option<OffsetDateTime>,
}

/// The earlier of two times, where `None` is no time at all.
fn earlier(a: Option<OffsetDateTime>, b: Option<OffsetDateTime>) -> Option<OffsetDateTime> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// What [`Verifier::decode_signed`] read once the signature verified.
pub(crate) struct Signed<T> {
    /// The header's `typ`.
    pub(crate) typ: Option<String>,
    pub(crate) claims: T,
    /// The time from which the key that signed is refused, if it has one.
    until: Option<OffsetDateTime>,
}

/// Public-key-only verifier for delegation tokens.
///
/// A `Verifier` holds no secret and can live in every proxy or resource server. It trusts a set
/// of issuer keys, each named by its `kid` (normally the current key plus, during a rotation,
/// the retired one). Each is an Ed25519 or a P-256 key and has the one algorithm of its kind
/// ([`VerifyingKey`]). A token whose header names a `kid` is checked against that key only, and
/// refused when its `alg` is not that key's; an unknown `kid` is rejected. A token without a
/// `kid` is tried against each key whose algorithm its `alg` names. The
/// originating-user signature `ou_sig` (version 3 only) must verify under the trusted key its
/// `ou_kid` names: it is made once at the root and copied into children, which may be signed
/// by a newer key. Both lookups pick one key, so a miss costs the same however many keys are
/// trusted; nearly all of it is the two signature checks (`benches/verify.rs`).
///
/// A delegated token key ([`crate::delegation`]) is trusted until its `verify_until` only, and a
/// key that signed tokens directly before a change to delegated ones until the end the issuer
/// gave it ([`crate::Issuer::trust_directly_until`]). From then on the verifier treats it as a
/// key it does not know, by the `now` of each call.
#[derive(Clone)]
pub struct Verifier {
    keys: Vec<TrustedKey>,
    issuer: String,
    audience: String,
    max_depth: usize,
}

#[derive(Clone)]
struct TrustedKey {
    /// The name a token calls the key by. `None` for a key that a JWKS lists without one: only
    /// a token without a `kid` is checked with it.
    kid: Option<String>,
    key: VerifyingKey,
    /// The time from which the key is refused, if it has one.
    until: Option<OffsetDateTime>,
}

impl TrustedKey {
    fn new(key: VerifyingKey, until: Option<OffsetDateTime>) -> Self {
        Self {
            kid: Some(key.kid()),
            key,
            until,
        }
    }

    fn is_trusted_at(&self, now: OffsetDateTime) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field(
                "keys",
                &self.keys.iter().map(|k| &k.key).collect::<Vec<_>>(),
            )
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("max_depth", &self.max_depth)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// A verifier that trusts an issuer's `keys`, each until its time if it has one.
    pub(crate) fn new(
        keys: impl IntoIterator<Item = (PublicKey, Option<OffsetDateTime>)>,
        issuer: String,
        audience: String,
        max_depth: usize,
    ) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|(key, until)| TrustedKey::new(VerifyingKey::ed25519(key), until))
                .collect(),
            issuer,
            audience,
            max_depth,
        }
    }

    /// Build a verifier from the issuer's `PUBLIC KEY` PEM (see `Issuer::public_key_pem`).
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `public_pem` has no `PUBLIC KEY` block, its body is not base64,
    /// or it is not the SubjectPublicKeyInfo of an Ed25519 or a P-256 key
    /// ([`VerifyingKey::from_public_pem`]).
    pub fn from_public_pem(
        issuer: &str,
        audience: &str,
        max_depth: usize,
        public_pem: &str,
    ) -> Result<Self, TokenError> {
        Self::without_keys(issuer, audience, max_depth).with_public_pem(public_pem)
    }

    /// Build a verifier from the issuer's JWKS (`{"keys": [...]}`, what its
    /// `/.well-known/jwks.json` answers). It trusts each Ed25519 and each P-256 key of the
    /// document under the `kid` listed with it, the first one when two have the same. A key of
    /// another kind is skipped, and so is one that cannot be used
    /// ([`VerifyingKey::from_jwk`] says why): the others still verify. A document with no usable
    /// key gives a verifier that refuses every token.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `jwks` has no `keys` array.
    pub fn from_jwks(
        issuer: &str,
        audience: &str,
        max_depth: usize,
        jwks: &serde_json::Value,
    ) -> Result<Self, TokenError> {
        let list = jwks
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| TokenError::Key("the JWKS has no `keys` array".into()))?;
        let mut verifier = Self::without_keys(issuer, audience, max_depth);
        for jwk in list {
            if let Ok(Some(key)) = VerifyingKey::from_jwk(jwk) {
                let kid = jwk.get("kid").and_then(serde_json::Value::as_str);
                verifier.keys.push(TrustedKey {
                    kid: kid.map(str::to_owned),
                    key,
                    until: None,
                });
            }
        }
        Ok(verifier)
    }

    fn without_keys(issuer: &str, audience: &str, max_depth: usize) -> Self {
        Self::new([], issuer.to_owned(), audience.to_owned(), max_depth)
    }

    /// Trust one more key, given as a `PUBLIC KEY` PEM (for example a retired issuer key
    /// during a rotation). Adding a key that is in the verifier already is a no-op, also when it
    /// is past its time: it stays refused then.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `public_pem` has no `PUBLIC KEY` block, its body is not base64,
    /// or it is not the SubjectPublicKeyInfo of an Ed25519 or a P-256 key
    /// ([`VerifyingKey::from_public_pem`]).
    pub fn with_public_pem(mut self, public_pem: &str) -> Result<Self, TokenError> {
        let key = TrustedKey::new(VerifyingKey::from_public_pem(public_pem)?, None);
        if !self
            .keys
            .iter()
            .any(|k| k.key == key.key && k.kid == key.kid)
        {
            self.keys.push(key);
        }
        Ok(self)
    }

    /// The `kid` of every trusted key that has one, those past their time included.
    pub fn key_ids(&self) -> Vec<String> {
        self.keys.iter().filter_map(|k| k.kid.clone()).collect()
    }

    /// The one key that `kid` names, if it is trusted at `now`.
    fn key_named(&self, kid: &str, now: OffsetDateTime) -> Option<&TrustedKey> {
        self.keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid) && k.is_trusted_at(now))
    }

    /// The issuer identifier this verifier accepts.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The audience this verifier accepts.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Maximum delegation depth this verifier accepts.
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Check the signature of `token` and decode its header `typ` and its claims.
    ///
    /// The key is the one trusted at `now` that the header's `kid` names, and the header's `alg`
    /// must be that key's algorithm, or the token is refused before any signature is computed.
    /// A token without a `kid` is tried under each trusted key whose algorithm `alg` names. So
    /// `alg` never chooses how a key is used (ADR-0047 section 1). Nothing else is checked but
    /// the absence of `crit` ([`crate::jose::check_crit`]).
    pub(crate) fn decode_signed<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<Signed<T>, TokenError> {
        let jws = CompactJws::parse(token).map_err(|why| TokenError::Malformed(why.into()))?;
        let has_alg = |k: &&TrustedKey| k.key.algorithm().name() == jws.header.alg;
        let candidates: Vec<&TrustedKey> = match &jws.header.kid {
            Some(kid) => {
                let named = self
                    .key_named(kid, now)
                    .ok_or_else(|| TokenError::UnknownKeyId(kid.clone()))?;
                Some(named).into_iter().filter(has_alg).collect()
            }
            None => self
                .keys
                .iter()
                .filter(|k| k.is_trusted_at(now))
                .filter(has_alg)
                .collect(),
        };
        if candidates.is_empty() {
            // A token without a `kid` whose algorithm is a known one lacks only the key.
            let known = [KeyAlgorithm::EdDsa, KeyAlgorithm::Es256];
            if jws.header.kid.is_none() && known.iter().any(|a| a.name() == jws.header.alg) {
                return Err(TokenError::InvalidSignature);
            }
            return Err(TokenError::Malformed(
                "the header's `alg` is not the algorithm of a key trusted for this token".into(),
            ));
        }
        let signed_by = candidates
            .into_iter()
            .find(|k| k.key.verify(jws.signing_input, &jws.signature))
            .ok_or(TokenError::InvalidSignature)?;
        let claims = URL_SAFE_NO_PAD
            .decode(jws.payload)
            .map_err(|e| TokenError::Malformed(format!("Base64 error: {e}")))?;
        let claims = serde_json::from_slice(&claims)
            .map_err(|e| TokenError::Malformed(format!("JSON error: {e}")))?;
        Ok(Signed {
            typ: jws.header.typ,
            claims,
            until: signed_by.until,
        })
    }

    /// Verify `token` as of `now`, for a caller that does not know which MCP endpoint it is at:
    /// every check of [`Self::verify_ignoring_resources`], and a token bound to RFC 8707
    /// resources (ADR-0032) is refused with [`TokenError::ResourceBound`]`(None)`. A token
    /// bound to no resource passes. An endpoint that checks the binding itself verifies with
    /// [`Self::verify_for`] instead, and a caller that reads [`Claims::resources`] itself (as
    /// the attenuo server does) with [`Self::verify_ignoring_resources`].
    ///
    /// # Errors
    ///
    /// As [`Self::verify_ignoring_resources`], then [`TokenError::ResourceBound`].
    pub fn verify(&self, token: &str, now: OffsetDateTime) -> Result<VerifiedToken, TokenError> {
        let v = self.verify_ignoring_resources(token, now)?;
        if v.claims.is_resource_bound() {
            return Err(TokenError::ResourceBound(None));
        }
        Ok(v)
    }

    /// Verify `token` as of `now` for the MCP endpoint whose canonical URL is `resource`: every
    /// check of [`Self::verify_ignoring_resources`], and a token bound to resources must name
    /// `resource` exactly (byte for byte). A token bound to no resource passes, as before
    /// resource indicators.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_ignoring_resources`], then [`TokenError::ResourceBound`] with
    /// `resource`.
    pub fn verify_for(
        &self,
        token: &str,
        resource: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedToken, TokenError> {
        let v = self.verify_ignoring_resources(token, now)?;
        if !v.claims.is_bound_to(resource) {
            return Err(TokenError::ResourceBound(Some(resource.to_owned())));
        }
        Ok(v)
    }

    /// Verify `token` as of `now`, **without enforcing its RFC 8707 resources**: a token bound
    /// to resources passes here wherever it is used, and the caller must hold it to them
    /// ([`Claims::resources`], [`Claims::is_bound_to`]). Use [`Self::verify`] or
    /// [`Self::verify_for`] unless you do.
    ///
    /// Checks, in order: no `crit` in the header (RFC 7515 section 4.1.11, [`crate::jose`]);
    /// the signature, under a trusted key and by that key's algorithm; header and claim `typ`;
    /// `iss`; `aud` (the audience,
    /// its first member when it is an array, see [`Claims`]); `exp` against
    /// `now`; `sub`/`act` consistency with the chain; `ou_sig_v` (only 3 is accepted) and
    /// `ou_sig` over `iss`, the originating-user block and the root hop, under the `ou_kid` key;
    /// and finally `chain.validate_at(now, max_depth)`. Time is taken from `now`, never from the
    /// system clock, so callers control leeway and tests are deterministic.
    ///
    /// # Errors
    ///
    /// The first failed check, in the order above: [`TokenError::Malformed`] for a header with
    /// `crit` or an `alg` that is not the key's; [`TokenError::UnknownKeyId`] or
    /// [`TokenError::InvalidSignature`] for the signature; [`TokenError::Malformed`] for a token
    /// that is not a JWT of these claims (an `aud` array whose resources are not sorted, unique
    /// and other than the audience among them), or whose `sub`, `act` or `exp` disagree with the chain,
    /// or whose `cnf.jkt` is ill-formed; [`TokenError::WrongType`]; [`TokenError::WrongIssuer`];
    /// [`TokenError::WrongAudience`]; [`TokenError::Expired`];
    /// [`TokenError::UnsupportedOuSig`] for an `ou_sig_v` other than 3;
    /// [`TokenError::InvalidSignature`] when `ou_kid` names no key trusted at `now` or `ou_sig`
    /// does not verify; and [`TokenError::Chain`] from the chain's own validation.
    pub fn verify_ignoring_resources(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedToken, TokenError> {
        let Signed { typ, claims, until } = self.decode_signed::<Claims>(token, now)?;

        if typ.as_deref() != Some(TOKEN_TYPE) || claims.typ != TOKEN_TYPE {
            return Err(TokenError::WrongType);
        }
        if claims.iss != self.issuer {
            return Err(TokenError::WrongIssuer);
        }
        if claims.aud != self.audience {
            return Err(TokenError::WrongAudience);
        }
        if claims.exp <= now.unix_timestamp() {
            return Err(TokenError::Expired);
        }
        if claims.sub != claims.chain.originating_user.subject {
            return Err(TokenError::Malformed(
                "`sub` does not match the chain's originating user".into(),
            ));
        }
        if ActClaim::from_chain(&claims.chain).as_ref() != Some(&claims.act) {
            return Err(TokenError::Malformed(
                "`act` does not match the chain's hops".into(),
            ));
        }
        let last_exp = claims
            .chain
            .hops
            .last()
            .map(|h| h.expires_at.unix_timestamp())
            .ok_or(TokenError::Chain(attenuo_core::ChainError::NoHops))?;
        if last_exp != claims.exp {
            return Err(TokenError::Malformed(
                "`exp` does not match the last hop's expiry".into(),
            ));
        }
        if let Some(cnf) = claims.cnf.as_ref().filter(|c| !c.is_well_formed()) {
            return Err(TokenError::Malformed(format!(
                "`cnf.{}` is not a SHA-256 thumbprint",
                cnf.member()
            )));
        }
        if claims.ou_sig_v != OU_SIG_VERSION {
            // A missing claim deserializes as 0: a version-1 token from before SR-14.
            return Err(TokenError::UnsupportedOuSig(claims.ou_sig_v.max(1)));
        }
        // `ou_kid` picks the one key `ou_sig` is checked under. An `ou_kid` that names no
        // trusted key, or an empty or missing one, fails here instead of falling back to trying
        // every key: every version-3 token carries `ou_kid` (it came with version 2), so a
        // fallback would serve no token anyone minted, and it would let the token itself
        // choose a slow path of one signature check per trusted key. (Only a token whose outer
        // signature already verified gets this far, so today that would take a trusted key;
        // the check stays one key so it never depends on that ordering.)
        // The key also says by which algorithm: after a change of the issuer key, `ou_sig` and the
        // token's own signature may have different ones.
        let ou_key = self
            .key_named(&claims.ou_kid, now)
            .ok_or(TokenError::InvalidSignature)?;
        let root = claims
            .chain
            .hops
            .first()
            .ok_or(TokenError::Chain(attenuo_core::ChainError::NoHops))?;
        let message = ou_sig_message(&claims.iss, &claims.chain.originating_user, root);
        if !ou_key.key.verify_b64(&message, &claims.ou_sig) {
            return Err(TokenError::InvalidSignature);
        }
        claims.chain.validate_at(now, self.max_depth)?;

        Ok(VerifiedToken {
            trusted_until: earlier(until, ou_key.until),
            chain: claims.chain.clone(),
            claims,
        })
    }
}
