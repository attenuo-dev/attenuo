//! Strict verification of delegation tokens.

use attenuo_core::DelegationChain;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use time::OffsetDateTime;

use crate::claims::{ou_sig_message, ActClaim, Claims, OU_SIG_VERSION, TOKEN_TYPE};
use crate::error::TokenError;
use crate::keys::PublicKey;

/// A successfully verified token: the chain to authorize against and the full claim set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// The delegation chain, already validated at the verification time.
    pub chain: DelegationChain,
    /// All claims as they appeared in the token.
    pub claims: Claims,
    /// The time from which one of the keys that verified the token is trusted no more: the
    /// earlier `verify_until` of the key that signed it and of the key `ou_kid` names. `None`
    /// when neither has such a time, as every key but a delegated one
    /// ([`crate::delegation`]). Whoever keeps a verified token to use it again must stop here,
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
    pub(crate) header: jsonwebtoken::Header,
    pub(crate) claims: T,
    /// The time from which the key that signed is refused, for a delegated key.
    until: Option<OffsetDateTime>,
}

/// Public-key-only verifier for delegation tokens.
///
/// A `Verifier` holds no secret and can live in every proxy or resource server. It trusts a set
/// of issuer keys, each named by its `kid` (normally the current key plus, during a rotation,
/// the retired one). A token whose header names a `kid` is checked against that key only; an
/// unknown `kid` is rejected. A token without a `kid` is tried against each key. The
/// originating-user signature `ou_sig` (version 3 only) must verify under the trusted key its
/// `ou_kid` names: it is made once at the root and copied into children, which may be signed
/// by a newer key. Both lookups pick one key, so a miss costs the same however many keys are
/// trusted; nearly all of it is the two Ed25519 verifications (`benches/verify.rs`).
///
/// A delegated token key ([`crate::delegation`]) is trusted until its `verify_until` only.
/// From then on the verifier treats it as a key it does not know, by the `now` of each call.
#[derive(Clone)]
pub struct Verifier {
    keys: Vec<TrustedKey>,
    issuer: String,
    audience: String,
    max_depth: usize,
}

#[derive(Clone)]
struct TrustedKey {
    kid: String,
    public_key: PublicKey,
    decoding_key: DecodingKey,
    /// The time from which the key is refused, for a delegated key.
    until: Option<OffsetDateTime>,
}

impl TrustedKey {
    fn new(public_key: PublicKey, until: Option<OffsetDateTime>) -> Self {
        Self {
            kid: public_key.kid(),
            decoding_key: DecodingKey::from_ed_der(public_key.raw()),
            public_key,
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
                "kids",
                &self.keys.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            )
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("max_depth", &self.max_depth)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// A verifier that trusts `keys`, each until its time if it has one.
    pub(crate) fn new(
        keys: impl IntoIterator<Item = (PublicKey, Option<OffsetDateTime>)>,
        issuer: String,
        audience: String,
        max_depth: usize,
    ) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|(key, until)| TrustedKey::new(key, until))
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
    /// or it is not an Ed25519 SubjectPublicKeyInfo.
    pub fn from_public_pem(
        issuer: &str,
        audience: &str,
        max_depth: usize,
        public_pem: &str,
    ) -> Result<Self, TokenError> {
        Ok(Self::new(
            [(PublicKey::from_pem(public_pem)?, None)],
            issuer.to_owned(),
            audience.to_owned(),
            max_depth,
        ))
    }

    /// Trust one more key, given as a `PUBLIC KEY` PEM (for example a retired issuer key
    /// during a rotation). Adding a key that is already trusted is a no-op.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `public_pem` has no `PUBLIC KEY` block, its body is not base64,
    /// or it is not an Ed25519 SubjectPublicKeyInfo.
    pub fn with_public_pem(mut self, public_pem: &str) -> Result<Self, TokenError> {
        let key = PublicKey::from_pem(public_pem)?;
        if !self.keys.iter().any(|k| k.public_key == key) {
            self.keys.push(TrustedKey::new(key, None));
        }
        Ok(self)
    }

    /// The `kid` of every trusted key, those past their time included.
    pub fn key_ids(&self) -> Vec<String> {
        self.keys.iter().map(|k| k.kid.clone()).collect()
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

    /// Check the EdDSA signature of `token` under the key trusted at `now` that its header `kid`
    /// names (or under each of them, without a `kid`) and decode its header and claims. Nothing but
    /// the signature, the algorithm and the absence of `crit` ([`crate::jose::check_crit`]) is
    /// checked.
    pub(crate) fn decode_signed<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<Signed<T>, TokenError> {
        // Let jsonwebtoken check only the signature and algorithm; every other check is the
        // caller's, with the caller's clock, mapped to a precise TokenError variant.
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        let header = jsonwebtoken::decode_header(token)?;
        // `jsonwebtoken`'s header drops the members it does not know, `crit` among them, so
        // the header is read again as JSON for it.
        let raw = crate::jose::header_of(token)
            .ok_or_else(|| TokenError::Malformed("the header is not a JSON object".into()))?;
        crate::jose::check_crit(&raw).map_err(|why| TokenError::Malformed(why.into()))?;
        let mut trusted = self.keys.iter().filter(|k| k.is_trusted_at(now));
        let candidates: Vec<&TrustedKey> = match header.kid.as_deref() {
            Some(kid) => match trusted.find(|k| k.kid == kid) {
                Some(k) => vec![k],
                None => return Err(TokenError::UnknownKeyId(kid.to_owned())),
            },
            None => trusted.collect(),
        };
        let mut result = Err(TokenError::InvalidSignature);
        for key in candidates {
            match jsonwebtoken::decode::<T>(token, &key.decoding_key, &validation) {
                Ok(d) => {
                    result = Ok((d, key.until));
                    break;
                }
                Err(e) => result = Err(e.into()),
            }
        }
        let (data, until) = result?;
        Ok(Signed {
            header: data.header,
            claims: data.claims,
            until,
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
    /// EdDSA signature; header and claim `typ`; `iss`; `aud` (the audience,
    /// its first member when it is an array, see [`Claims`]); `exp` against
    /// `now`; `sub`/`act` consistency with the chain; `ou_sig_v` (only 3 is accepted) and
    /// `ou_sig` over `iss`, the originating-user block and the root hop, under the `ou_kid` key;
    /// and finally `chain.validate_at(now, max_depth)`. Time is taken from `now`, never from the
    /// system clock, so callers control leeway and tests are deterministic.
    ///
    /// # Errors
    ///
    /// The first failed check, in the order above: [`TokenError::Malformed`] for a header with
    /// `crit`; [`TokenError::UnknownKeyId`] or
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
        let Signed {
            header,
            claims,
            until,
        } = self.decode_signed::<Claims>(token, now)?;

        if header.typ.as_deref() != Some(TOKEN_TYPE) || claims.typ != TOKEN_TYPE {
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
        // choose a slow path of one Ed25519 check per trusted key. (Only a token whose outer
        // signature already verified gets this far, so today that would take a trusted key;
        // the check stays one key so it never depends on that ordering.)
        let ou_key = self
            .keys
            .iter()
            .find(|k| k.kid == claims.ou_kid && k.is_trusted_at(now))
            .ok_or(TokenError::InvalidSignature)?;
        let root = claims
            .chain
            .hops
            .first()
            .ok_or(TokenError::Chain(attenuo_core::ChainError::NoHops))?;
        let message = ou_sig_message(&claims.iss, &claims.chain.originating_user, root);
        if !ou_key.public_key.verify_detached(&message, &claims.ou_sig) {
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
