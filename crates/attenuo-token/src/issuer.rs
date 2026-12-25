//! Minting root tokens and performing RFC 8693 exchanges.

use std::sync::Arc;

use attenuo_core::{AgentId, CapabilitySet, DelegationChain, LeaseId, OriginatingUser};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, Header};
use time::{Duration, OffsetDateTime};

use crate::claims::{
    normalize_resources, ou_sig_message, ActClaim, Claims, MayAct, OU_SIG_VERSION, TOKEN_TYPE,
};
use crate::delegation::{DelegatedKey, Delegation};
use crate::detached::DetachedSigner;
use crate::dpop::Confirmation;
use crate::error::TokenError;
use crate::keys::{PublicKey, SigningKey};
use crate::signer::{ExternalSigner, IssuerKey, SignerError, SignerErrorKind};
use crate::verifier::Verifier;

/// Static configuration of an [`Issuer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerConfig {
    /// Value of the `iss` claim; verifiers must be configured with the same string.
    pub issuer: String,
    /// Value of the `aud` claim: the proxy or resource the tokens are meant for.
    pub audience: String,
    /// Maximum number of hops a chain may have (see `attenuo_core::chain::DEFAULT_MAX_DEPTH`).
    pub max_depth: usize,
    /// Lifetime used when a caller does not request one.
    pub default_ttl: Duration,
}

/// Optional parts of a root issuance or an exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssueOptions {
    /// `may_act` for the new token (RFC 8693 §4.4): who may exchange it next.
    pub may_act: Option<MayAct>,
    /// An upper bound on the new token's expiry besides the requested TTL and (for an
    /// exchange) the parent's expiry; for example the `exp` of the actor token that
    /// authenticated the exchange. At or before `now` fails with [`TokenError::NoLifetimeLeft`].
    pub not_after: Option<OffsetDateTime>,
    /// Bind the new token (`cnf`): to a key (`jkt`, RFC 9449), for which the caller has verified
    /// a DPoP proof, or to a TLS client certificate (`x5t#S256`, RFC 8705 §3), which the caller
    /// has seen on the request. For an exchange of a bound parent this is mandatory
    /// ([`TokenError::BindingRequired`]) and of the parent's kind
    /// ([`TokenError::BindingMismatch`]); whoever calls [`Issuer::exchange_with`] must also have
    /// checked possession of the parent's key or certificate, since the issuer cannot see the
    /// request.
    pub cnf: Option<Confirmation>,
    /// The RFC 8707 resources to bind the new token to ([`Claims::resources`], ADR-0032). For a
    /// root token, empty means bound to no resource. For an exchange, empty means the parent's
    /// resources (none for an unbound parent); otherwise each must be one of the parent's when
    /// the parent is bound ([`TokenError::ResourceNotInParent`]). The issuer checks only the
    /// token format's rules ([`crate::claims::normalize_resources`]); that each one names a
    /// resource the server serves is the caller's check.
    pub resources: Vec<String>,
}

impl IssueOptions {
    /// The TTL to use: `ttl` (or `default`), capped at `not_after - now`. A TTL under one
    /// second is refused ([`ChainError::TtlOutOfRange`](attenuo_core::ChainError::TtlOutOfRange)):
    /// it would mint a token that has expired when it is issued.
    fn ttl(
        &self,
        ttl: Option<Duration>,
        default: Duration,
        now: OffsetDateTime,
    ) -> Result<Duration, TokenError> {
        let ttl = ttl.unwrap_or(default);
        if ttl < Duration::seconds(1) {
            return Err(TokenError::Chain(attenuo_core::ChainError::TtlOutOfRange));
        }
        match self.not_after {
            None => Ok(ttl),
            Some(limit) => {
                let left = limit - now;
                if left < Duration::seconds(1) {
                    return Err(TokenError::NoLifetimeLeft(format!(
                        "capped at {limit}, which is not after now"
                    )));
                }
                Ok(ttl.min(left))
            }
        }
    }
}

/// A minted token together with the data it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// The compact JWS.
    pub token: String,
    /// The chain embedded in the token.
    pub chain: DelegationChain,
    /// When the token (and its last hop) expires.
    pub expires_at: OffsetDateTime,
    /// Lease of the hop this token was minted for. Revoke it to deny this hop and everything
    /// delegated from it.
    pub lease: LeaseId,
    /// The key binding, when the token is sender-constrained.
    pub cnf: Option<Confirmation>,
    /// The RFC 8707 resources the token is bound to ([`Claims::resources`]); empty for none.
    pub resources: Vec<String>,
}

/// Holder of the signing key. Mints root tokens and exchanges them for narrower child tokens.
///
/// Every token an `Issuer` produces embeds a `DelegationChain` built with `DelegationChain::root`
/// or `DelegationChain::extend` from `attenuo-core`, so attenuation and expiry monotonicity are
/// enforced by the same code that verifiers run.
///
/// The tokens are signed with the issuer key, or with a short-lived key in memory that the
/// issuer key certified ([`Issuer::with_delegated_tokens`], [`crate::delegation`]).
pub struct Issuer {
    pub(crate) key: Arc<IssuerKey>,
    /// Retired public keys that still verify (rotation overlap); never used to sign.
    pub(crate) previous: Vec<PublicKey>,
    /// Which key signs the tokens, and the delegated keys that are trusted.
    pub(crate) delegation: Delegation,
    pub(crate) config: IssuerConfig,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("config", &self.config)
            .field("public_key", &self.key.public_key())
            .finish_non_exhaustive()
    }
}

/// The public half of a `PRIVATE KEY` PEM, or the key of a `PUBLIC KEY` PEM.
fn previous_public_key(pem: &str) -> Result<PublicKey, TokenError> {
    if pem.contains("-----BEGIN PRIVATE KEY-----") {
        Ok(SigningKey::from_pem(pem)?.public_key())
    } else {
        PublicKey::from_pem(pem)
    }
}

impl Issuer {
    /// Create an issuer with a fresh random Ed25519 key pair.
    ///
    /// # Panics
    /// Panics if the system random number generator is unavailable, which is a fatal
    /// environment error rather than a recoverable one.
    pub fn generate(config: IssuerConfig) -> Self {
        let key = SigningKey::generate().expect("system RNG available");
        Self::with_key(config, key)
    }

    /// Create an issuer from a PKCS#8 `PRIVATE KEY` PEM holding an Ed25519 key.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `private_pem` has no `PRIVATE KEY` block, its body is not
    /// base64, or the DER is not an Ed25519 PKCS#8 key.
    pub fn from_pem(config: IssuerConfig, private_pem: &str) -> Result<Self, TokenError> {
        Ok(Self::with_key(config, SigningKey::from_pem(private_pem)?))
    }

    fn with_key(config: IssuerConfig, key: SigningKey) -> Self {
        Self {
            key: Arc::new(IssuerKey::File(key)),
            previous: Vec::new(),
            delegation: Delegation::default(),
            config,
        }
    }

    /// Create an issuer whose key is held by `signer` (a KMS or an HSM, ADR-0035). Every
    /// signature it makes is asked of `signer` and checked against `signer`'s public key before
    /// it is used. The tokens are the bytes a file key holding the same private key would make.
    ///
    /// This does not call `signer`; run [`Issuer::self_test`] before putting it in service.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the signer's public key is a point of small order or not
    /// canonically encoded ([`crate::is_weak_ed25519_key`]): some signatures verify under such
    /// a key for any message, so checking signatures against it would prove nothing.
    pub fn with_external_signer(
        config: IssuerConfig,
        signer: Arc<dyn ExternalSigner>,
    ) -> Result<Self, TokenError> {
        Ok(Self {
            key: Arc::new(IssuerKey::external(signer)?),
            previous: Vec::new(),
            delegation: Delegation::default(),
            config,
        })
    }

    /// The backend of the external signer that holds the key (`vault`, `gcp_kms`,
    /// `pkcs11`), or `None` for a key in a file or generated.
    pub fn signer_backend(&self) -> Option<&'static str> {
        self.key.backend()
    }

    /// Check that the external signer signs with the key it names: sign a fixed message twice
    /// (under a reserved context, so it is no token or checkpoint), check both signatures
    /// against the public key, and check they are equal, since Ed25519 signatures are
    /// deterministic and [`Issuer::secret_material`] relies on that. For a signer that says it
    /// is not deterministic ([`ExternalSigner::is_deterministic`]) both must verify and may
    /// differ. A file key passes without signing anything.
    ///
    /// # Errors
    ///
    /// [`TokenError::Signer`] when the signer gives no signature, one that does not verify, or
    /// two different ones although it says it is deterministic.
    pub fn self_test(&self) -> Result<(), TokenError> {
        let IssuerKey::External { signer, .. } = self.key.as_ref() else {
            return Ok(());
        };
        let message = Self::self_test_message(&self.key_id());
        let first = self.key.sign_raw(&message)?;
        let second = self.key.sign_raw(&message)?;
        if !signer.is_deterministic() {
            return Ok(());
        }
        deterministic(signer.backend(), &first, &second)
    }

    /// The message that [`Issuer::self_test`] has the key `kid` sign. Its context is reserved,
    /// so its signature is of no use for anything else, and an external signer may have its
    /// backend sign it too, to see whether it still does.
    pub fn self_test_message(kid: &str) -> Vec<u8> {
        crate::detached::frame(crate::signer::SELF_TEST_CONTEXT, kid.as_bytes())
    }

    /// Whether the key gives the same signature for the same message every time: always for a
    /// file key, as the signer says for an external one
    /// ([`ExternalSigner::is_deterministic`]). When it does not, [`Issuer::secret_material`]
    /// fails and the caller needs a secret from elsewhere.
    pub fn signs_deterministically(&self) -> bool {
        self.key.is_deterministic()
    }

    /// Bytes only this key's holder can compute, the same for the key on every start and
    /// replica: what the server keys its DPoP nonces and subject digests with. For a file key
    /// it is the private key PEM, as before external signers. For an external signer it is the
    /// signer's Ed25519 signature over a fixed message under a reserved context (one call to
    /// the signer); the signature is checked, and never published.
    ///
    /// # Errors
    ///
    /// [`TokenError::Signer`] when the external signer gives no usable signature, and
    /// [`TokenError::Key`] when it does not sign deterministically
    /// ([`Issuer::signs_deterministically`]): its signature would be another secret on every
    /// start and replica. The signer is not asked then.
    pub fn secret_material(&self) -> Result<Vec<u8>, TokenError> {
        if !self.signs_deterministically() {
            return Err(TokenError::Key(
                "the external signer does not sign deterministically, so no secret can be made \
                 from its signature"
                    .into(),
            ));
        }
        match self.key.file() {
            Some(k) => Ok(k.private_pem().into_bytes()),
            None => self
                .key
                .sign_raw(&crate::detached::frame(crate::signer::SECRET_CONTEXT, b"")),
        }
    }

    /// Also trust tokens signed by a retired key given as its raw 32-byte Ed25519 public key
    /// (an earlier version of an external signer's key). As [`Issuer::trust_previous_key`].
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the key is weak ([`crate::is_weak_ed25519_key`]) or is a
    /// delegated key this issuer trusts or withdrew.
    pub fn trust_previous_public_key(&mut self, raw: [u8; 32]) -> Result<(), TokenError> {
        self.add_previous(PublicKey::from_raw(raw)?)
    }

    /// A retired key verifies the audit chain too ([`Issuer::trusted_public_keys`]), which a
    /// delegated key must not.
    fn add_previous(&mut self, key: PublicKey) -> Result<(), TokenError> {
        if self.delegation.knows(&key) {
            return Err(TokenError::Key(format!(
                "{} is a delegated token key; it cannot be trusted as a retired issuer key",
                key.kid()
            )));
        }
        if key != self.key.public_key() && !self.previous.contains(&key) {
            self.previous.push(key);
        }
        Ok(())
    }

    /// The `kid` a raw 32-byte Ed25519 public key has (as [`Issuer::key_id`]).
    pub fn public_key_id(raw: [u8; 32]) -> String {
        PublicKey::kid_of_raw(raw)
    }

    /// Also trust tokens signed by a retired key, given as a `PUBLIC KEY` or `PRIVATE KEY` PEM
    /// (only the public half is used). The key never signs. Use this during a rotation, so
    /// tokens minted before the switch keep verifying (and can still be exchanged) until they
    /// expire. Adding the current key again is a no-op.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `pem` is neither a parseable Ed25519 `PRIVATE KEY` nor a
    /// `PUBLIC KEY` block holding an Ed25519 SubjectPublicKeyInfo, and when it holds a
    /// delegated key this issuer trusts or withdrew.
    pub fn trust_previous_key(&mut self, pem: &str) -> Result<(), TokenError> {
        self.add_previous(previous_public_key(pem)?)
    }

    /// The raw 32-byte Ed25519 public keys of the retired keys, in the order they were added.
    /// The issuer key is not among them. They are what may have certified a delegated key that
    /// is still listed ([`Issuer::trust_delegated_key`]).
    pub fn previous_public_keys(&self) -> Vec<[u8; 32]> {
        self.previous.iter().map(PublicKey::to_raw).collect()
    }

    /// The `kid` a key given to [`Issuer::trust_previous_key`] (a `PUBLIC KEY` or `PRIVATE
    /// KEY` PEM) would have, without trusting it: to find two files that hold the same key.
    ///
    /// # Errors
    ///
    /// As [`Issuer::trust_previous_key`].
    pub fn previous_key_id(pem: &str) -> Result<String, TokenError> {
        Ok(previous_public_key(pem)?.kid())
    }

    /// `kid` of the issuer key. Every token's header has it, unless a delegated key signs the
    /// tokens ([`Issuer::token_key_id`]).
    pub fn key_id(&self) -> String {
        self.key.public_key().kid()
    }

    /// The `kid` and `PUBLIC KEY` PEM of the issuer key and then of every retired one: the keys
    /// that verify the audit chain. While the issuer key signs the tokens and no delegated key
    /// is trusted, this is also what a JWKS endpoint publishes.
    ///
    /// A delegated key is never among them. The keys for tokens are
    /// [`Issuer::token_public_keys`].
    pub fn trusted_public_keys(&self) -> Vec<(String, String)> {
        std::iter::once(self.key.public_key())
            .chain(self.previous.iter().cloned())
            .map(|k| (k.kid(), k.to_pem()))
            .collect()
    }

    /// A cloneable handle that signs non-token payloads (audit checkpoints) with the issuer
    /// key, never a delegated one, domain-separated by a context string. See [`crate::detached`].
    pub fn detached_signer(&self) -> DetachedSigner {
        DetachedSigner::new(Arc::clone(&self.key))
    }

    /// The key that signs tokens at `now`. Without a time only the issuer key is given.
    ///
    /// # Errors
    ///
    /// When a delegated key signs the tokens and may not do so now ([`Delegation::signing_key`]).
    pub(crate) fn token_key(
        &self,
        now: Option<OffsetDateTime>,
    ) -> Result<TokenKey<'_>, TokenError> {
        Ok(match self.delegation.signing_key(now)? {
            Some((key, verify_until)) => TokenKey::Delegated { key, verify_until },
            None => TokenKey::Authority(self),
        })
    }

    /// The compact JWS of `claims` under `header`, signed with the issuer key: the file key or
    /// the external signer.
    fn sign_jws<T: serde::Serialize>(
        &self,
        header: &Header,
        claims: &T,
    ) -> Result<String, TokenError> {
        compact_jws(header, claims, |message| self.key.sign_raw(message))
    }

    /// `token` signed again by the issuer key with its header changed by `edit`, for tests
    /// of what a verifier does with a header the issuer never writes.
    #[cfg(test)]
    pub(crate) fn resign_with_header(
        &self,
        token: &str,
        edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> String {
        let mut header = crate::jose::header_of(token).expect("a compact JWS");
        edit(&mut header);
        let payload = token.split('.').nth(1).expect("a payload");
        let message = format!("{}.{payload}", jws_part(&header).expect("JSON"));
        let signature = self.key.sign_raw(message.as_bytes()).expect("a signature");
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// The configuration this issuer was built with.
    pub fn config(&self) -> &IssuerConfig {
        &self.config
    }

    /// The public half of the issuer key as a `PUBLIC KEY` PEM, for distribution to verifiers.
    pub fn public_key_pem(&self) -> String {
        self.key.public_key().to_pem()
    }

    /// The private half of the issuer key as a PKCS#8 `PRIVATE KEY` PEM, for persistence. Secret.
    ///
    /// # Panics
    ///
    /// Panics for an issuer whose key is held by an external signer: there is no private key
    /// here. Use [`Issuer::try_private_key_pem`] when the issuer may be one.
    pub fn private_key_pem(&self) -> String {
        self.try_private_key_pem()
            .expect("the issuer key is held by an external signer: no private key here")
    }

    /// The private key PEM of a file key, or `None` when an external signer holds the key.
    pub fn try_private_key_pem(&self) -> Option<String> {
        self.key.file().map(SigningKey::private_pem)
    }

    /// A verifier of this issuer's tokens, holding only public keys (the current one, any
    /// retired ones added with [`Issuer::trust_previous_key`] and the delegated ones, each until
    /// its `verify_until`) and this issuer's `iss`/`aud`/`max_depth`. When delegated keys sign the
    /// tokens the issuer key is not one of them.
    pub fn verifier(&self) -> Verifier {
        Verifier::new(
            self.token_keys(),
            self.config.issuer.clone(),
            self.config.audience.clone(),
            self.config.max_depth,
        )
    }

    /// Mint the root token: `agent` acts for `user` with `capabilities` for `ttl`
    /// (default: `config.default_ttl`), starting at `now`. A delegated key signs no token that
    /// expires after its `verify_until`: the lifetime is cut to it, here and in an exchange.
    ///
    /// This is the only place the originating-user block is signed (`ou_sig`, bound to `iss`
    /// and this root hop, see [`crate::claims::ou_sig_payload`]); exchanges copy that
    /// signature, its version and its `kid` unchanged.
    ///
    /// # Errors
    ///
    /// As [`Issuer::issue_root_with`] with default options.
    pub fn issue_root(
        &self,
        user: OriginatingUser,
        agent: AgentId,
        capabilities: CapabilitySet,
        ttl: Option<Duration>,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, TokenError> {
        self.issue_root_with(
            user,
            agent,
            capabilities,
            ttl,
            now,
            &IssueOptions::default(),
        )
    }

    /// [`Issuer::issue_root`] with [`IssueOptions`] (`may_act`, an expiry cap).
    ///
    /// # Errors
    ///
    /// [`TokenError::NoLifetimeLeft`] when `options.not_after`, or the `verify_until` of the
    /// delegated key in use, is less than a second after `now`; [`TokenError::Chain`] when
    /// [`DelegationChain::root`] refuses the hop (empty subject, agent or capabilities, an invalid
    /// capability, an unrepresentable expiry);
    /// [`TokenError::Malformed`] when a time in the chain has no RFC 3339 form or `options.cnf`
    /// is not a SHA-256 thumbprint; [`TokenError::Signer`] when an external signer holds the key
    /// and gives no usable signature, or when delegated keys sign the tokens and none is in use
    /// or `now` is outside its times (nothing is minted).
    pub fn issue_root_with(
        &self,
        user: OriginatingUser,
        agent: AgentId,
        capabilities: CapabilitySet,
        ttl: Option<Duration>,
        now: OffsetDateTime,
        options: &IssueOptions,
    ) -> Result<IssuedToken, TokenError> {
        let key = self.token_key(Some(now))?;
        self.sign_root(&key, user, agent, capabilities, ttl, now, options)
    }

    /// [`Issuer::issue_root_with`], signed with `key`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_root(
        &self,
        key: &TokenKey<'_>,
        user: OriginatingUser,
        agent: AgentId,
        capabilities: CapabilitySet,
        ttl: Option<Duration>,
        now: OffsetDateTime,
        options: &IssueOptions,
    ) -> Result<IssuedToken, TokenError> {
        let lease = new_lease();
        let chain = DelegationChain::root(
            user,
            agent,
            capabilities,
            now,
            key.ttl(options.ttl(ttl, self.config.default_ttl, now)?, now)?,
            lease.clone(),
        )?;
        // RFC 3339 has no form for a year outside 0..=9999, which `OffsetDateTime` can hold
        // (an IdP's `auth_time` of -1e11 is year -1200). The `ou_sig` encoding would panic on
        // such a chain (found by the `ou_sig` fuzz target), so refuse it here.
        serde_json::to_vec(&chain).map_err(|e| {
            TokenError::Malformed(format!("chain has no JSON form (time out of range?): {e}"))
        })?;
        let ou = OuSig {
            sig: key.sign_detached(&ou_sig_message(
                &self.config.issuer,
                &chain.originating_user,
                &chain.hops[0],
            ))?,
            kid: key.kid(),
        };
        self.mint(key, chain, ou, lease, options, now)
    }

    /// RFC 8693 token exchange: verify `parent_token`, then mint a child token for `actor` whose
    /// capabilities are `requested` (which must be covered by the parent's) and whose expiry is
    /// the earlier of `now + ttl` and the parent's expiry.
    ///
    /// Fails with [`TokenError::Chain`] when `requested` widens the parent's capabilities or the
    /// chain would exceed `max_depth`, with [`TokenError::ActorNotPermitted`] when the parent
    /// carries `may_act` and `actor` is not listed, and with the verification error if the
    /// parent token is not valid at `now`.
    ///
    /// # Errors
    ///
    /// As [`Issuer::exchange_with`] with default options: as no key is given, a key-bound
    /// parent fails with [`TokenError::BindingRequired`].
    pub fn exchange(
        &self,
        parent_token: &str,
        actor: AgentId,
        requested: CapabilitySet,
        ttl: Option<Duration>,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, TokenError> {
        self.exchange_with(
            parent_token,
            actor,
            requested,
            ttl,
            now,
            &IssueOptions::default(),
        )
    }

    /// [`Issuer::exchange`] with [`IssueOptions`]: `may_act` for the child, an expiry cap
    /// applied on top of the parent's expiry, and a binding (`cnf`). A bound parent needs a
    /// bound child: without `options.cnf` this fails with [`TokenError::BindingRequired`]. A
    /// key-bound parent (`cnf.jkt`) needs a key-bound child, which may be bound to another key
    /// than the parent's; a certificate-bound parent (`cnf.x5t#S256`) needs a child bound to
    /// the same certificate. Any other binding fails with [`TokenError::BindingMismatch`].
    /// Checking that the requester holds the parent's key or certificate is the caller's job.
    ///
    /// # Errors
    ///
    /// Any error of [`Verifier::verify`] for `parent_token` at `now`;
    /// [`TokenError::ActorNotPermitted`]; [`TokenError::BindingRequired`];
    /// [`TokenError::BindingMismatch`]; [`TokenError::NoLifetimeLeft`] when `options.not_after`
    /// or the `verify_until` of the delegated key in use leaves under a second;
    /// [`TokenError::Chain`] from [`DelegationChain::extend`] (not covered, too deep, a duplicate
    /// agent, an empty actor); [`TokenError::Malformed`] for an ill-formed `options.cnf`; and
    /// [`TokenError::Signer`] when an external signer gives no usable signature, or when
    /// delegated keys sign the tokens and none is in use or `now` is outside its times.
    pub fn exchange_with(
        &self,
        parent_token: &str,
        actor: AgentId,
        requested: CapabilitySet,
        ttl: Option<Duration>,
        now: OffsetDateTime,
        options: &IssueOptions,
    ) -> Result<IssuedToken, TokenError> {
        let parent = self
            .verifier()
            .verify_ignoring_resources(parent_token, now)?;
        if let Some(may_act) = &parent.claims.may_act {
            if !may_act.permits(&actor.0) {
                return Err(TokenError::ActorNotPermitted(actor.0));
            }
        }
        check_child_binding(parent.claims.cnf.as_ref(), options.cnf.as_ref())?;
        let resources = child_resources(&parent.claims.resources, &options.resources)?;
        let key = self.token_key(Some(now))?;
        let lease = new_lease();
        let chain = parent.chain.extend(
            actor,
            requested,
            now,
            key.ttl(options.ttl(ttl, self.config.default_ttl, now)?, now)?,
            lease.clone(),
            self.config.max_depth,
        )?;
        self.mint(
            &key,
            chain,
            OuSig {
                sig: parent.claims.ou_sig,
                kid: parent.claims.ou_kid,
            },
            lease,
            &IssueOptions {
                resources,
                ..options.clone()
            },
            now,
        )
    }

    fn mint(
        &self,
        key: &TokenKey<'_>,
        chain: DelegationChain,
        ou: OuSig,
        lease: LeaseId,
        options: &IssueOptions,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, TokenError> {
        if let Some(cnf) = &options.cnf {
            if !cnf.is_well_formed() {
                return Err(TokenError::Malformed(format!(
                    "cnf.{} must be a base64url SHA-256 thumbprint",
                    cnf.member()
                )));
            }
        }
        let expires_at = chain
            .hops
            .last()
            .map(|h| h.expires_at)
            .ok_or(TokenError::Chain(attenuo_core::ChainError::NoHops))?;
        let act = ActClaim::from_chain(&chain)
            .ok_or(TokenError::Chain(attenuo_core::ChainError::NoHops))?;
        let resources = normalize_resources(&self.config.audience, &options.resources)
            .map_err(TokenError::InvalidResource)?;
        let claims = Claims {
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            resources: resources.clone(),
            sub: chain.originating_user.subject.clone(),
            act,
            jti: uuid::Uuid::new_v4().to_string(),
            iat: now.unix_timestamp(),
            exp: expires_at.unix_timestamp(),
            chain: chain.clone(),
            typ: TOKEN_TYPE.to_owned(),
            ou_sig: ou.sig,
            ou_sig_v: OU_SIG_VERSION,
            ou_kid: ou.kid,
            may_act: options.may_act.clone(),
            cnf: options.cnf.clone(),
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TOKEN_TYPE.to_owned());
        header.kid = Some(key.kid());
        let token = key.sign_jws(&header, &claims)?;
        Ok(IssuedToken {
            token,
            chain,
            expires_at,
            lease,
            cnf: options.cnf.clone(),
            resources,
        })
    }
}

/// The key that signs a token. Everything that signs one asks [`Issuer::token_key`] for it.
pub(crate) enum TokenKey<'a> {
    /// The issuer key.
    Authority(&'a Issuer),
    /// A delegated key, within its time.
    Delegated {
        key: &'a DelegatedKey,
        verify_until: OffsetDateTime,
    },
}

impl TokenKey<'_> {
    /// The key's `kid`, for the header or `ou_kid`.
    pub(crate) fn kid(&self) -> String {
        match self {
            Self::Authority(issuer) => issuer.key_id(),
            Self::Delegated { key, .. } => key.kid(),
        }
    }

    /// `expires_at`, or the time from which the key is not trusted if that is earlier.
    pub(crate) fn expiry(&self, expires_at: OffsetDateTime) -> OffsetDateTime {
        match self {
            Self::Authority(_) => expires_at,
            Self::Delegated { verify_until, .. } => expires_at.min(*verify_until),
        }
    }

    /// The lifetime `ttl` from `now` on, cut to the time the key is trusted.
    ///
    /// # Errors
    ///
    /// [`TokenError::NoLifetimeLeft`] when that is under a second.
    fn ttl(&self, ttl: Duration, now: OffsetDateTime) -> Result<Duration, TokenError> {
        let Self::Delegated { verify_until, .. } = self else {
            return Ok(ttl);
        };
        let left = *verify_until - now;
        if left < Duration::SECOND {
            return Err(TokenError::NoLifetimeLeft(format!(
                "the delegated token key is trusted until {verify_until}"
            )));
        }
        Ok(ttl.min(left))
    }

    /// The compact JWS of `claims` under `header`, whose `typ` is one of
    /// [`SIGNED_TYPES`](crate::jose::SIGNED_TYPES) (checked in debug builds).
    pub(crate) fn sign_jws<T: serde::Serialize>(
        &self,
        header: &Header,
        claims: &T,
    ) -> Result<String, TokenError> {
        debug_assert!(
            header
                .typ
                .as_deref()
                .is_some_and(|t| crate::jose::SIGNED_TYPES.contains(&t)),
            "the header `typ` {:?} is not in SIGNED_TYPES",
            header.typ
        );
        match self {
            Self::Authority(issuer) => issuer.sign_jws(header, claims),
            Self::Delegated { key, .. } => compact_jws(header, claims, |m| Ok(key.sign_raw(m))),
        }
    }

    /// The signature over `message` alone, base64url (no padding), for `ou_sig`.
    fn sign_detached(&self, message: &[u8]) -> Result<String, TokenError> {
        match self {
            Self::Authority(issuer) => issuer.key.sign_detached(message, None),
            Self::Delegated { key, .. } => Ok(URL_SAFE_NO_PAD.encode(key.sign_raw(message))),
        }
    }
}

/// The compact JWS of `claims` under `header`, put together the way `jsonwebtoken` does it
/// (base64url of the JSON of each, joined by `.`) and signed by `sign`.
fn compact_jws<T: serde::Serialize>(
    header: &Header,
    claims: &T,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, TokenError>,
) -> Result<String, TokenError> {
    let message = format!("{}.{}", jws_part(header)?, jws_part(claims)?);
    let signature = sign(message.as_bytes())?;
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// The resources of an exchange's child: the parent's when the exchange names none, else the
/// ones it names, each of which must be the parent's when the parent is bound to any.
fn child_resources(parent: &[String], requested: &[String]) -> Result<Vec<String>, TokenError> {
    if requested.is_empty() {
        return Ok(parent.to_vec());
    }
    if !parent.is_empty() {
        if let Some(extra) = requested.iter().find(|r| !parent.contains(r)) {
            return Err(TokenError::ResourceNotInParent(extra.clone()));
        }
    }
    Ok(requested.to_vec())
}

/// The binding rule of an exchange: a bound parent has a bound child of the same kind, and a
/// certificate-bound parent's child is bound to the same certificate.
fn check_child_binding(
    parent: Option<&Confirmation>,
    child: Option<&Confirmation>,
) -> Result<(), TokenError> {
    match (parent, child) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(TokenError::BindingRequired),
        (Some(Confirmation::Jkt(_)), Some(Confirmation::Jkt(_))) => Ok(()),
        (Some(Confirmation::X5tS256(p)), Some(Confirmation::X5tS256(c))) if p == c => Ok(()),
        (Some(_), Some(_)) => Err(TokenError::BindingMismatch),
    }
}

/// The originating-user signature and the `kid` of the key that made it.
struct OuSig {
    sig: String,
    kid: String,
}

fn new_lease() -> LeaseId {
    LeaseId::new(uuid::Uuid::new_v4().to_string())
}

/// base64url (no padding) of the JSON of `v`: one part of a compact JWS, as `jsonwebtoken`
/// writes it.
fn jws_part<T: serde::Serialize + ?Sized>(v: &T) -> Result<String, TokenError> {
    let json = serde_json::to_vec(v).map_err(|e| TokenError::Malformed(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// The self-test's last check: two signatures of one message, both verified, must be equal,
/// as pure Ed25519's are. A signer that signs with a random nonce (or a variant that is not
/// pure Ed25519) would give another DPoP nonce key and subject digest key on every start and
/// replica ([`Issuer::secret_material`]).
fn deterministic(backend: &'static str, first: &[u8], second: &[u8]) -> Result<(), TokenError> {
    if first == second {
        return Ok(());
    }
    Err(TokenError::Signer(SignerError::new(
        backend,
        SignerErrorKind::BadResponse,
        "two signatures of the same message differ: the key does not sign with pure Ed25519",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::tests::{LocalSigner, Mode};
    use attenuo_core::{Capability, OriginatingUser};
    use time::macros::datetime;

    fn config() -> IssuerConfig {
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(10),
        }
    }

    fn user(now: OffsetDateTime) -> OriginatingUser {
        OriginatingUser {
            subject: "user:alice".into(),
            issuer: "https://idp.test".into(),
            authenticated_at: now,
            attributes: Default::default(),
        }
    }

    /// The two issuers of one key: from its PEM, and an external signer holding it.
    fn pair() -> (Issuer, Issuer, Arc<LocalSigner>) {
        let local = LocalSigner::new();
        let file = Issuer::from_pem(config(), &local.key.private_pem()).unwrap();
        let external = Issuer::with_external_signer(config(), local.clone()).unwrap();
        (file, external, local)
    }

    /// A lifetime under one second mints nothing, for a root token and an exchange alike:
    /// such a token would have expired when it was issued. One second is minted.
    #[test]
    fn a_lifetime_under_a_second_is_out_of_range() {
        let (issuer, _, _) = pair();
        let now = datetime!(2026-01-01 00:00 UTC);
        let caps = || CapabilitySet::from_iter([Capability::new("github", "*")]);
        let root = |ttl| issuer.issue_root(user(now), AgentId::new("a"), caps(), Some(ttl), now);
        for ttl in [
            Duration::ZERO,
            Duration::milliseconds(999),
            Duration::seconds(-1),
            Duration::MIN,
        ] {
            assert!(
                matches!(
                    root(ttl),
                    Err(TokenError::Chain(attenuo_core::ChainError::TtlOutOfRange))
                ),
                "{ttl}"
            );
        }
        let parent = root(Duration::seconds(1)).unwrap();
        assert_eq!(parent.expires_at, now + Duration::seconds(1));
        let child = issuer.exchange(
            &parent.token,
            AgentId::new("b"),
            caps(),
            Some(Duration::ZERO),
            now,
        );
        assert!(
            matches!(
                child,
                Err(TokenError::Chain(attenuo_core::ChainError::TtlOutOfRange))
            ),
            "{child:?}"
        );
    }

    /// The JWS put together here, for a file key and for an external signer, is the token
    /// `jsonwebtoken` makes with the same private key, byte for byte (Ed25519 is deterministic).
    #[test]
    fn an_external_jws_is_the_file_jws() {
        let (file, external, _) = pair();
        assert_eq!(file.key_id(), external.key_id());
        assert_eq!(file.trusted_public_keys(), external.trusted_public_keys());
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TOKEN_TYPE.to_owned());
        header.kid = Some(file.key_id());
        let claims = serde_json::json!({"iss": "x", "n": 1, "s": "\u{e9}\"/"});
        let pem = file.private_key_pem();
        let key = jsonwebtoken::EncodingKey::from_ed_pem(pem.as_bytes()).unwrap();
        let expected = jsonwebtoken::encode(&header, &claims, &key).unwrap();
        assert_eq!(file.sign_jws(&header, &claims).unwrap(), expected);
        assert_eq!(external.sign_jws(&header, &claims).unwrap(), expected);
    }

    /// Every key file that loads signs tokens, whichever of the forms in use it has: PKCS#8
    /// version 1, or version 2 with the public key under the tag of RFC 5958 or under the one
    /// that older versions of `ring` wrote.
    #[test]
    fn every_form_of_key_file_signs_tokens() {
        let made = SigningKey::generate().unwrap();
        // The PKCS#8 of an Ed25519 key holds its 32 bytes from byte 16 on.
        let seed = made.pkcs8_der()[16..48].to_vec();
        let public = made.public_key().raw().to_vec();
        let der = |version: u8, tail: &[u8]| {
            let mut body = vec![2, 1, version, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 34, 4, 32];
            body.extend_from_slice(&seed);
            body.extend_from_slice(tail);
            [&[0x30, u8::try_from(body.len()).unwrap()][..], &body].concat()
        };
        let now = datetime!(2026-12-24 12:00 UTC);
        for (form, der) in [
            ("version 1", der(0, &[])),
            ("version 2", der(1, &[&[0x81, 33, 0][..], &public].concat())),
            (
                "version 2, older tag",
                der(1, &[&[0xa1, 35, 3, 33, 0][..], &public].concat()),
            ),
        ] {
            let pem = crate::keys::pem_encode(&der, "PRIVATE KEY");
            let issuer = Issuer::from_pem(config(), &pem).unwrap();
            let root = issuer
                .issue_root(
                    user(now),
                    AgentId::new("planner"),
                    CapabilitySet::from_iter([Capability::new("github", "read_*")]),
                    None,
                    now,
                )
                .unwrap_or_else(|e| panic!("{form}: {e:?}"));
            issuer.verifier().verify(&root.token, now).unwrap();
        }
    }

    #[test]
    fn an_external_issuer_mints_tokens_that_verify_and_exchange() {
        let (file, external, local) = pair();
        let now = datetime!(2026-11-29 12:00 UTC);
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
        let root = external
            .issue_root(user(now), AgentId::new("planner"), caps.clone(), None, now)
            .unwrap();
        // The file issuer of the same key verifies it, and so does the external one.
        file.verifier().verify(&root.token, now).unwrap();
        external.verifier().verify(&root.token, now).unwrap();
        let child = external
            .exchange(
                &root.token,
                AgentId::new("coder"),
                CapabilitySet::from_iter([Capability::new("github", "read_file")]),
                None,
                now,
            )
            .unwrap();
        file.verifier().verify(&child.token, now).unwrap();
        // A root mint signs twice (ou_sig and the JWS), an exchange once.
        assert_eq!(local.calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn a_wrong_or_missing_signature_mints_nothing() {
        let (_, external, local) = pair();
        let now = datetime!(2026-11-29 12:00 UTC);
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
        for mode in [
            Mode::OtherKey,
            Mode::Flipped,
            Mode::Short,
            Mode::Fail(SignerErrorKind::Unavailable),
        ] {
            local.set(mode);
            let err = external
                .issue_root(user(now), AgentId::new("planner"), caps.clone(), None, now)
                .unwrap_err();
            assert!(matches!(err, TokenError::Signer(_)), "{mode:?}: {err:?}");
        }
    }

    #[test]
    fn self_test_and_secret_material() {
        let (file, external, local) = pair();
        file.self_test().unwrap();
        external.self_test().unwrap();
        assert_eq!(file.signer_backend(), None);
        assert_eq!(external.signer_backend(), Some("local"));
        // A file key's secret material is its PEM, as before.
        assert_eq!(
            file.secret_material().unwrap(),
            local.key.private_pem().into_bytes()
        );
        let a = external.secret_material().unwrap();
        assert_eq!(a, external.secret_material().unwrap());
        assert_eq!(a.len(), 64);
        assert_eq!(external.try_private_key_pem(), None);
        assert!(file.try_private_key_pem().is_some());
        local.set(Mode::Flipped);
        assert!(external.self_test().is_err());
        assert!(external.secret_material().is_err());
    }

    #[test]
    #[should_panic(expected = "held by an external signer")]
    fn an_external_issuer_has_no_private_key_pem() {
        let (_, external, _) = pair();
        let _ = external.private_key_pem();
    }

    #[test]
    fn previous_raw_keys_are_trusted_once() {
        let (_, mut external, local) = pair();
        let other = LocalSigner::new();
        external
            .trust_previous_public_key(other.public_key())
            .unwrap();
        external
            .trust_previous_public_key(other.public_key())
            .unwrap();
        external
            .trust_previous_public_key(local.public_key())
            .unwrap();
        let kids: Vec<String> = external
            .trusted_public_keys()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            kids,
            vec![external.key_id(), Issuer::public_key_id(other.public_key())]
        );
    }

    /// A signer that names the identity point and answers every message with `R` = identity,
    /// `s` = 0, which `ring` verifies for any message under that key.
    struct IdentityProbe;

    impl ExternalSigner for IdentityProbe {
        fn backend(&self) -> &'static str {
            "probe"
        }
        fn public_key(&self) -> [u8; 32] {
            let mut raw = [0; 32];
            raw[0] = 1;
            raw
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
            let mut sig = vec![0; 64];
            sig[0] = 1;
            Ok(sig)
        }
    }

    #[test]
    fn a_signer_naming_a_small_order_key_is_refused_at_load() {
        match Issuer::with_external_signer(config(), Arc::new(IdentityProbe)) {
            Err(TokenError::Key(e)) => assert!(e.contains("small order"), "{e}"),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("the identity point was taken as an issuer key"),
        }
        let (_, mut external, _) = pair();
        assert!(matches!(
            external.trust_previous_public_key(IdentityProbe.public_key()),
            Err(TokenError::Key(_))
        ));
    }

    /// Tokens, the originating-user signature, approval tokens, the self-test and the secret
    /// material are of the token class; what the audit log signs with is of the audit class.
    #[test]
    fn each_signature_is_asked_for_in_its_class() {
        use crate::signer::SignatureClass::{Audit, Token};
        let (_, external, local) = pair();
        external.self_test().unwrap();
        external.secret_material().unwrap();
        assert_eq!(local.take_classes(), [Token; 3]);
        let now = datetime!(2026-11-29 12:00 UTC);
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
        // `ou_sig` and the JWS.
        let root = external
            .issue_root(user(now), AgentId::new("planner"), caps.clone(), None, now)
            .unwrap();
        assert_eq!(local.take_classes(), [Token; 2]);
        external
            .exchange(&root.token, AgentId::new("coder"), caps, None, now)
            .unwrap();
        assert_eq!(local.take_classes(), [Token]);
        external.detached_signer().sign("ctx", b"head").unwrap();
        assert_eq!(local.take_classes(), [Audit]);
    }

    /// A signer that hedges its nonce: two valid signatures of one message differ. It passes
    /// the self-test and mints when it says so, and no secret is made from its signatures; one
    /// that claims to be deterministic is refused by the self-test.
    #[test]
    fn a_hedged_signer_must_say_so_and_gives_no_secret_material() {
        use crate::testing::HedgedSigner;
        let hedged = Arc::new(HedgedSigner::new());
        let (a, b) = (hedged.sign(b"m").unwrap(), hedged.sign(b"m").unwrap());
        assert_ne!(a, b);
        let issuer = Issuer::with_external_signer(config(), hedged.clone()).unwrap();
        assert!(!issuer.signs_deterministically());
        issuer.self_test().unwrap();
        let calls = hedged.calls();
        assert!(matches!(issuer.secret_material(), Err(TokenError::Key(_))));
        assert_eq!(hedged.calls(), calls, "the signer was asked");
        let now = datetime!(2026-11-29 12:00 UTC);
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
        let root = issuer
            .issue_root(user(now), AgentId::new("planner"), caps, None, now)
            .unwrap();
        issuer.verifier().verify(&root.token, now).unwrap();
        // A wrong signature is refused as ever.
        hedged.break_signatures();
        assert!(issuer.self_test().is_err());

        let liar = Issuer::with_external_signer(
            config(),
            Arc::new(HedgedSigner::claiming_to_be_deterministic()),
        )
        .unwrap();
        match liar.self_test() {
            Err(TokenError::Signer(e)) => {
                assert_eq!(e.kind, SignerErrorKind::BadResponse);
                assert!(e.detail.contains("pure Ed25519"), "{}", e.detail);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The comparison the self-test of a deterministic signer ends with, on its own.
    #[test]
    fn the_self_test_refuses_two_different_signatures() {
        deterministic("local", &[1; 64], &[1; 64]).unwrap();
        match deterministic("local", &[1; 64], &[2; 64]) {
            Err(TokenError::Signer(e)) => {
                assert_eq!(e.kind, SignerErrorKind::BadResponse);
                assert!(e.detail.contains("pure Ed25519"), "{}", e.detail);
            }
            other => panic!("{other:?}"),
        }
    }
}
