//! Delegated token keys (ADR-0041 section 2): a short-lived Ed25519 key in memory that signs
//! tokens in place of the issuer key, and the certificate the issuer key signs for it.
//!
//! The issuer key of a deployment may be held by a key service that limits the size, the rate
//! or the price of a signature. It then signs one small statement for each
//! [`DelegatedKey`], a [`KeyCertificate`], and that key signs the tokens here. The issuer key is
//! called the **authority** in this module. It is an Ed25519 key: a P-256 issuer key signs the
//! tokens itself and certifies nothing (ADR-0047).
//!
//! An [`Issuer`] made to sign its tokens with delegated keys
//! ([`Issuer::with_delegated_tokens`]) keeps two sets of public keys apart:
//!
//! | Set | Keys | For |
//! |---|---|---|
//! | authority set ([`Issuer::trusted_public_keys`]) | the authority, the retired keys | the audit chain |
//! | token set ([`Issuer::token_public_keys`], [`Issuer::verifier`]) | the delegated keys, the retired keys | tokens |
//!
//! With an audit key ([`Issuer::with_audit_key`]) that key takes the place of the authority in the
//! first set, and the authority signs certificates only. After a change from tokens signed with
//! the issuer key, the authority stays in the second set until the last of these tokens has ended
//! ([`Issuer::trust_directly_until`]). A retired key that never signed the audit log can be kept
//! out of the first set ([`Issuer::trust_previous_token_key`]).
//!
//! So the authority's signature is never one of a token, and a delegated key's is never one of
//! a checkpoint. No key is in both sets but a retired one ([`Issuer::trust_previous_key`]), which
//! may have signed both, and the authority for that time. Such an issuer signs no token before it
//! was given a key ([`Issuer::use_delegated_key`]), and none after that key was withdrawn: the
//! authority never takes its place. Any other issuer signs tokens with the authority, which is
//! then in both sets, as before.
//!
//! The certificate of a delegated key has three times. The key signs from `not_before` until
//! `not_after`, and verifies until `verify_until`, all by the caller's clock. From then on the
//! [`Verifier`](crate::Verifier) itself refuses it, whether or not anyone took it off the list.
//! `verify_until` should be `not_after` plus the longest lifetime a token or an approval may
//! have; no token signed with the key expires later.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::TokenError;
use crate::issuer::{Issuer, NO_AUTHORITY};
use crate::keys::PublicKey;
use crate::signer::{SignatureClass, SignerError, SignerErrorKind};
use crate::verifying_key::VerifyingKey;

/// Domain-separation context of the statement a [`KeyCertificate`] signs. Reserved: no caller
/// of [`crate::DetachedSigner::sign`] may use a context that starts with
/// `attenuo-delegation-`.
pub const DELEGATION_CONTEXT: &str = "attenuo-delegation-v1";

/// The name a refused signature gives as its backend ([`SignerError::backend`]).
const BACKEND: &str = "delegated";

/// An Ed25519 key made in this process to sign tokens for a short time.
///
/// The private half cannot be had from it: there is no method that returns it, no `Clone`, no
/// serialized form, and `Debug` shows the `kid` only. The only signatures it makes are those of
/// an [`Issuer`] that uses it.
///
/// # What is wiped, and what is not
///
/// The 32 random bytes the key is made of are wiped as soon as it is made, and are kept
/// nowhere. What signs is `ring`'s expanded form of them, on the heap; when the key is dropped
/// it is overwritten with another key's, as well as safe code can. Not wiped, because `ring`
/// gives no way to do it: the copies `ring` leaves on the stack while it makes the key and
/// while it signs, and the copy left behind when the finished key moves to the heap. Memory
/// that was swapped out or written to a core dump is out of reach too. `jsonwebtoken` never
/// sees the key: the tokens are signed with `ring` directly.
pub struct DelegatedKey {
    pair: Box<Ed25519KeyPair>,
    public: PublicKey,
}

impl std::fmt::Debug for DelegatedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelegatedKey")
            .field("kid", &self.kid())
            .finish_non_exhaustive()
    }
}

impl DelegatedKey {
    /// A new random key.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the system gives no random numbers.
    pub fn generate() -> Result<Self, TokenError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut seed[..])
            .map_err(|_| TokenError::Key("failed to generate a delegated key".into()))?;
        Self::from_seed(&seed)
    }

    fn from_seed(seed: &[u8; 32]) -> Result<Self, TokenError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map(Box::new)
            .map_err(|_| TokenError::Key("failed to make a delegated key".into()))?;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(pair.public_key().as_ref());
        Ok(Self {
            public: PublicKey::from_raw(raw)?,
            pair,
        })
    }

    /// The `kid` of the key, as in the header of the tokens it signs.
    pub fn kid(&self) -> String {
        self.public.kid()
    }

    /// The raw 32-byte Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.public.to_raw()
    }

    /// Ed25519 signature over `message`, the 64 raw bytes. Only for tokens and what they carry.
    pub(crate) fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }

    /// Put another key, which is no secret, where the private half was.
    fn wipe(&mut self) {
        if let Ok(blank) = Ed25519KeyPair::from_seed_unchecked(&[0; 32]) {
            *self.pair = blank;
            // Asks the compiler not to leave out a write that nothing reads.
            std::hint::black_box(&self.pair);
        }
        #[cfg(test)]
        tests::WIPED.with(|n| n.set(n.get() + 1));
    }
}

impl Drop for DelegatedKey {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The issuer key's signed statement that a [`DelegatedKey`] may sign tokens: for one issuer
/// and tenant, by one node, for a limited time.
///
/// It holds no secret, and is meant to be stored and published. Verifiers of tokens need not
/// read it; whoever audits the issuer can check with [`KeyCertificate::verify`] that each token
/// key was certified. Reading one from JSON refuses a member it does not know and checks
/// nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCertificate {
    /// The issuer (`iss`) whose tokens the key signs.
    pub iss: String,
    /// The tenant whose tokens the key signs (`default` for the default tenant).
    pub tenant: String,
    /// The node that made the key and holds it.
    pub node: String,
    /// The `kid` of the key.
    pub kid: String,
    /// The raw 32-byte Ed25519 public key, base64url (no padding), as in a JWKS entry.
    pub x: String,
    /// The key signs from this time on, Unix seconds.
    pub not_before: i64,
    /// The key signs no more from this time on, Unix seconds.
    pub not_after: i64,
    /// What the key signed verifies no more from this time on, Unix seconds.
    pub verify_until: i64,
    /// The `kid` of the authority that signed. Not part of the statement: it only says which
    /// key to check the signature with.
    pub certified_by: String,
    /// The authority's Ed25519 signature over [`KeyCertificate::statement`], base64url (no
    /// padding).
    pub signature: String,
}

/// The signed members. Written as canonical JSON, so their order here does not matter.
#[derive(Serialize)]
struct Statement<'a> {
    iss: &'a str,
    tenant: &'a str,
    node: &'a str,
    kid: &'a str,
    x: &'a str,
    not_before: i64,
    not_after: i64,
    verify_until: i64,
}

impl KeyCertificate {
    /// The exact bytes the authority signs: the RFC 8785 canonical JSON of `iss`, `tenant`,
    /// `node`, `kid`, `x`, `not_before`, `not_after` and `verify_until`, framed under
    /// [`DELEGATION_CONTEXT`] (see [`crate::detached`]).
    pub fn statement(&self) -> Vec<u8> {
        let payload = attenuo_core::jcs::to_vec(&Statement {
            iss: &self.iss,
            tenant: &self.tenant,
            node: &self.node,
            kid: &self.kid,
            x: &self.x,
            not_before: self.not_before,
            not_after: self.not_after,
            verify_until: self.verify_until,
        })
        .expect("strings and integers have a canonical JSON form");
        crate::detached::frame(DELEGATION_CONTEXT, &payload)
    }

    /// Check the certificate against the raw 32-byte Ed25519 public key of the authority that
    /// is to have signed it. This says that the authority certified this key; whether the
    /// certificate is for the issuer, tenant and time at hand is for the caller to check.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `iss`, `tenant` or `node` is empty; when `x` is not the one
    /// base64url spelling of 32 bytes or is a weak key ([`crate::is_weak_ed25519_key`]); when
    /// `kid` is not that key's; when `not_after` is not after `not_before`, `verify_until` is
    /// before `not_after` or one of them is no time; when `authority` is weak, is not the key
    /// `certified_by` names, or is the certified key itself; and when the signature does not
    /// verify or is spelled another way.
    pub fn verify(&self, authority: &[u8; 32]) -> Result<(), TokenError> {
        self.verified(&PublicKey::from_raw(*authority)?).map(drop)
    }

    /// [`KeyCertificate::verify`], returning what was read on the way.
    fn verified(&self, authority: &PublicKey) -> Result<Certified, TokenError> {
        let certified = self.read()?;
        if self.certified_by != authority.kid() {
            return Err(refused("it was signed by another authority"));
        }
        if certified.key == *authority {
            return Err(refused("the authority cannot be a delegated key"));
        }
        // Strict as for `x`: another spelling of the signature does not verify.
        if !authority.verify_detached(&self.statement(), &self.signature) {
            return Err(refused("its signature does not verify"));
        }
        Ok(certified)
    }

    /// The signed members, read and checked on their own, without the signature.
    fn read(&self) -> Result<Certified, TokenError> {
        for (name, value) in [
            ("iss", &self.iss),
            ("tenant", &self.tenant),
            ("node", &self.node),
        ] {
            if value.is_empty() {
                return Err(refused(&format!("its `{name}` is empty")));
            }
        }
        // The decoder takes no padding and no unused bits, so 32 bytes have one spelling.
        let raw = URL_SAFE_NO_PAD
            .decode(&self.x)
            .ok()
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
            .ok_or_else(|| refused("its `x` is not 32 bytes of base64url"))?;
        let key = PublicKey::from_raw(raw)?;
        if self.kid != key.kid() {
            return Err(refused("its `kid` is not that of its key"));
        }
        let time = |name, seconds| {
            OffsetDateTime::from_unix_timestamp(seconds)
                .map_err(|_| refused(&format!("its `{name}` is out of range")))
        };
        let not_before = time("not_before", self.not_before)?;
        let not_after = time("not_after", self.not_after)?;
        if not_after <= not_before {
            return Err(refused("its `not_after` is not after its `not_before`"));
        }
        let verify_until = time("verify_until", self.verify_until)?;
        if verify_until < not_after {
            return Err(refused("its `verify_until` is before its `not_after`"));
        }
        Ok(Certified {
            key,
            not_before,
            not_after,
            verify_until,
        })
    }
}

fn refused(why: &str) -> TokenError {
    TokenError::Key(format!(
        "the certificate of a delegated key is refused: {why}"
    ))
}

/// What a certificate says, once read.
struct Certified {
    key: PublicKey,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    verify_until: OffsetDateTime,
}

/// The delegated keys of an [`Issuer`].
#[derive(Default)]
pub(crate) struct Delegation {
    signer: Signer,
    /// Every delegated key that verifies tokens, the signing one included, and when it stops.
    listed: Vec<(PublicKey, OffsetDateTime)>,
    /// The `kid`s of the keys that were withdrawn. None of them is trusted again, for anything.
    withdrawn: Vec<String>,
    /// The issuer key and retired ones: from when on a token each signed itself is refused
    /// ([`Issuer::trust_directly_until`]).
    direct_until: Vec<(VerifyingKey, OffsetDateTime)>,
    /// The keys other than the issuer key whose certificates were taken. None of them may become
    /// a key for the audit log only.
    authorities: Vec<PublicKey>,
}

/// Which key signs the tokens.
#[derive(Default)]
enum Signer {
    /// The issuer key.
    #[default]
    Authority,
    /// Delegated keys, and there is none yet or the last one was withdrawn. The issuer key does
    /// not stand in.
    NoKey,
    /// A delegated key, with the times of its certificate.
    Delegated {
        key: Arc<DelegatedKey>,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
        verify_until: OffsetDateTime,
    },
}

impl Delegation {
    /// Does the issuer key sign the tokens?
    pub(crate) fn authority_signs(&self) -> bool {
        matches!(self.signer, Signer::Authority)
    }

    /// The delegated key in use, whatever the time.
    pub(crate) fn key(&self) -> Option<&DelegatedKey> {
        match &self.signer {
            Signer::Delegated { key, .. } => Some(key),
            Signer::Authority | Signer::NoKey => None,
        }
    }

    /// The delegated key to sign with at `now`, and its `verify_until`; `None` when the issuer
    /// key signs.
    pub(crate) fn signing_key(
        &self,
        now: Option<OffsetDateTime>,
    ) -> Result<Option<(&DelegatedKey, OffsetDateTime)>, TokenError> {
        let unavailable = |detail: String| {
            TokenError::Signer(SignerError::new(
                BACKEND,
                SignerErrorKind::Unavailable,
                detail,
            ))
        };
        match &self.signer {
            Signer::Authority => Ok(None),
            Signer::NoKey => Err(unavailable("no delegated token key is in use".into())),
            Signer::Delegated {
                key,
                not_before,
                not_after,
                verify_until,
            } => {
                let now = now.ok_or_else(|| {
                    TokenError::Key(
                        "a delegated key signs only at a time the caller states \
                         (Issuer::issue_approval_at)"
                            .into(),
                    )
                })?;
                if now < *not_before {
                    return Err(unavailable(format!(
                        "the delegated token key {} signs from {not_before} on",
                        key.kid()
                    )));
                }
                if now >= *not_after {
                    return Err(unavailable(format!(
                        "the delegated token key {} signed until {not_after}",
                        key.kid()
                    )));
                }
                Ok(Some((key, *verify_until)))
            }
        }
    }

    /// The issuer key signs the tokens, and no delegated key was ever trusted or withdrawn.
    pub(crate) fn is_unused(&self) -> bool {
        self.authority_signs() && self.listed.is_empty() && self.withdrawn.is_empty()
    }

    /// The end that [`Issuer::trust_directly_until`] gave `key`.
    fn direct_until(&self, key: &VerifyingKey) -> Option<OffsetDateTime> {
        self.direct_until
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, until)| *until)
    }

    /// Is `key` a delegated key this issuer trusts, or trusted until it was withdrawn?
    pub(crate) fn knows(&self, key: &VerifyingKey) -> bool {
        self.listed.iter().any(|(k, _)| Some(k) == key.as_ed25519())
            || self.withdrawn.contains(&key.kid())
    }

    /// Did `key` certify a delegated key that this issuer was given, when it is not the issuer
    /// key? This holds also after that delegated key was withdrawn.
    pub(crate) fn was_authority(&self, key: &PublicKey) -> bool {
        self.authorities.contains(key)
    }

    /// Trust the key until its time. [`Issuer::accept`] has seen to it that a key listed
    /// already has the same time.
    fn list(&mut self, certified: &Certified, earlier_authority: Option<PublicKey>) {
        if let Some(authority) = earlier_authority {
            if !self.was_authority(&authority) {
                self.authorities.push(authority);
            }
        }
        if !self.listed.iter().any(|(k, _)| *k == certified.key) {
            self.listed
                .push((certified.key.clone(), certified.verify_until));
        }
    }
}

impl Issuer {
    /// Sign the tokens of this issuer with delegated keys only, never with the issuer key.
    ///
    /// Until [`Issuer::use_delegated_key`] gives it one the issuer signs no token, and it never
    /// trusts one the issuer key signed, unless [`Issuer::trust_directly_until`] says until when.
    /// The issuer key still certifies keys ([`Issuer::certify`]) and, without an audit key, signs
    /// the audit log ([`Issuer::detached_signer`]), and [`Issuer::key_id`],
    /// [`Issuer::trusted_public_keys`], [`Issuer::self_test`] and [`Issuer::secret_material`]
    /// are still about it. There is no way back but to make another issuer.
    ///
    /// Only an Ed25519 issuer key certifies. An issuer with a P-256 key signs nothing after this
    /// call ([`Issuer::check_keys`]).
    #[must_use]
    pub fn with_delegated_tokens(mut self) -> Self {
        if self.delegation.authority_signs() {
            self.delegation.signer = Signer::NoKey;
        }
        self
    }

    /// Another issuer with the same issuer key, retired keys and what each of them is for, audit
    /// key with its versions, keys for the audit log only, configuration and way to sign tokens,
    /// that trusts no delegated key and signs with none.
    ///
    /// An issuer keeps every delegated key it was given, so whoever replaces them makes a new
    /// one with this and gives it the keys that are still good. The keys withdrawn from this
    /// issuer stay refused by the new one too. Nothing is asked of an external signer.
    ///
    /// The times of [`Issuer::trust_directly_until`] are not taken over, and have to be given
    /// again: until then the new issuer trusts no token the issuer key signed, and those of a
    /// retired key without an end, as [`Issuer::trust_previous_key`] does.
    #[must_use]
    pub fn without_delegated_keys(&self) -> Self {
        Self {
            key: Arc::clone(&self.key),
            previous: self.previous.clone(),
            tokens_only: self.tokens_only.clone(),
            audit: self.audit.clone(),
            delegation: Delegation {
                signer: if self.delegation.authority_signs() {
                    Signer::Authority
                } else {
                    Signer::NoKey
                },
                listed: Vec::new(),
                withdrawn: self.delegation.withdrawn.clone(),
                direct_until: Vec::new(),
                authorities: Vec::new(),
            },
            config: self.config.clone(),
        }
    }

    /// Whether this issuer signs its tokens with delegated keys only
    /// ([`Issuer::with_delegated_tokens`]), whether or not it has one.
    pub fn signs_with_delegated_keys(&self) -> bool {
        !self.delegation.authority_signs()
    }

    /// Trust the tokens that the key `kid` signed itself until `until`, and refuse them from then
    /// on. `kid` is the issuer key or a retired one ([`Issuer::trust_previous_key`],
    /// [`Issuer::trust_previous_token_key`]), and the issuer one that signs with delegated keys
    /// ([`Issuer::with_delegated_tokens`]).
    ///
    /// This is for a change to delegated signing: the last token the issuer key signed directly
    /// lives on after it, and `until` is when that one ends. For the issuer key, whose tokens are
    /// refused otherwise, it is a time more; for a retired key, whose tokens are trusted without
    /// an end otherwise, a time less. With a time that has passed the key verifies no token at
    /// all, as is right for a retired key that only ever certified.
    ///
    /// The end is exclusive, by the `now` of each call, for tokens, approvals and the
    /// originating-user signature: [`Issuer::verifier`] and [`Issuer::token_public_keys`] have the
    /// key before `until` and not at it. The key signs no token by this, and what it may certify
    /// and vouch for in the audit log does not change. [`Issuer::without_delegated_keys`] does not
    /// take the time over.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when this issuer signs its tokens with the issuer key, which has no end
    /// then; when `kid` is neither the issuer key nor a retired one, as a delegated key or one for
    /// the audit log only is not; and when the key has another time already. The same time again
    /// changes nothing.
    pub fn trust_directly_until(
        &mut self,
        kid: &str,
        until: OffsetDateTime,
    ) -> Result<(), TokenError> {
        if self.delegation.authority_signs() {
            return Err(TokenError::Key(
                "this issuer signs its tokens with the issuer key, so its trust in a key that \
                 signs tokens directly has no end (Issuer::with_delegated_tokens)"
                    .into(),
            ));
        }
        let key = std::iter::once(self.key.public_key())
            .chain(self.previous.iter().cloned())
            .find(|key| key.kid() == kid)
            .ok_or_else(|| {
                TokenError::Key(format!(
                    "{kid} is neither the issuer key nor a retired one, so it signed no token \
                     directly"
                ))
            })?;
        match self.delegation.direct_until(&key) {
            Some(end) if end != until => Err(TokenError::Key(format!(
                "the tokens {kid} signed directly are trusted until {end} already, not until \
                 {until}"
            ))),
            Some(_) => Ok(()),
            None => {
                self.delegation.direct_until.push((key, until));
                Ok(())
            }
        }
    }

    /// Certify `key`: the issuer key (never a delegated one or the audit key) signs that `key` may
    /// sign this issuer's tokens for `tenant`, on `node`, from `not_before` until `not_after`, and
    /// that what it signed verifies until `verify_until`. The certificate has whole seconds; a
    /// fraction is cut off each time.
    ///
    /// `verify_until` should be `not_after` plus the longest lifetime of a token or an approval.
    /// With less, the last ones signed with the key get a shorter lifetime.
    ///
    /// An external signer is asked for one signature, of [`SignatureClass::Audit`]: token load
    /// must not hold up the next key. The certificate is checked before it is returned.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the issuer key is a P-256 key, which certifies no key; when
    /// `tenant`, `node` or the configured issuer is empty or
    /// the times are not in their order, or when the key was withdrawn (the signer is not asked
    /// then);
    /// [`TokenError::Signer`] when an external signer holds the key and gives no usable
    /// signature.
    pub fn certify(
        &self,
        key: &DelegatedKey,
        tenant: &str,
        node: &str,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
        verify_until: OffsetDateTime,
    ) -> Result<KeyCertificate, TokenError> {
        let authority = self
            .key
            .ed25519()
            .ok_or_else(|| TokenError::Key(NO_AUTHORITY.into()))?;
        let mut certificate = KeyCertificate {
            iss: self.config().issuer.clone(),
            tenant: tenant.to_owned(),
            node: node.to_owned(),
            kid: key.kid(),
            x: URL_SAFE_NO_PAD.encode(key.public_key()),
            not_before: not_before.unix_timestamp(),
            not_after: not_after.unix_timestamp(),
            verify_until: verify_until.unix_timestamp(),
            certified_by: authority.kid(),
            signature: String::new(),
        };
        certificate.read()?;
        if self.delegation.withdrawn.contains(&certificate.kid) {
            return Err(refused("its key was withdrawn"));
        }
        certificate.signature =
            self.key
                .sign_detached_as(SignatureClass::Audit, &certificate.statement(), None)?;
        certificate.verified(&authority)?;
        Ok(certificate)
    }

    /// Sign tokens with `key` from `now` on: delegation tokens, the originating-user signature,
    /// approval tokens and user statements. The issuer must be one that signs with delegated keys
    /// ([`Issuer::with_delegated_tokens`]).
    ///
    /// The key signs only within the times of `certificate`, by the `now` the caller of each
    /// signature gives, and verifies until its `verify_until`. A delegated key that was in use
    /// before stays trusted until its own, and signs no more. On an error nothing changes, so
    /// the key in use goes on.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when this issuer signs tokens with the issuer key, which a P-256 key
    /// always does; when `now` is
    /// outside the times of `certificate`; when `certificate` does not verify under this
    /// issuer's own key ([`KeyCertificate::verify`]), names another issuer or a tenant other
    /// than `tenant`, or is for another key than `key`; when the key is a retired one of this
    /// issuer, is for the audit log only, was withdrawn, or is an earlier authority whose
    /// certificate this issuer took; and when it is trusted already until another time.
    pub fn use_delegated_key(
        &mut self,
        key: Arc<DelegatedKey>,
        certificate: &KeyCertificate,
        tenant: &str,
        now: OffsetDateTime,
    ) -> Result<(), TokenError> {
        self.sign_with(key, certificate, tenant, &[], now)
    }

    /// [`Issuer::use_delegated_key`] for a key that signed already before the issuer key was
    /// changed: `certificate` may be signed by one of `earlier_authorities` too, raw public keys
    /// that were the issuer key before. So the key in use goes on until the first key the new
    /// authority certified has been published for long enough to take over. The caller has to
    /// see to it that an earlier authority is still one to be believed; a key that is made
    /// after the change is certified by the new one, and is for [`Issuer::use_delegated_key`].
    ///
    /// # Errors
    ///
    /// As [`Issuer::use_delegated_key`]; [`TokenError::Key`] also when the certificate names an
    /// authority that is neither this issuer's key nor one of `earlier_authorities`, or that is a
    /// key for the audit log only.
    pub fn keep_delegated_key(
        &mut self,
        key: Arc<DelegatedKey>,
        certificate: &KeyCertificate,
        tenant: &str,
        earlier_authorities: &[[u8; 32]],
        now: OffsetDateTime,
    ) -> Result<(), TokenError> {
        self.sign_with(key, certificate, tenant, earlier_authorities, now)
    }

    fn sign_with(
        &mut self,
        key: Arc<DelegatedKey>,
        certificate: &KeyCertificate,
        tenant: &str,
        earlier_authorities: &[[u8; 32]],
        now: OffsetDateTime,
    ) -> Result<(), TokenError> {
        if self.delegation.authority_signs() {
            return Err(TokenError::Key(
                "this issuer signs its tokens with the issuer key, not with a delegated one \
                 (Issuer::with_delegated_tokens)"
                    .into(),
            ));
        }
        self.check_keys()?;
        let (certified, earlier_authority) =
            self.accept(certificate, tenant, earlier_authorities)?;
        if certified.key != key.public {
            return Err(refused("it is for another key"));
        }
        if now < certified.not_before || now >= certified.not_after {
            return Err(refused("its key may not sign at this time"));
        }
        self.delegation.list(&certified, earlier_authority);
        self.delegation.signer = Signer::Delegated {
            key,
            not_before: certified.not_before,
            not_after: certified.not_after,
            verify_until: certified.verify_until,
        };
        Ok(())
    }

    /// Trust the tokens of a delegated key that this issuer does not sign with, until the
    /// `verify_until` of its certificate: one of another node, an older one of this node, or
    /// the next one, which is published before it signs. Which key signs does not change, and an
    /// issuer that signs with the issuer key may trust delegated ones besides.
    ///
    /// The certificate must verify under this issuer's own key or under one of
    /// `earlier_authorities`, raw public keys that were the issuer key before. They are used
    /// for this check only, and are not trusted for anything else. This issuer remembers the one
    /// that signed, so that it is refused as a key for the audit log only or as a delegated one
    /// from then on ([`Issuer::with_audit_key`], [`Issuer::trust_previous_audit_key`]).
    ///
    /// # Errors
    ///
    /// As [`Issuer::use_delegated_key`] for the certificate, whatever the time;
    /// [`TokenError::Key`] also when the certificate names an authority that is neither this
    /// issuer's key nor one of `earlier_authorities`, or one that is a key for the audit log
    /// only, or certifies one of these.
    pub fn trust_delegated_key(
        &mut self,
        certificate: &KeyCertificate,
        tenant: &str,
        earlier_authorities: &[[u8; 32]],
    ) -> Result<(), TokenError> {
        let (certified, earlier_authority) =
            self.accept(certificate, tenant, earlier_authorities)?;
        self.delegation.list(&certified, earlier_authority);
        Ok(())
    }

    /// Stop trusting the delegated key `kid` at once, before its time: every token it signed
    /// is refused by the verifiers made from now on ([`Issuer::verifier`]), and so is every
    /// token that descends from a root token it signed. When it is the key that signs, the
    /// issuer signs no token until [`Issuer::use_delegated_key`] gives it another one; the
    /// issuer key does not take its place. Returns whether the key was trusted until now.
    ///
    /// This issuer never trusts the key again, as a delegated key or as a retired one, also
    /// when it did not know it yet. Another issuer made later knows nothing of it.
    ///
    /// Tokens signed with another delegated key stay good, those included that were exchanged
    /// for a token of this one. When a private key may be known to someone else, withdraw every
    /// delegated key.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `kid` is the issuer key, a retired one, one for the audit log
    /// only, or an earlier issuer key that certified a delegated key of this issuer: none of
    /// them is a delegated key, and nothing changes.
    pub fn withdraw_delegated_key(&mut self, kid: &str) -> Result<bool, TokenError> {
        let is = |key: &PublicKey| key.kid() == kid;
        if self.issuer_public_keys().iter().any(|k| k.kid() == kid)
            || self.audit.any(is)
            || self.delegation.authorities.iter().any(is)
        {
            return Err(TokenError::Key(format!(
                "{kid} is the issuer key, an earlier or a retired one or one for the audit log \
                 only, not a delegated one"
            )));
        }
        let before = self.delegation.listed.len();
        self.delegation.listed.retain(|(k, _)| !is(k));
        if self.delegation.key().is_some_and(|k| is(&k.public)) {
            self.delegation.signer = Signer::NoKey;
        }
        if !self.delegation.withdrawn.iter().any(|w| w == kid) {
            self.delegation.withdrawn.push(kid.to_owned());
        }
        Ok(self.delegation.listed.len() != before)
    }

    /// The `kid` that a token signed now would have in its header: that of the delegated key
    /// in use, or [`Issuer::key_id`] when the issuer key signs the tokens. `None` while an
    /// issuer that signs with delegated keys has none. Whether the key's time has come or passed
    /// is not checked.
    pub fn token_key_id(&self) -> Option<String> {
        if self.delegation.authority_signs() {
            return Some(self.key_id());
        }
        self.delegation.key().map(DelegatedKey::kid)
    }

    /// The `kid` and `PUBLIC KEY` PEM of every key whose tokens are trusted at `now`: the
    /// signing key first, then the issuer key if [`Issuer::trust_directly_until`] gave it a time,
    /// then the retired ones, then the other delegated keys. This is what the JWKS for tokens
    /// lists. A delegated key whose time to sign has not come yet is in it, and a key past its
    /// `verify_until`, or past the time of [`Issuer::trust_directly_until`], is not. Without
    /// delegated keys and keys for the audit log or for tokens only it is
    /// [`Issuer::trusted_public_keys`]; a key for the audit log only is never in it.
    pub fn token_public_keys(&self, now: OffsetDateTime) -> Vec<(String, String)> {
        self.token_keys()
            .into_iter()
            .filter(|(_, until)| until.is_none_or(|t| now < t))
            .map(|(k, _)| (k.kid(), k.to_public_pem()))
            .collect()
    }

    /// The token set: each key, and the time from which it is refused if there is one.
    pub(crate) fn token_keys(&self) -> Vec<(VerifyingKey, Option<OffsetDateTime>)> {
        let mut keys = Vec::new();
        if self.delegation.authority_signs() {
            keys.push((self.key.public_key(), None));
        }
        let signing = self.delegation.key().map(|k| &k.public);
        let signing = signing.map(|k| VerifyingKey::ed25519(k.clone()));
        let (first, others): (Vec<_>, Vec<_>) = self
            .delegation
            .listed
            .iter()
            .map(|(k, until)| (VerifyingKey::ed25519(k.clone()), Some(*until)))
            .partition(|(k, _)| Some(k) == signing.as_ref());
        keys.extend(first);
        let own = self.key.public_key();
        if let Some(until) = self.delegation.direct_until(&own) {
            keys.push((own, Some(until)));
        }
        keys.extend(
            self.previous
                .iter()
                .map(|k| (k.clone(), self.delegation.direct_until(k))),
        );
        keys.extend(others);
        keys
    }

    /// Every check a certificate must pass before its key is trusted. Returns what it says, and
    /// the authority that signed it when that is not the issuer key.
    fn accept(
        &self,
        certificate: &KeyCertificate,
        tenant: &str,
        earlier_authorities: &[[u8; 32]],
    ) -> Result<(Certified, Option<PublicKey>), TokenError> {
        // `None` for a P-256 key, which certified none: the authority is an earlier one then.
        let own = self.key.ed25519();
        let authority = match &own {
            Some(own) if certificate.certified_by == own.kid() => own.clone(),
            _ => earlier_authorities
                .iter()
                .find(|raw| Self::public_key_id(**raw) == certificate.certified_by)
                .map(|raw| PublicKey::from_raw(*raw))
                .ok_or_else(|| refused("it was signed by an authority that is not trusted"))??,
        };
        let is_own = own.as_ref() == Some(&authority);
        if self
            .delegation
            .knows(&VerifyingKey::ed25519(authority.clone()))
        {
            return Err(refused("it was signed by a delegated key"));
        }
        // The issuer key may be listed for the audit log too, and certifies all the same.
        if !is_own && self.audit.contains(&authority) {
            return Err(refused("it was signed by a key for the audit log only"));
        }
        let certified = certificate.verified(&authority)?;
        if certificate.iss != self.config().issuer {
            return Err(refused("it is for another issuer"));
        }
        if certificate.tenant != tenant {
            return Err(refused("it is for another tenant"));
        }
        let of_tokens = VerifyingKey::ed25519(certified.key.clone());
        if of_tokens == self.key.public_key()
            || self.previous.contains(&of_tokens)
            || self.audit.contains(&certified.key)
        {
            return Err(refused(
                "its key is the issuer key, a retired one or one for the audit log only, which is \
                 no delegated key",
            ));
        }
        if earlier_authorities.contains(&certified.key.to_raw())
            || self.delegation.was_authority(&certified.key)
        {
            return Err(refused("its key was the issuer key before"));
        }
        if self.delegation.withdrawn.contains(&certificate.kid) {
            return Err(refused("its key was withdrawn"));
        }
        if self
            .delegation
            .listed
            .iter()
            .any(|(k, until)| *k == certified.key && *until != certified.verify_until)
        {
            return Err(refused("its key is trusted already until another time"));
        }
        let earlier_authority = (!is_own).then_some(authority);
        Ok((certified, earlier_authority))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::ApprovalGrant;
    use crate::claims::{ou_sig_message, Claims, TOKEN_TYPE};
    use crate::detached::verify_detached;
    use crate::issuer::{IssuedToken, IssuerConfig};
    use crate::keys::SigningKey;
    use crate::signer::tests::{LocalSigner, Mode};
    use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE};
    use jsonwebtoken::{Algorithm, Header};
    use serde_json::{json, Value};
    use std::cell::Cell;
    use time::macros::datetime;
    use time::Duration;

    thread_local! {
        /// How many delegated keys this thread wiped.
        pub(super) static WIPED: Cell<u32> = const { Cell::new(0) };
    }

    const ISS: &str = "https://attenuo.test";
    const TENANT: &str = "default";
    const NODE: &str = "node-a";
    /// The times of a certificate.
    const FROM: OffsetDateTime = datetime!(2026-12-31 12:00 UTC);
    const TO: OffsetDateTime = datetime!(2026-12-31 13:00 UTC);
    /// Until when what its key signed verifies.
    const LISTED: OffsetDateTime = datetime!(2026-12-31 13:10 UTC);
    const TICK: Duration = Duration::nanoseconds(1);

    fn config() -> IssuerConfig {
        IssuerConfig {
            issuer: ISS.into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(10),
        }
    }

    /// An issuer whose key an external signer holds, and the signer.
    fn authority() -> (Issuer, Arc<LocalSigner>) {
        let signer = LocalSigner::new();
        (sharing(&signer), signer)
    }

    /// Another issuer of the same authority: another node, or the same after a restart.
    fn sharing(signer: &Arc<LocalSigner>) -> Issuer {
        Issuer::with_external_signer(config(), signer.clone()).unwrap()
    }

    fn new_key() -> Arc<DelegatedKey> {
        Arc::new(DelegatedKey::generate().unwrap())
    }

    fn certified(issuer: &Issuer) -> (Arc<DelegatedKey>, KeyCertificate) {
        let key = new_key();
        let certificate = issuer
            .certify(&key, TENANT, NODE, FROM, TO, LISTED)
            .unwrap();
        (key, certificate)
    }

    /// An issuer that signs with a delegated key.
    fn delegated() -> (Issuer, Arc<LocalSigner>, Arc<DelegatedKey>) {
        let (issuer, signer) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        let (key, certificate) = certified(&issuer);
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, FROM)
            .unwrap();
        signer.take_classes();
        (issuer, signer, key)
    }

    /// `certificate` with its signature made again by `signer`, whatever it says.
    fn signed(mut certificate: KeyCertificate, signer: &LocalSigner) -> KeyCertificate {
        certificate.certified_by = signer.key.public_key().kid();
        certificate.signature = signer.key.sign_detached(&certificate.statement());
        certificate
    }

    fn raw(signer: &LocalSigner) -> [u8; 32] {
        signer.key.public_key().to_raw()
    }

    fn caps(tool: &str) -> CapabilitySet {
        CapabilitySet::from_iter([Capability::new("github", tool)])
    }

    fn root(
        issuer: &Issuer,
        now: OffsetDateTime,
        ttl: Option<Duration>,
    ) -> Result<IssuedToken, TokenError> {
        let user = OriginatingUser {
            subject: "user:alice".into(),
            issuer: "https://idp.test".into(),
            authenticated_at: FROM,
            attributes: Default::default(),
        };
        issuer.issue_root(user, AgentId::new("planner"), caps("read_*"), ttl, now)
    }

    fn child(
        issuer: &Issuer,
        parent: &str,
        now: OffsetDateTime,
    ) -> Result<IssuedToken, TokenError> {
        issuer.exchange(
            parent,
            AgentId::new("coder"),
            caps("read_file"),
            Some(Duration::hours(5)),
            now,
        )
    }

    fn grant() -> ApprovalGrant<'static> {
        ApprovalGrant {
            approval_id: "a1",
            approver: "user:alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "ch1",
            granted_at: FROM,
            expires_at: FROM + Duration::hours(5),
            jkt: None,
            x5t_s256: None,
        }
    }

    fn header_kid(token: &str) -> String {
        jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
    }

    fn payload(token: &str) -> Value {
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    /// `token` signed again with `key`, its `kid` in the header unless `kid` says otherwise.
    fn resigned(token: &str, key: &DelegatedKey, kid: Option<String>) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TOKEN_TYPE.to_owned());
        header.kid = kid;
        let part = |json: Vec<u8>| URL_SAFE_NO_PAD.encode(json);
        let message = format!(
            "{}.{}",
            part(serde_json::to_vec(&header).unwrap()),
            token.split('.').nth(1).unwrap()
        );
        let signature = URL_SAFE_NO_PAD.encode(key.sign_raw(message.as_bytes()));
        format!("{message}.{signature}")
    }

    /// A root token of five hours, whatever the certificate of its key says.
    fn lasting_root(issuer: &Issuer, key: &crate::issuer::TokenKey<'_>) -> String {
        let user = OriginatingUser {
            subject: "user:alice".into(),
            issuer: "https://idp.test".into(),
            authenticated_at: FROM,
            attributes: Default::default(),
        };
        let (ttl, options) = (Some(Duration::hours(5)), Default::default());
        let agent = AgentId::new("planner");
        issuer
            .sign_root(key, user, agent, caps("read_*"), ttl, FROM, &options)
            .unwrap()
            .token
    }

    fn kids(keys: &[(String, String)]) -> Vec<String> {
        keys.iter().map(|(kid, _)| kid.clone()).collect()
    }

    #[track_caller]
    fn assert_refused<T>(result: Result<T, TokenError>, why: &str) {
        match result {
            Err(TokenError::Key(e)) => assert!(e.contains(why), "{e}"),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("accepted, not refused with `{why}`"),
        }
    }

    #[track_caller]
    fn assert_unavailable<T>(result: Result<T, TokenError>, why: &str) {
        match result {
            Err(TokenError::Signer(e)) => {
                assert_eq!(
                    (e.backend, e.kind),
                    ("delegated", SignerErrorKind::Unavailable)
                );
                assert!(e.detail.contains(why), "{}", e.detail);
            }
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("signed, not refused with `{why}`"),
        }
    }

    /// The bytes the authority signs, pinned. The expected ones were made with another
    /// implementation (Python: `json`, `struct` and `cryptography`) from the seed of 32 sevens.
    #[test]
    fn the_statement_is_pinned() {
        let (issuer, signer) = authority();
        let key = DelegatedKey::from_seed(&[7; 32]).unwrap();
        let certificate = issuer
            .certify(&key, TENANT, NODE, FROM, TO, LISTED)
            .unwrap();
        let expected = concat!(
            "\0\0\0\u{15}attenuo-delegation-v1",
            r#"{"iss":"https://attenuo.test","kid":"Mkvi3qi8REYbAjPlH6SJAg","node":"node-a","#,
            r#""not_after":1798722000,"not_before":1798718400,"tenant":"default","#,
            r#""verify_until":1798722600,"x":"6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"}"#,
        );
        assert_eq!(certificate.statement(), expected.as_bytes());
        assert!(signer
            .key
            .public_key()
            .verify_detached(expected.as_bytes(), &certificate.signature));
    }

    /// One signature of the audit class, and none for a statement that says nothing usable.
    #[test]
    fn a_certificate_is_an_audit_signature_of_the_authority() {
        use crate::signer::SignatureClass::Audit;
        let (issuer, signer) = authority();
        let key = new_key();
        let half = Duration::milliseconds(500);
        let c = issuer
            .certify(&key, TENANT, NODE, FROM + half, TO + half, LISTED + half)
            .unwrap();
        assert_eq!(signer.take_classes(), [Audit]);
        assert_eq!(
            (c.not_before, c.not_after, c.verify_until),
            (1_798_718_400, 1_798_722_000, 1_798_722_600)
        );
        assert_eq!(
            (c.kid.clone(), c.certified_by.clone()),
            (key.kid(), issuer.key_id())
        );
        c.verify(&raw(&signer)).unwrap();

        assert_refused(
            issuer.certify(&key, "", NODE, FROM, TO, LISTED),
            "`tenant` is empty",
        );
        assert_refused(
            issuer.certify(&key, TENANT, "", FROM, TO, LISTED),
            "`node` is empty",
        );
        assert_refused(
            issuer.certify(&key, TENANT, NODE, TO, FROM, LISTED),
            "`not_after`",
        );
        assert_refused(
            issuer.certify(&key, TENANT, NODE, FROM, FROM + half, LISTED),
            "`not_after`",
        );
        assert_refused(
            issuer.certify(&key, TENANT, NODE, FROM, TO, TO - half),
            "`verify_until`",
        );
        assert!(signer.take_classes().is_empty(), "the signer was asked");

        for mode in [
            Mode::OtherKey,
            Mode::Flipped,
            Mode::Short,
            Mode::Fail(SignerErrorKind::Unavailable),
        ] {
            signer.set(mode);
            let result = issuer.certify(&key, TENANT, NODE, FROM, TO, LISTED);
            assert!(matches!(result, Err(TokenError::Signer(_))), "{mode:?}");
        }
    }

    /// An issuer that signs with a delegated key still certifies the next one with the
    /// authority, and a file key certifies as an external one does.
    #[test]
    fn only_the_authority_certifies() {
        let (issuer, signer, _) = delegated();
        let (_, certificate) = certified(&issuer);
        assert_eq!(certificate.certified_by, issuer.key_id());
        certificate.verify(&raw(&signer)).unwrap();

        let file = Issuer::from_pem(config(), &signer.key.private_pem()).unwrap();
        let (_, certificate) = certified(&file);
        certificate.verify(&raw(&signer)).unwrap();
    }

    /// Each member changed on its own, and the key and its `kid` together.
    #[test]
    fn a_changed_member_is_refused() {
        let (issuer, signer) = authority();
        let (_, good) = certified(&issuer);
        let (_, other) = certified(&issuer);
        good.verify(&raw(&signer)).unwrap();
        let changed = |edit: &dyn Fn(&mut KeyCertificate)| {
            let mut c = good.clone();
            edit(&mut c);
            assert_ne!(c, good);
            c.verify(&raw(&signer))
        };
        let bad = "signature does not verify";
        assert_refused(changed(&|c| c.iss.push('x')), bad);
        assert_refused(changed(&|c| c.tenant = "other".into()), bad);
        assert_refused(changed(&|c| c.node = "node-b".into()), bad);
        assert_refused(changed(&|c| c.not_before -= 1), bad);
        assert_refused(changed(&|c| c.not_after += 1), bad);
        assert_refused(changed(&|c| c.verify_until += 1), bad);
        assert_refused(changed(&|c| c.signature = other.signature.clone()), bad);
        assert_refused(changed(&|c| c.kid = other.kid.clone()), "`kid`");
        assert_refused(changed(&|c| c.x = other.x.clone()), "`kid`");
        assert_refused(
            changed(&|c| {
                c.x = other.x.clone();
                c.kid = other.kid.clone();
            }),
            bad,
        );
        assert_refused(
            changed(&|c| c.certified_by = other.kid.clone()),
            "another authority",
        );
        for empty in ["iss", "tenant", "node"] {
            let mut json = serde_json::to_value(&good).unwrap();
            json[empty] = "".into();
            let c = signed(serde_json::from_value(json).unwrap(), &signer);
            assert_refused(c.verify(&raw(&signer)), &format!("`{empty}` is empty"));
        }
    }

    /// A signature the authority made for something else is not one of a certificate.
    #[test]
    fn a_signature_of_another_context_certifies_nothing() {
        let (issuer, signer) = authority();
        let (_, mut c) = certified(&issuer);
        let payload = c.statement()[4 + DELEGATION_CONTEXT.len()..].to_vec();
        for message in [
            payload.clone(),
            crate::detached::frame("attenuo-checkpoint-v1", &payload),
        ] {
            c.signature = signer.key.sign_detached(&message);
            assert_refused(c.verify(&raw(&signer)), "signature does not verify");
        }
        c.signature = signer
            .key
            .sign_detached(&crate::detached::frame(DELEGATION_CONTEXT, &payload));
        c.verify(&raw(&signer)).unwrap();
    }

    /// 32 and 64 bytes have one base64url spelling each. Every certificate here but the last is
    /// signed as it is spelled.
    #[test]
    fn another_spelling_is_refused() {
        let (issuer, signer) = authority();
        let (key, good) = certified(&issuer);
        // The last character holds unused bits: the next one of the alphabet decodes to the
        // same bytes in a lax decoder.
        let lax = |text: &str| {
            let last = text.chars().next_back().unwrap();
            let next = char::from(last as u8 + 1);
            format!("{}{next}", &text[..text.len() - 1])
        };
        let mut other_alphabet = good.clone();
        let mut dashed = new_key();
        while !URL_SAFE_NO_PAD
            .encode(dashed.public_key())
            .contains(['-', '_'])
        {
            dashed = new_key();
        }
        other_alphabet.x = STANDARD_NO_PAD.encode(dashed.public_key());
        other_alphabet.kid = dashed.kid();
        let bad = "`x` is not 32 bytes";
        assert_refused(signed(other_alphabet, &signer).verify(&raw(&signer)), bad);
        for x in [
            URL_SAFE.encode(key.public_key()),
            lax(&good.x),
            format!(" {}", good.x),
            URL_SAFE_NO_PAD.encode([&key.public_key()[..], &[0]].concat()),
            URL_SAFE_NO_PAD.encode(&key.public_key()[..31]),
            String::new(),
        ] {
            let c = KeyCertificate { x, ..good.clone() };
            assert_refused(signed(c, &signer).verify(&raw(&signer)), bad);
        }
        let bytes = URL_SAFE_NO_PAD.decode(&good.signature).unwrap();
        for signature in [URL_SAFE.encode(&bytes), lax(&good.signature)] {
            let c = KeyCertificate {
                signature,
                ..good.clone()
            };
            assert_refused(c.verify(&raw(&signer)), "signature does not verify");
        }
    }

    #[test]
    fn weak_keys_are_refused_on_both_sides() {
        let (issuer, signer) = authority();
        let (_, good) = certified(&issuer);
        let mut identity = [0; 32];
        identity[0] = 1;
        let weak = KeyCertificate {
            x: URL_SAFE_NO_PAD.encode(identity),
            kid: Issuer::public_key_id(identity),
            ..good.clone()
        };
        assert_refused(signed(weak, &signer).verify(&raw(&signer)), "small order");

        // Under the identity point this signature verifies for every message.
        let mut probe = [0u8; 64];
        probe[0] = 1;
        let by_nobody = KeyCertificate {
            certified_by: Issuer::public_key_id(identity),
            signature: URL_SAFE_NO_PAD.encode(probe),
            ..good
        };
        assert_refused(by_nobody.verify(&identity), "small order");
        let mut node = issuer;
        assert_refused(
            node.trust_delegated_key(&by_nobody, TENANT, &[identity]),
            "small order",
        );
    }

    /// The authority signs what it likes, and a certificate that makes no sense stays refused.
    #[test]
    fn a_signed_certificate_must_still_make_sense() {
        let (issuer, signer) = authority();
        let (_, good) = certified(&issuer);
        let at = |not_before, not_after, verify_until| {
            let c = KeyCertificate {
                not_before,
                not_after,
                verify_until,
                ..good.clone()
            };
            signed(c, &signer).verify(&raw(&signer))
        };
        at(5, 6, 6).unwrap();
        assert_refused(at(5, 5, 9), "`not_after` is not after");
        assert_refused(at(6, 5, 9), "`not_after` is not after");
        assert_refused(at(5, 6, 5), "`verify_until` is before");
        assert_refused(at(5, i64::MAX, i64::MAX), "`not_after` is out of range");
        assert_refused(at(i64::MIN, 5, 6), "`not_before` is out of range");
        assert_refused(at(5, 6, i64::MAX), "`verify_until` is out of range");
        let itself = KeyCertificate {
            x: URL_SAFE_NO_PAD.encode(raw(&signer)),
            kid: issuer.key_id(),
            ..good
        };
        assert_refused(
            signed(itself, &signer).verify(&raw(&signer)),
            "the authority cannot be a delegated key",
        );
    }

    /// The JSON has exactly these members; none may be missing, unknown or there twice.
    #[test]
    fn the_json_of_a_certificate_is_strict() {
        let (issuer, _) = authority();
        let (_, c) = certified(&issuer);
        let text = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<KeyCertificate>(&text).unwrap(), c);
        let json: Value = serde_json::from_str(&text).unwrap();
        let mut names: Vec<&String> = json.as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "certified_by",
                "iss",
                "kid",
                "node",
                "not_after",
                "not_before",
                "signature",
                "tenant",
                "verify_until",
                "x"
            ]
        );
        for name in names {
            let mut less = json.clone();
            less.as_object_mut().unwrap().remove(name);
            assert!(
                serde_json::from_value::<KeyCertificate>(less).is_err(),
                "{name}"
            );
        }
        let with = |member: &str| format!("{{{member},{}", &text[1..]);
        for more in [r#""extra":1"#, r#""tenant":"default""#, r#""d":"""#] {
            assert!(
                serde_json::from_str::<KeyCertificate>(&with(more)).is_err(),
                "{more}"
            );
        }
    }

    /// Decision by decision: which keys are in which set, before and after.
    #[test]
    fn the_authority_and_the_delegated_key_are_in_different_sets() {
        let (mut issuer, signer) = authority();
        let retired = SigningKey::generate().unwrap().public_key();
        issuer.trust_previous_public_key(retired.to_raw()).unwrap();
        let audit = issuer.trusted_public_keys();
        let secret = issuer.secret_material().unwrap();
        // Without a delegated key the two sets are one.
        assert_eq!(kids(&audit), [issuer.key_id(), retired.kid()]);
        assert_eq!(issuer.token_public_keys(FROM), audit);
        assert_eq!(issuer.verifier().key_ids(), kids(&audit));
        assert_eq!(issuer.token_key_id(), Some(issuer.key_id()));

        // An issuer that is to use delegated keys and has none yet signs no token, and the
        // authority is out of the token set from the start.
        let mut issuer = issuer.with_delegated_tokens();
        assert_eq!(issuer.trusted_public_keys(), audit);
        assert_eq!(kids(&issuer.token_public_keys(FROM)), [retired.kid()]);
        assert_eq!(issuer.verifier().key_ids(), [retired.kid()]);
        assert_eq!(issuer.token_key_id(), None);

        let (key, certificate) = certified(&issuer);
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, FROM)
            .unwrap();

        // What is the authority's stays the authority's.
        assert_eq!(issuer.key_id(), signer.key.public_key().kid());
        assert_eq!(issuer.public_key_pem(), signer.key.public_key().to_pem());
        assert_eq!(issuer.trusted_public_keys(), audit);
        assert_eq!(issuer.secret_material().unwrap(), secret);
        assert_eq!(issuer.detached_signer().kid(), issuer.key_id());
        issuer.self_test().unwrap();
        // The tokens are the delegated key's.
        let tokens = issuer.token_public_keys(FROM);
        assert_eq!(kids(&tokens), [key.kid(), retired.kid()]);
        assert_eq!(tokens[0].1, key.public.to_pem());
        assert_eq!(issuer.verifier().key_ids(), kids(&tokens));
        assert_eq!(issuer.token_key_id(), Some(key.kid()));
    }

    /// Each key's signature is worth nothing in the other's place.
    #[test]
    fn neither_key_signs_what_is_the_others() {
        let (issuer, signer, key) = delegated();
        let audit_verifies = |signature: &str| {
            issuer.trusted_public_keys().iter().any(|(_, pem)| {
                let key = PublicKey::from_pem(pem).unwrap();
                verify_detached(key.raw(), "attenuo-checkpoint-v1", b"head", signature)
            })
        };
        // A checkpoint: the issuer's signer signs it with the authority, and one signed with
        // the delegated key verifies under no audit key.
        let checkpoint = issuer
            .detached_signer()
            .sign("attenuo-checkpoint-v1", b"head")
            .unwrap();
        assert!(audit_verifies(&checkpoint));
        let forged = key.sign_raw(&crate::detached::frame("attenuo-checkpoint-v1", b"head"));
        assert!(!audit_verifies(&URL_SAFE_NO_PAD.encode(forged)));

        // Tokens: the authority signs them no more, and what it signed is refused, by `kid`
        // and without one.
        let direct = sharing(&signer);
        let token = root(&direct, FROM, None).unwrap().token;
        direct.verifier().verify(&token, FROM).unwrap();
        match issuer.verifier().verify(&token, FROM) {
            Err(TokenError::UnknownKeyId(kid)) => assert_eq!(kid, issuer.key_id()),
            other => panic!("{other:?}"),
        }
        let anonymous = direct.resign_with_header(&token, |h| {
            h.remove("kid");
        });
        direct.verifier().verify(&anonymous, FROM).unwrap();
        assert!(matches!(
            issuer.verifier().verify(&anonymous, FROM),
            Err(TokenError::InvalidSignature)
        ));
        assert!(matches!(
            child(&issuer, &token, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        let approval = direct.issue_approval(&grant()).unwrap();
        assert!(matches!(
            issuer.verifier().verify_approval(&approval, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        // The same token inside a signature of the delegated key: `ou_sig` is the authority's.
        let wrapped = resigned(&token, &key, Some(key.kid()));
        assert!(matches!(
            issuer.verifier().verify(&wrapped, FROM),
            Err(TokenError::InvalidSignature)
        ));
    }

    /// Every token is signed here. The external signer signs for the audit log only.
    #[test]
    fn the_external_signer_is_asked_for_no_token() {
        use crate::signer::SignatureClass::Audit;
        let (issuer, signer, key) = delegated();
        let first = root(&issuer, FROM, None).unwrap();
        let second = child(&issuer, &first.token, FROM).unwrap();
        let approval = issuer.issue_approval_at(&grant(), FROM).unwrap().token;
        assert!(signer.take_classes().is_empty(), "the signer was asked");
        for token in [&first.token, &second.token, &approval] {
            assert_eq!(header_kid(token), key.kid());
        }
        for token in [&first.token, &second.token] {
            assert_eq!(payload(token)["ou_kid"], json!(key.kid()));
            issuer.verifier().verify(token, FROM).unwrap();
        }
        issuer.verifier().verify_approval(&approval, FROM).unwrap();
        issuer.detached_signer().sign("ctx", b"head").unwrap();
        assert_eq!(signer.take_classes(), [Audit]);
        // Nor does it matter that the signer is down.
        signer.set(Mode::Fail(SignerErrorKind::Unavailable));
        root(&issuer, FROM, None).unwrap();
    }

    /// The JWS made with a delegated key is the one `jsonwebtoken` makes.
    #[test]
    fn a_delegated_jws_is_the_file_jws() {
        let signer = LocalSigner::new();
        let mut der = signer.key.pkcs8_der().to_vec();
        // The PKCS#8 of an Ed25519 key holds its 32 bytes from byte 16 on.
        let seed: [u8; 32] = der.drain(16..48).collect::<Vec<_>>().try_into().unwrap();
        let key = DelegatedKey::from_seed(&seed).unwrap();
        let file = Issuer::from_pem(config(), &signer.key.private_pem()).unwrap();
        assert_eq!(key.kid(), file.key_id());
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TOKEN_TYPE.to_owned());
        let claims = json!({"iss": "x", "n": 1, "s": "\u{e9}\"/"});
        assert_eq!(
            crate::issuer::TokenKey::Delegated {
                key: &key,
                verify_until: LISTED
            }
            .sign_jws(&header, &claims)
            .unwrap(),
            crate::issuer::TokenKey::Authority(&file)
                .sign_jws(&header, &claims)
                .unwrap()
        );
    }

    /// What does not fit is refused, and leaves the issuer as it was.
    #[test]
    fn a_certificate_for_something_else_is_refused() {
        let (issuer, signer) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        let (key, good) = certified(&issuer);
        let stranger = LocalSigner::new();
        let elsewhere = Issuer::with_external_signer(
            IssuerConfig {
                issuer: "https://other.test".into(),
                ..config()
            },
            signer.clone(),
        )
        .unwrap();
        let sign = |i: &Issuer, tenant| i.certify(&key, tenant, NODE, FROM, TO, LISTED).unwrap();
        let another_issuer = sign(&elsewhere, TENANT);
        let another_tenant = sign(&issuer, "alpha");
        let another_authority = sign(&sharing(&stranger), TENANT);
        let forged = KeyCertificate {
            certified_by: issuer.key_id(),
            ..another_authority.clone()
        };
        let cases = [
            (&another_issuer, "another issuer"),
            (&another_tenant, "another tenant"),
            (&another_authority, "not trusted"),
            (&forged, "signature does not verify"),
        ];
        for (c, why) in cases {
            assert_refused(issuer.use_delegated_key(key.clone(), c, TENANT, FROM), why);
            assert_refused(issuer.trust_delegated_key(c, TENANT, &[]), why);
        }
        assert_refused(
            issuer.use_delegated_key(new_key(), &good, TENANT, FROM),
            "another key",
        );
        assert_refused(
            issuer.use_delegated_key(key.clone(), &good, "alpha", FROM),
            "another tenant",
        );
        // The key in hand must be one that may sign now.
        for now in [FROM - TICK, TO] {
            assert_refused(
                issuer.use_delegated_key(key.clone(), &good, TENANT, now),
                "may not sign at this time",
            );
        }
        assert_eq!(issuer.token_key_id(), None);
        assert!(issuer.token_public_keys(FROM).is_empty());

        issuer
            .use_delegated_key(key.clone(), &good, TENANT, TO - TICK)
            .unwrap();
        // And a refusal leaves the key in use alone.
        assert_refused(
            issuer.use_delegated_key(new_key(), &good, TENANT, FROM),
            "another key",
        );
        assert_eq!(issuer.token_key_id(), Some(key.kid()));
        assert_eq!(kids(&issuer.token_public_keys(LISTED - TICK)), [key.kid()]);
        assert!(issuer.token_public_keys(LISTED).is_empty());

        // Nor does a second certificate change the times of a key that is trusted.
        for until in [TO, LISTED + Duration::hours(1)] {
            let again = issuer.certify(&key, TENANT, NODE, FROM, TO, until).unwrap();
            assert_refused(
                issuer.trust_delegated_key(&again, TENANT, &[]),
                "until another time",
            );
            assert_refused(
                issuer.use_delegated_key(key.clone(), &again, TENANT, FROM),
                "until another time",
            );
        }
        issuer.trust_delegated_key(&good, TENANT, &[]).unwrap();
        assert_eq!(kids(&issuer.token_public_keys(FROM)), [key.kid()]);

        // An issuer that signs with the issuer key does not change over by a certificate.
        let mut direct = sharing(&signer);
        assert_refused(
            direct.use_delegated_key(key, &good, TENANT, FROM),
            "with_delegated_tokens",
        );
        assert_eq!(direct.token_public_keys(FROM), direct.trusted_public_keys());
    }

    /// The certificates of other nodes and of older keys do not make the authority sign.
    #[test]
    fn without_a_key_nothing_is_signed() {
        let (first, signer, _) = delegated();
        let parent = root(&first, FROM, None).unwrap().token;
        let mut issuer = sharing(&signer).with_delegated_tokens();
        let (key, certificate) = certified(&issuer);
        issuer
            .trust_delegated_key(&certificate, TENANT, &[])
            .unwrap();
        signer.take_classes();

        let why = "no delegated token key";
        assert_unavailable(root(&issuer, FROM, None), why);
        assert_unavailable(issuer.issue_approval_at(&grant(), FROM), why);
        assert_unavailable(issuer.issue_approval(&grant()), why);
        assert!(matches!(
            child(&issuer, &parent, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        assert!(signer.take_classes().is_empty(), "the signer was asked");
        assert_eq!(kids(&issuer.token_public_keys(FROM)), [key.kid()]);
        assert_eq!(issuer.token_key_id(), None);

        // Said again it changes nothing, with a key in use too.
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, FROM)
            .unwrap();
        let issuer = issuer.with_delegated_tokens();
        assert_eq!(issuer.token_key_id(), Some(key.kid()));
    }

    /// The key signs from `not_before` on, and no more at `not_after`.
    #[test]
    fn the_key_signs_within_its_time_only() {
        let (issuer, signer, _) = delegated();
        let parent = root(&issuer, FROM, Some(Duration::hours(3))).unwrap().token;
        for now in [FROM, TO - TICK] {
            root(&issuer, now, None).unwrap();
            child(&issuer, &parent, now).unwrap();
            issuer.issue_approval_at(&grant(), now).unwrap();
        }
        for (now, why) in [
            (FROM - TICK, "signs from"),
            (TO, "signed until"),
            (TO + Duration::days(1), "signed until"),
        ] {
            assert_unavailable(root(&issuer, now, None), why);
            assert_unavailable(issuer.issue_approval_at(&grant(), now), why);
        }
        assert_unavailable(child(&issuer, &parent, TO), "signed until");
        assert!(signer.take_classes().is_empty(), "the signer was asked");
        // The time decides which error a caller sees only for a parent that is good.
        assert!(matches!(
            child(&issuer, "no token", TO),
            Err(TokenError::Malformed(_))
        ));
    }

    /// An approval has no time of its own to sign at, so the call without one is refused.
    #[test]
    fn an_approval_needs_the_time_with_a_delegated_key() {
        let (issuer, signer, _) = delegated();
        assert_refused(issuer.issue_approval(&grant()), "issue_approval_at");
        let direct = sharing(&signer);
        assert_eq!(
            direct.issue_approval(&grant()).unwrap(),
            direct.issue_approval_at(&grant(), TO).unwrap().token
        );
    }

    /// No token or approval outlives the key that signed it, whatever lifetime was asked for.
    #[test]
    fn a_lifetime_ends_with_the_key() {
        let (issuer, _, _) = delegated();
        let long = root(&issuer, FROM, Some(Duration::hours(5))).unwrap();
        assert_eq!(long.expires_at, LISTED);
        assert_eq!(payload(&long.token)["exp"], json!(LISTED.unix_timestamp()));
        let short = root(&issuer, FROM, Some(Duration::minutes(5))).unwrap();
        assert_eq!(short.expires_at, FROM + Duration::minutes(5));

        let soon = FROM + Duration::minutes(1);
        for (asked, given) in [(grant().expires_at, LISTED), (soon, soon)] {
            let grant = ApprovalGrant {
                expires_at: asked,
                ..grant()
            };
            let approval = issuer.issue_approval_at(&grant, FROM).unwrap();
            assert_eq!(approval.expires_at, given);
            assert_eq!(
                payload(&approval.token)["exp"],
                json!(given.unix_timestamp())
            );
        }
    }

    /// An exchange is held to the key that signs the child, not only to the parent.
    #[test]
    fn an_exchange_ends_with_the_key() {
        let (old, old_signer) = authority();
        let parent = root(&old, FROM, Some(Duration::hours(5))).unwrap().token;
        let (issuer, _) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        issuer.trust_previous_public_key(raw(&old_signer)).unwrap();
        let (key, certificate) = certified(&issuer);
        issuer
            .use_delegated_key(key, &certificate, TENANT, FROM)
            .unwrap();
        assert_eq!(child(&issuer, &parent, FROM).unwrap().expires_at, LISTED);
    }

    /// A key that is trusted no longer than it signs has less than a second left at the end.
    #[test]
    fn a_token_has_a_second_at_least() {
        let (issuer, _) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        let key = new_key();
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO, TO).unwrap();
        issuer
            .use_delegated_key(key, &certificate, TENANT, FROM)
            .unwrap();
        let last = TO - Duration::SECOND;
        assert_eq!(root(&issuer, last, None).unwrap().expires_at, TO);
        assert!(matches!(
            root(&issuer, last + TICK, None),
            Err(TokenError::NoLifetimeLeft(_))
        ));
    }

    /// The verifier refuses the key from `verify_until` on, though the token says that it
    /// lives longer. The issuer makes no such token, so these are made here.
    #[test]
    fn a_key_verifies_until_its_time() {
        let (issuer, _, key) = delegated();
        let lasting = crate::issuer::TokenKey::Delegated {
            key: &key,
            verify_until: LISTED + Duration::hours(9),
        };
        let token = lasting_root(&issuer, &lasting);
        let anonymous = resigned(&token, &key, None);
        let approval = issuer.sign_approval(&grant(), &lasting).unwrap().token;
        let v = issuer.verifier();
        let last = LISTED - TICK;
        v.verify(&token, last).unwrap();
        v.verify(&anonymous, last).unwrap();
        v.verify_approval(&approval, last).unwrap();
        assert_eq!(kids(&issuer.token_public_keys(last)), [key.kid()]);
        for now in [LISTED, LISTED + Duration::hours(1)] {
            assert!(matches!(
                v.verify(&token, now),
                Err(TokenError::UnknownKeyId(kid)) if kid == key.kid()
            ));
            assert!(matches!(
                v.verify(&anonymous, now),
                Err(TokenError::InvalidSignature)
            ));
            assert!(matches!(
                v.verify_approval(&approval, now),
                Err(TokenError::UnknownKeyId(_))
            ));
            assert!(issuer.token_public_keys(now).is_empty());
        }
    }

    /// Without a `kid` the time of a key counts too. The key that signed this token is past its
    /// time, and the one of its `ou_sig` is not.
    #[test]
    fn a_key_past_its_time_is_not_tried() {
        let (mut issuer, _, key1) = delegated();
        let (key2, certificate) = next_key(&issuer);
        issuer
            .use_delegated_key(key2, &certificate, TENANT, TO)
            .unwrap();
        let token = root(&issuer, TO, Some(Duration::hours(1))).unwrap().token;
        let mixed = resigned(&token, &key1, None);
        let v = issuer.verifier();
        v.verify(&mixed, LISTED - TICK).unwrap();
        assert!(matches!(
            v.verify(&mixed, LISTED),
            Err(TokenError::InvalidSignature)
        ));
    }

    /// A verified token says when the first of its two keys is trusted no more, so that
    /// whoever keeps it can stop then.
    #[test]
    fn a_verified_token_says_until_when_its_keys_are_trusted() {
        let (mut issuer, _, key1) = delegated();
        let retired = SigningKey::generate().unwrap();
        let old = Issuer::from_pem(config(), &retired.private_pem()).unwrap();
        issuer
            .trust_previous_public_key(retired.public_key().to_raw())
            .unwrap();
        let until = |i: &Issuer, token: &str, now| {
            i.verifier()
                .verify_ignoring_resources(token, now)
                .unwrap()
                .trusted_until
        };
        let first = root(&issuer, TO - TICK, None).unwrap();
        assert_eq!(until(&issuer, &first.token, TO), Some(LISTED));
        // A key with no time of its own.
        let plain = root(&old, TO, None).unwrap();
        assert_eq!(until(&issuer, &plain.token, TO), None);

        let (key2, certificate) = next_key(&issuer);
        issuer
            .use_delegated_key(key2, &certificate, TENANT, TO)
            .unwrap();
        let later = TO + Duration::minutes(70);
        let second = root(&issuer, TO, None).unwrap();
        assert_eq!(until(&issuer, &second.token, TO), Some(later));
        // A child has the `ou_sig` of its root: the earlier of the two times counts, whichever
        // key it is.
        for (parent, want) in [(&first, LISTED), (&plain, later)] {
            let token = child(&issuer, &parent.token, TO).unwrap();
            assert_eq!(until(&issuer, &token.token, TO), Some(want));
        }
        let mixed = resigned(&second.token, &key1, Some(key1.kid()));
        assert_eq!(until(&issuer, &mixed, TO), Some(LISTED));
    }

    /// The issuer that takes over from another one has its issuer key, its retired keys and its
    /// way to sign, and none of its delegated keys.
    #[test]
    fn a_fresh_issuer_keeps_the_authority_and_no_delegated_key() {
        let (mut issuer, signer, key) = delegated();
        let retired = SigningKey::generate().unwrap().public_key();
        issuer.trust_previous_public_key(retired.to_raw()).unwrap();
        assert_eq!(issuer.previous_public_keys(), [retired.to_raw()]);
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO, LISTED);
        let certificate = certificate.unwrap();
        signer.take_classes();

        let mut fresh = issuer.without_delegated_keys();
        assert!(signer.take_classes().is_empty(), "the signer was asked");
        assert!(fresh.signs_with_delegated_keys());
        assert_eq!(fresh.trusted_public_keys(), issuer.trusted_public_keys());
        assert_eq!(kids(&fresh.token_public_keys(FROM)), [retired.kid()]);
        assert_eq!(fresh.token_key_id(), None);
        assert!(root(&fresh, FROM, None).is_err());
        // What it is given, it takes.
        fresh
            .use_delegated_key(key.clone(), &certificate, TENANT, FROM)
            .unwrap();
        assert_eq!(fresh.token_key_id(), Some(key.kid()));

        // A withdrawn key stays refused.
        issuer.withdraw_delegated_key(&key.kid()).unwrap();
        assert_refused(
            issuer
                .without_delegated_keys()
                .use_delegated_key(key, &certificate, TENANT, FROM),
            "was withdrawn",
        );

        // An issuer that signs with its own key goes on doing so.
        let plain = Issuer::generate(config()).without_delegated_keys();
        assert!(!plain.signs_with_delegated_keys());
        assert_eq!(plain.token_key_id(), Some(plain.key_id()));
        let token = root(&plain, FROM, None).unwrap().token;
        plain.verifier().verify(&token, FROM).unwrap();
    }

    /// The certificate of a second key, an hour after the first.
    fn next_key(issuer: &Issuer) -> (Arc<DelegatedKey>, KeyCertificate) {
        let key = new_key();
        let (from, to) = (TO - Duration::minutes(5), TO + Duration::hours(1));
        let until = to + Duration::minutes(10);
        let certificate = issuer.certify(&key, TENANT, NODE, from, to, until);
        (key, certificate.unwrap())
    }

    /// A rotation: the next key is listed before it signs, and the tokens of the first one
    /// verify and are exchanged until its time.
    #[test]
    fn a_rotation_keeps_the_tokens_of_the_old_key() {
        let (mut issuer, _, key1) = delegated();
        let (key2, certificate) = next_key(&issuer);
        issuer
            .trust_delegated_key(&certificate, TENANT, &[])
            .unwrap();
        assert_eq!(issuer.token_key_id(), Some(key1.kid()));
        assert_eq!(
            kids(&issuer.token_public_keys(FROM)),
            [key1.kid(), key2.kid()]
        );
        let parent = root(&issuer, TO - TICK, Some(Duration::hours(1))).unwrap();
        let approval = issuer.issue_approval_at(&grant(), TO - TICK).unwrap().token;

        issuer
            .use_delegated_key(key2.clone(), &certificate, TENANT, TO)
            .unwrap();
        assert_eq!(
            kids(&issuer.token_public_keys(TO)),
            [key2.kid(), key1.kid()]
        );
        let token = child(&issuer, &parent.token, TO).unwrap().token;
        assert_eq!(header_kid(&token), key2.kid());
        assert_eq!(payload(&token)["ou_kid"], json!(key1.kid()));
        assert_eq!(payload(&token)["ou_sig"], payload(&parent.token)["ou_sig"]);
        let v = issuer.verifier();
        let last = LISTED - TICK;
        v.verify(&parent.token, last).unwrap();
        v.verify(&token, last).unwrap();
        v.verify_approval(&approval, last).unwrap();
        // Key 2 is still trusted, key 1 is not, and `ou_sig` is key 1's.
        // The root of this one was signed for longer than its key is trusted.
        let lasting = crate::issuer::TokenKey::Delegated {
            key: &key1,
            verify_until: LISTED + Duration::hours(9),
        };
        let lasting = lasting_root(&issuer, &lasting);
        let lasting = child(&issuer, &lasting, TO).unwrap().token;
        v.verify(&lasting, last).unwrap();
        assert!(matches!(
            v.verify(&lasting, LISTED),
            Err(TokenError::InvalidSignature)
        ));
        let own = root(&issuer, TO, Some(Duration::hours(1))).unwrap().token;
        v.verify(&own, LISTED).unwrap();
    }

    /// Another node's key is trusted by its certificate, and the first node keeps signing with
    /// its own.
    #[test]
    fn another_nodes_key_is_trusted_by_its_certificate() {
        let (mut issuer, signer, key) = delegated();
        let mut other = sharing(&signer).with_delegated_tokens();
        let key_b = new_key();
        let certificate = other
            .certify(&key_b, TENANT, "node-b", FROM, TO, LISTED)
            .unwrap();
        other
            .use_delegated_key(key_b.clone(), &certificate, TENANT, FROM)
            .unwrap();
        let token = root(&other, FROM, Some(Duration::hours(2))).unwrap().token;
        assert!(matches!(
            child(&issuer, &token, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        issuer
            .trust_delegated_key(&certificate, TENANT, &[])
            .unwrap();
        let mine = child(&issuer, &token, FROM).unwrap().token;
        assert_eq!(header_kid(&mine), key.kid());
        assert!(!kids(&issuer.trusted_public_keys()).contains(&key_b.kid()));
        // The key that signs comes first in the list, then the retired ones, then the others.
        let retired = SigningKey::generate().unwrap().public_key();
        issuer.trust_previous_public_key(retired.to_raw()).unwrap();
        assert_eq!(
            kids(&issuer.token_public_keys(FROM)),
            [key.kid(), retired.kid(), key_b.kid()]
        );
    }

    /// A key in use goes on under a new authority only when the caller names the one that
    /// certified it, within its own times, and no key can be used that way for another.
    #[test]
    fn a_key_in_use_is_kept_only_under_a_named_authority() {
        let (old, old_signer) = authority();
        let (key, certificate) = certified(&old);
        let stranger = LocalSigner::new();
        let mut issuer = authority().0.with_delegated_tokens();
        for named in [vec![], vec![raw(&stranger)]] {
            assert_refused(
                issuer.keep_delegated_key(key.clone(), &certificate, TENANT, &named, FROM),
                "not trusted",
            );
        }
        let named = [raw(&stranger), raw(&old_signer)];
        for (key, tenant, now, why) in [
            (new_key(), TENANT, FROM, "another key"),
            (key.clone(), "other", FROM, "tenant"),
        ] {
            assert_refused(
                issuer.keep_delegated_key(key, &certificate, tenant, &named, now),
                why,
            );
        }
        assert!(issuer
            .keep_delegated_key(key.clone(), &certificate, TENANT, &named, TO)
            .is_err());
        assert_eq!(issuer.token_key_id(), None);
        issuer
            .keep_delegated_key(key.clone(), &certificate, TENANT, &named, FROM)
            .unwrap();
        assert_eq!(issuer.token_key_id(), Some(key.kid()));
        assert_eq!(kids(&issuer.token_public_keys(FROM)), [key.kid()]);
        // The old authority itself stays trusted for nothing.
        assert_eq!(kids(&issuer.trusted_public_keys()), [issuer.key_id()]);
        // Nor does an issuer that signs with its own key take one.
        assert!(authority()
            .0
            .keep_delegated_key(key, &certificate, TENANT, &named, FROM)
            .is_err());
    }

    /// After a change of the authority, the keys the old one certified are trusted only when
    /// the caller names it, and it is trusted for nothing else.
    #[test]
    fn an_earlier_authority_must_be_named() {
        let (old, old_signer) = authority();
        let (key, certificate) = certified(&old);
        let (mut issuer, signer) = authority();
        let stranger = LocalSigner::new();
        for named in [vec![], vec![raw(&stranger)]] {
            assert_refused(
                issuer.trust_delegated_key(&certificate, TENANT, &named),
                "not trusted",
            );
        }
        issuer
            .trust_delegated_key(&certificate, TENANT, &[raw(&stranger), raw(&old_signer)])
            .unwrap();
        // An issuer that signs with its own key may trust delegated ones besides.
        assert_eq!(issuer.token_key_id(), Some(issuer.key_id()));
        assert_eq!(
            kids(&issuer.token_public_keys(FROM)),
            [issuer.key_id(), key.kid()]
        );
        assert_eq!(kids(&issuer.trusted_public_keys()), [issuer.key_id()]);
        // To sign with a key it must be certified by the issuer's own authority.
        let mut own = sharing(&signer).with_delegated_tokens();
        assert_refused(
            own.use_delegated_key(key, &certificate, TENANT, FROM),
            "not trusted",
        );
        // The authority itself is no delegated key, whoever certified it.
        let c = old
            .certify(&new_key(), TENANT, NODE, FROM, TO, LISTED)
            .unwrap();
        let c = KeyCertificate {
            x: URL_SAFE_NO_PAD.encode(raw(&signer)),
            kid: issuer.key_id(),
            ..c
        };
        assert_refused(
            issuer.trust_delegated_key(&signed(c, &old_signer), TENANT, &[raw(&old_signer)]),
            "audit log",
        );
        // Nor is an earlier one.
        let c = issuer.certify(&new_key(), TENANT, NODE, FROM, TO, LISTED);
        let c = KeyCertificate {
            x: URL_SAFE_NO_PAD.encode(raw(&old_signer)),
            kid: old.key_id(),
            ..c.unwrap()
        };
        assert_refused(
            issuer.trust_delegated_key(&signed(c, &signer), TENANT, &[raw(&old_signer)]),
            "the issuer key before",
        );
    }

    /// A delegated key certifies no other, also when a caller names it as an earlier authority
    /// and after it was withdrawn.
    #[test]
    fn a_delegated_key_certifies_nothing() {
        let (mut issuer, _, key) = delegated();
        let (_, mut certificate) = next_key(&issuer);
        certificate.certified_by = key.kid();
        certificate.signature = URL_SAFE_NO_PAD.encode(key.sign_raw(&certificate.statement()));
        certificate.verify(&key.public_key()).unwrap();
        for _ in 0..2 {
            assert_refused(
                issuer.trust_delegated_key(&certificate, TENANT, &[key.public_key()]),
                "signed by a delegated key",
            );
            issuer.withdraw_delegated_key(&key.kid()).unwrap();
        }
        assert!(issuer.token_public_keys(FROM).is_empty());
    }

    /// The retired keys verify the audit chain, so no key is both retired and delegated,
    /// whichever comes first.
    #[test]
    fn a_delegated_key_is_never_a_retired_one() {
        let (mut issuer, _, key) = delegated();
        let audit = issuer.trusted_public_keys();
        assert_refused(
            issuer.trust_previous_public_key(key.public_key()),
            "delegated token key",
        );
        assert_refused(
            issuer.trust_previous_key(&key.public.to_pem()),
            "delegated token key",
        );
        assert_eq!(issuer.trusted_public_keys(), audit);

        let (key, certificate) = next_key(&issuer);
        issuer.trust_previous_public_key(key.public_key()).unwrap();
        assert_refused(
            issuer.use_delegated_key(key, &certificate, TENANT, TO),
            "audit log",
        );
        assert_refused(
            issuer.trust_delegated_key(&certificate, TENANT, &[]),
            "audit log",
        );
    }

    /// A withdrawn key is not trusted again by the same issuer, for tokens or for the audit
    /// chain, also when it was withdrawn before it was known.
    #[test]
    fn a_withdrawn_key_does_not_come_back() {
        let (mut issuer, signer, key) = delegated();
        let withdrawn = key.clone();
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO, LISTED);
        let (key2, certificate2) = next_key(&issuer);
        assert!(issuer.withdraw_delegated_key(&key.kid()).unwrap());
        assert!(!issuer.withdraw_delegated_key(&key2.kid()).unwrap());
        for (key, certificate) in [(key, certificate.unwrap()), (key2, certificate2)] {
            assert_refused(
                issuer.use_delegated_key(key.clone(), &certificate, TENANT, TO - TICK),
                "was withdrawn",
            );
            assert_refused(
                issuer.trust_delegated_key(&certificate, TENANT, &[]),
                "was withdrawn",
            );
            assert_refused(
                issuer.trust_previous_public_key(key.public_key()),
                "delegated token key",
            );
        }
        assert_eq!(kids(&issuer.trusted_public_keys()), [issuer.key_id()]);
        assert!(issuer.token_public_keys(FROM).is_empty());

        // Nor is a new certificate made for it.
        signer.take_classes();
        assert_refused(
            issuer.certify(&withdrawn, TENANT, NODE, FROM, TO, LISTED),
            "was withdrawn",
        );
        assert!(signer.take_classes().is_empty(), "the signer was asked");

        // The keys of the audit chain are not touched by it.
        let retired = SigningKey::generate().unwrap().public_key();
        issuer.trust_previous_public_key(retired.to_raw()).unwrap();
        for kid in [issuer.key_id(), retired.kid()] {
            assert_refused(issuer.withdraw_delegated_key(&kid), "the audit log");
        }
        issuer.trust_previous_public_key(retired.to_raw()).unwrap();
        assert_eq!(kids(&issuer.token_public_keys(FROM)), [retired.kid()]);
    }

    /// A withdrawn key is refused at once. Without a key the issuer signs nothing: the
    /// authority does not take its place.
    #[test]
    fn a_withdrawn_key_is_gone_at_once() {
        let (mut issuer, signer, key1) = delegated();
        let parent = root(&issuer, FROM, None).unwrap().token;
        let (key2, certificate) = next_key(&issuer);
        let now = TO - Duration::minutes(1);
        issuer
            .use_delegated_key(key2.clone(), &certificate, TENANT, now)
            .unwrap();
        let parent2 = root(&issuer, now, None).unwrap().token;
        signer.take_classes();

        assert!(!issuer.withdraw_delegated_key("unknown").unwrap());
        issuer.verifier().verify(&parent, FROM).unwrap();
        assert!(issuer.withdraw_delegated_key(&key1.kid()).unwrap());
        assert!(!issuer.withdraw_delegated_key(&key1.kid()).unwrap());
        assert!(matches!(
            issuer.verifier().verify(&parent, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        issuer.verifier().verify(&parent2, now).unwrap();
        root(&issuer, now, None).unwrap();

        assert!(issuer.withdraw_delegated_key(&key2.kid()).unwrap());
        assert_eq!(issuer.token_key_id(), None);
        assert!(issuer.token_public_keys(now).is_empty());
        assert!(issuer.verifier().key_ids().is_empty());
        assert!(matches!(
            issuer.verifier().verify(&parent2, now),
            Err(TokenError::UnknownKeyId(_))
        ));
        assert_unavailable(root(&issuer, now, None), "no delegated token key");
        assert_unavailable(issuer.issue_approval(&grant()), "no delegated token key");
        assert_unavailable(
            issuer.issue_approval_at(&grant(), now),
            "no delegated token key",
        );
        assert!(signer.take_classes().is_empty(), "the signer was asked");

        let (key3, certificate) = next_key(&issuer);
        issuer
            .use_delegated_key(key3.clone(), &certificate, TENANT, now)
            .unwrap();
        assert_eq!(
            header_kid(&root(&issuer, now, None).unwrap().token),
            key3.kid()
        );
    }

    /// `T: $trait` does not hold: with it, `probe` would have two candidates and this file
    /// would not compile.
    macro_rules! assert_not_impl {
        ($t:ty, $trait:path) => {{
            trait Probe<A> {
                fn probe() {}
            }
            impl<T: ?Sized> Probe<()> for T {}
            impl<T: ?Sized + $trait> Probe<u8> for T {}
            <$t as Probe<_>>::probe();
        }};
    }

    /// The private half is in nothing that is printed or serialized.
    #[test]
    fn the_private_key_is_in_no_output() {
        assert_not_impl!(DelegatedKey, Clone);
        assert_not_impl!(DelegatedKey, Serialize);
        assert_not_impl!(DelegatedKey, std::fmt::Display);

        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).unwrap();
        let (issuer, _) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        let key = Arc::new(DelegatedKey::from_seed(&seed).unwrap());
        assert_eq!(
            format!("{key:?}"),
            format!("DelegatedKey {{ kid: {:?}, .. }}", key.kid())
        );
        let certificate = issuer
            .certify(&key, TENANT, NODE, FROM, TO, LISTED)
            .unwrap();
        let mut outputs = vec![
            format!("{key:?} {key:#?} {certificate:?}"),
            serde_json::to_string(&certificate).unwrap(),
            String::from_utf8_lossy(&certificate.statement()).into_owned(),
        ];
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, FROM)
            .unwrap();

        let errors = [
            root(&issuer, TO, None).unwrap_err(),
            issuer.issue_approval(&grant()).unwrap_err(),
            issuer
                .use_delegated_key(key.clone(), &certificate, "x", FROM)
                .unwrap_err(),
            issuer
                .trust_previous_public_key(key.public_key())
                .unwrap_err(),
        ];
        outputs.extend(errors.iter().map(|e| format!("{e} {e:?}")));
        outputs.push(format!("{issuer:?} {:?}", issuer.verifier()));
        outputs.push(format!("{:?}", issuer.token_public_keys(FROM)));
        outputs.push(root(&issuer, FROM, None).unwrap().token);
        // What `ring` signs with is made of the hash of the seed: the scalar and the prefix.
        let hash = ring::digest::digest(&ring::digest::SHA512, &seed);
        let leaks = |output: &str| {
            [&seed[..], &hash.as_ref()[..32], &hash.as_ref()[32..]]
                .iter()
                .any(|secret| {
                    // Without the bytes that key clamping changes.
                    let secret = &secret[3..30];
                    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
                    let list = format!("{secret:?}");
                    let base64 = (0..3).any(|shift| {
                        let part = &secret[shift..shift + 24];
                        output.contains(&URL_SAFE_NO_PAD.encode(part))
                            || output.contains(&STANDARD_NO_PAD.encode(part))
                    });
                    base64
                        || output.contains(&hex)
                        || output.contains(&hex.to_uppercase())
                        || output.contains(list.trim_matches(['[', ']']))
                })
        };
        // It finds the bytes wherever they start.
        for before in 0..3 {
            let bytes = [&vec![0; before][..], &seed].concat();
            assert!(leaks(&STANDARD_NO_PAD.encode(&bytes)) && leaks(&format!("{bytes:?}")));
        }
        for output in &outputs {
            assert!(!leaks(output), "{output}");
        }
        let claims: Claims = serde_json::from_value(payload(outputs.last().unwrap())).unwrap();
        let message = ou_sig_message(ISS, &claims.chain.originating_user, &claims.chain.hops[0]);
        assert!(key.public.verify_detached(&message, &claims.ou_sig));
    }

    /// Dropping a key overwrites what signs, in place.
    #[test]
    fn a_dropped_key_is_overwritten() {
        let mut key = DelegatedKey::generate().unwrap();
        let place: *const Ed25519KeyPair = &*key.pair;
        let before = key.sign_raw(b"m");
        key.wipe();
        assert!(std::ptr::eq(place, &*key.pair), "another place");
        let blank = DelegatedKey::from_seed(&[0; 32]).unwrap();
        assert_eq!(key.sign_raw(b"m"), blank.sign_raw(b"m"));
        assert_ne!(key.sign_raw(b"m"), before);

        let shared = new_key();
        let count = WIPED.with(Cell::get);
        let (issuer, _) = authority();
        let mut issuer = issuer.with_delegated_tokens();
        let certificate = issuer
            .certify(&shared, TENANT, NODE, FROM, TO, LISTED)
            .unwrap();
        issuer
            .use_delegated_key(shared, &certificate, TENANT, FROM)
            .unwrap();
        assert_eq!(WIPED.with(Cell::get), count);
        // The issuer held the last reference.
        issuer.withdraw_delegated_key(&certificate.kid).unwrap();
        assert_eq!(WIPED.with(Cell::get), count + 1);
    }
}
