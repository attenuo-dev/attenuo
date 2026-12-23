//! Delegated token keys (ADR-0041 section 2): a short-lived Ed25519 key in memory that signs
//! tokens in place of the issuer key, and the certificate the issuer key signs for it.
//!
//! The issuer key of a deployment may be held by a key service that limits the size, the rate
//! or the price of a signature. It then signs one small statement for each
//! [`DelegatedKey`], a [`KeyCertificate`], and that key signs the tokens here. The issuer key is
//! called the **authority** in this module.
//!
//! An [`Issuer`] that signs with a delegated key ([`Issuer::use_delegated_key`]) keeps two sets
//! of public keys apart:
//!
//! | Set | Keys | For |
//! |---|---|---|
//! | authority set ([`Issuer::trusted_public_keys`]) | the authority, the retired keys | the audit chain |
//! | token set ([`Issuer::token_public_keys`], [`Issuer::verifier`]) | the delegated keys, the retired keys | tokens |
//!
//! So the authority's signature is never one of a token, and a delegated key's is never one of
//! a checkpoint. No key is in both sets but a retired one
//! ([`Issuer::trust_previous_key`]), which may have signed both. An issuer without a delegated
//! key signs tokens with the authority, which is then in both sets, as before.
//!
//! Each delegated key has three times. It signs from its certificate's `not_before` until
//! `not_after`, by the caller's clock. It verifies until `listed_until`, which the caller
//! chooses: `not_after` plus the longest lifetime a token may have. From then on the
//! [`Verifier`](crate::Verifier) itself refuses it, whether or not anyone took it off the list.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::TokenError;
use crate::issuer::Issuer;
use crate::keys::PublicKey;
use crate::signer::{SignatureClass, SignerError, SignerErrorKind};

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
}

impl KeyCertificate {
    /// The exact bytes the authority signs: the RFC 8785 canonical JSON of `iss`, `tenant`,
    /// `node`, `kid`, `x`, `not_before` and `not_after`, framed under [`DELEGATION_CONTEXT`]
    /// (see [`crate::detached`]).
    pub fn statement(&self) -> Vec<u8> {
        let payload = attenuo_core::jcs::to_vec(&Statement {
            iss: &self.iss,
            tenant: &self.tenant,
            node: &self.node,
            kid: &self.kid,
            x: &self.x,
            not_before: self.not_before,
            not_after: self.not_after,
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
    /// `kid` is not that key's; when `not_after` is not after `not_before` or one of them is no
    /// time; when `authority` is weak, is not the key `certified_by` names, or is the certified
    /// key itself; and when the signature does not verify or is spelled another way.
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
        Ok(Certified {
            key,
            not_before,
            not_after,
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
}

/// The delegated keys of an [`Issuer`].
#[derive(Default)]
pub(crate) struct Delegation {
    signer: Signer,
    /// Every delegated key that verifies tokens, the signing one included, and when it stops.
    pub(crate) listed: Vec<(PublicKey, OffsetDateTime)>,
}

/// Which key signs the tokens.
#[derive(Default)]
enum Signer {
    /// The issuer key: no delegated key was ever put in use.
    #[default]
    Authority,
    /// A delegated key, with the times of its certificate.
    Delegated {
        key: Arc<DelegatedKey>,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    },
    /// None: the delegated key was withdrawn. The issuer key does not take over.
    Withdrawn,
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
            Signer::Authority | Signer::Withdrawn => None,
        }
    }

    /// The delegated key to sign with at `now`; `None` when the issuer key signs.
    pub(crate) fn signing_key(
        &self,
        now: Option<OffsetDateTime>,
    ) -> Result<Option<&DelegatedKey>, TokenError> {
        let unavailable = |detail: String| {
            TokenError::Signer(SignerError::new(
                BACKEND,
                SignerErrorKind::Unavailable,
                detail,
            ))
        };
        match &self.signer {
            Signer::Authority => Ok(None),
            Signer::Withdrawn => Err(unavailable(
                "the delegated token key was withdrawn and no other one is in use".into(),
            )),
            Signer::Delegated {
                key,
                not_before,
                not_after,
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
                Ok(Some(key))
            }
        }
    }

    pub(crate) fn lists(&self, key: &PublicKey) -> bool {
        self.listed.iter().any(|(k, _)| k == key)
    }

    /// Trust `key` until `until`, which replaces an earlier time of the same key.
    fn list(&mut self, key: PublicKey, until: OffsetDateTime) {
        match self.listed.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 = until,
            None => self.listed.push((key, until)),
        }
    }
}

impl Issuer {
    /// Certify `key`: the issuer key (never a delegated one) signs that `key` may sign this
    /// issuer's tokens for `tenant`, on `node`, from `not_before` until `not_after`. The
    /// certificate has whole seconds; a fraction is cut off both times.
    ///
    /// An external signer is asked for one signature, of [`SignatureClass::Audit`]: token load
    /// must not hold up the next key. The certificate is checked before it is returned.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `tenant`, `node` or the configured issuer is empty or
    /// `not_after` is not after `not_before` (the signer is not asked then);
    /// [`TokenError::Signer`] when an external signer holds the key and gives no usable
    /// signature.
    pub fn certify(
        &self,
        key: &DelegatedKey,
        tenant: &str,
        node: &str,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Result<KeyCertificate, TokenError> {
        let authority = self.key.public_key();
        let mut certificate = KeyCertificate {
            iss: self.config().issuer.clone(),
            tenant: tenant.to_owned(),
            node: node.to_owned(),
            kid: key.kid(),
            x: URL_SAFE_NO_PAD.encode(key.public_key()),
            not_before: not_before.unix_timestamp(),
            not_after: not_after.unix_timestamp(),
            certified_by: authority.kid(),
            signature: String::new(),
        };
        certificate.read()?;
        certificate.signature =
            self.key
                .sign_detached_as(SignatureClass::Audit, &certificate.statement(), None)?;
        certificate.verified(&authority)?;
        Ok(certificate)
    }

    /// Sign tokens with `key` from now on: delegation tokens, the originating-user signature
    /// and approval tokens. Tokens the issuer key signs are not trusted any more
    /// ([`Issuer::verifier`]); it still certifies keys and signs the audit log
    /// ([`Issuer::certify`], [`Issuer::detached_signer`]), and [`Issuer::key_id`],
    /// [`Issuer::trusted_public_keys`], [`Issuer::self_test`] and [`Issuer::secret_material`]
    /// are still about it.
    ///
    /// The key signs only within the times of `certificate`, by the `now` the caller of each
    /// signature gives, and verifies until `listed_until`. That should be `not_after` plus the
    /// longest lifetime of a token or approval signed with the key: a token that lives longer
    /// is refused from `listed_until` on. A delegated key that was in use before stays trusted
    /// until its own `listed_until`, and signs no more. On an error nothing changes.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `certificate` does not verify under this issuer's own key
    /// ([`KeyCertificate::verify`]), names another issuer or a tenant other than `tenant`, or
    /// is for another key than `key`; when the key is a retired one of this issuer; and when
    /// `listed_until` is before `not_after`.
    pub fn use_delegated_key(
        &mut self,
        key: Arc<DelegatedKey>,
        certificate: &KeyCertificate,
        tenant: &str,
        listed_until: OffsetDateTime,
    ) -> Result<(), TokenError> {
        let certified = self.accept(certificate, tenant, listed_until, &[])?;
        if certified.key != key.public {
            return Err(refused("it is for another key"));
        }
        self.delegation.list(certified.key, listed_until);
        self.delegation.signer = Signer::Delegated {
            key,
            not_before: certified.not_before,
            not_after: certified.not_after,
        };
        Ok(())
    }

    /// Trust the tokens of a delegated key that this issuer does not sign with, until
    /// `listed_until`: one of another node, an older one of this node, or the next one, which
    /// is published before it signs. Which key signs does not change. A key that is trusted
    /// already gets the new `listed_until`.
    ///
    /// The certificate must verify under this issuer's own key or under one of
    /// `earlier_authorities`, raw public keys that were the issuer key before. They are used
    /// for this check only, and are not trusted for anything else.
    ///
    /// # Errors
    ///
    /// As [`Issuer::use_delegated_key`], but for the key in hand; [`TokenError::Key`] also when
    /// the certificate names an authority that is neither this issuer's key nor one of
    /// `earlier_authorities`.
    pub fn trust_delegated_key(
        &mut self,
        certificate: &KeyCertificate,
        tenant: &str,
        listed_until: OffsetDateTime,
        earlier_authorities: &[[u8; 32]],
    ) -> Result<(), TokenError> {
        let certified = self.accept(certificate, tenant, listed_until, earlier_authorities)?;
        self.delegation.list(certified.key, listed_until);
        Ok(())
    }

    /// Stop trusting the delegated key `kid` at once, before its time: every token it signed
    /// is refused by the verifiers made from now on ([`Issuer::verifier`]), and so is every
    /// token that descends from a root token it signed. When it is the key that signs, the
    /// issuer signs no token until [`Issuer::use_delegated_key`] gives it another one; the
    /// issuer key does not take its place. Returns whether the key was trusted.
    pub fn withdraw_delegated_key(&mut self, kid: &str) -> bool {
        let before = self.delegation.listed.len();
        self.delegation.listed.retain(|(k, _)| k.kid() != kid);
        if self.delegation.key().is_some_and(|k| k.kid() == kid) {
            self.delegation.signer = Signer::Withdrawn;
        }
        self.delegation.listed.len() != before
    }

    /// The `kid` that a token signed now would have in its header: that of the delegated key
    /// in use, or [`Issuer::key_id`] when the issuer key signs the tokens. `None` after the
    /// delegated key was withdrawn. Whether the key's time has come or passed is not checked.
    pub fn token_key_id(&self) -> Option<String> {
        if self.delegation.authority_signs() {
            return Some(self.key_id());
        }
        self.delegation.key().map(DelegatedKey::kid)
    }

    /// The `kid` and `PUBLIC KEY` PEM of every key whose tokens are trusted at `now`: the
    /// signing key first, then the retired ones, then the other delegated keys. This is what
    /// the JWKS for tokens lists. A delegated key whose time to sign has not come yet is in it,
    /// and one past its `listed_until` is not. Without delegated keys it is
    /// [`Issuer::trusted_public_keys`].
    pub fn token_public_keys(&self, now: OffsetDateTime) -> Vec<(String, String)> {
        self.token_keys()
            .into_iter()
            .filter(|(_, until)| until.is_none_or(|t| now < t))
            .map(|(k, _)| (k.kid(), k.to_pem()))
            .collect()
    }

    /// The token set: each key, and the time from which it is refused if there is one.
    pub(crate) fn token_keys(&self) -> Vec<(PublicKey, Option<OffsetDateTime>)> {
        let mut keys = Vec::new();
        if self.delegation.authority_signs() {
            keys.push((self.key.public_key(), None));
        }
        let signing = self.delegation.key().map(|k| &k.public);
        let (first, others): (Vec<_>, Vec<_>) = self
            .delegation
            .listed
            .iter()
            .map(|(k, until)| (k.clone(), Some(*until)))
            .partition(|(k, _)| Some(k) == signing);
        keys.extend(first);
        keys.extend(self.previous.iter().map(|k| (k.clone(), None)));
        keys.extend(others);
        keys
    }

    /// Every check a certificate must pass before its key is trusted.
    fn accept(
        &self,
        certificate: &KeyCertificate,
        tenant: &str,
        listed_until: OffsetDateTime,
        earlier_authorities: &[[u8; 32]],
    ) -> Result<Certified, TokenError> {
        let own = self.key.public_key();
        let authority = if certificate.certified_by == own.kid() {
            own.clone()
        } else {
            earlier_authorities
                .iter()
                .find(|raw| Self::public_key_id(**raw) == certificate.certified_by)
                .map(|raw| PublicKey::from_raw(*raw))
                .ok_or_else(|| refused("it was signed by an authority that is not trusted"))??
        };
        let certified = certificate.verified(&authority)?;
        if certificate.iss != self.config().issuer {
            return Err(refused("it is for another issuer"));
        }
        if certificate.tenant != tenant {
            return Err(refused("it is for another tenant"));
        }
        if certified.key == own || self.previous.contains(&certified.key) {
            return Err(refused(
                "its key is one the audit log is checked with, which signs no tokens as a \
                 delegated key",
            ));
        }
        if listed_until < certified.not_after {
            return Err(refused(
                "its key would sign for longer than its tokens are trusted",
            ));
        }
        Ok(certified)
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
    /// Until when its key verifies.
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
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO).unwrap();
        (key, certificate)
    }

    /// An issuer that signs with a delegated key.
    fn delegated() -> (Issuer, Arc<LocalSigner>, Arc<DelegatedKey>) {
        let (mut issuer, signer) = authority();
        let (key, certificate) = certified(&issuer);
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, LISTED)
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
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO).unwrap();
        let expected = concat!(
            "\0\0\0\u{15}attenuo-delegation-v1",
            r#"{"iss":"https://attenuo.test","kid":"Mkvi3qi8REYbAjPlH6SJAg","node":"node-a","#,
            r#""not_after":1798722000,"not_before":1798718400,"tenant":"default","#,
            r#""x":"6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"}"#,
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
            .certify(&key, TENANT, NODE, FROM + half, TO + half)
            .unwrap();
        assert_eq!(signer.take_classes(), [Audit]);
        assert_eq!((c.not_before, c.not_after), (1_798_718_400, 1_798_722_000));
        assert_eq!(
            (c.kid.clone(), c.certified_by.clone()),
            (key.kid(), issuer.key_id())
        );
        c.verify(&raw(&signer)).unwrap();

        assert_refused(
            issuer.certify(&key, "", NODE, FROM, TO),
            "`tenant` is empty",
        );
        assert_refused(
            issuer.certify(&key, TENANT, "", FROM, TO),
            "`node` is empty",
        );
        assert_refused(issuer.certify(&key, TENANT, NODE, TO, FROM), "`not_after`");
        assert_refused(
            issuer.certify(&key, TENANT, NODE, FROM, FROM + half),
            "`not_after`",
        );
        assert!(signer.take_classes().is_empty(), "the signer was asked");

        for mode in [
            Mode::OtherKey,
            Mode::Flipped,
            Mode::Short,
            Mode::Fail(SignerErrorKind::Unavailable),
        ] {
            signer.set(mode);
            let result = issuer.certify(&key, TENANT, NODE, FROM, TO);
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
            node.trust_delegated_key(&by_nobody, TENANT, LISTED, &[identity]),
            "small order",
        );
    }

    /// The authority signs what it likes, and a certificate that makes no sense stays refused.
    #[test]
    fn a_signed_certificate_must_still_make_sense() {
        let (issuer, signer) = authority();
        let (_, good) = certified(&issuer);
        let at = |not_before, not_after| {
            let c = KeyCertificate {
                not_before,
                not_after,
                ..good.clone()
            };
            signed(c, &signer).verify(&raw(&signer))
        };
        at(5, 6).unwrap();
        assert_refused(at(5, 5), "`not_after` is not after");
        assert_refused(at(6, 5), "`not_after` is not after");
        assert_refused(at(5, i64::MAX), "`not_after` is out of range");
        assert_refused(at(i64::MIN, 5), "`not_before` is out of range");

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

        let (key, certificate) = certified(&issuer);
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, LISTED)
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
        let approval = issuer.issue_approval_at(&grant(), FROM).unwrap();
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
        let header = Header::new(Algorithm::EdDSA);
        let claims = json!({"iss": "x", "n": 1, "s": "\u{e9}\"/"});
        assert_eq!(
            crate::issuer::TokenKey::Delegated(&key)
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
        let (mut issuer, signer) = authority();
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
        let sign = |i: &Issuer, tenant| i.certify(&key, tenant, NODE, FROM, TO).unwrap();
        let another_issuer = sign(&elsewhere, TENANT);
        let another_tenant = sign(&issuer, "alpha");
        let another_authority = sign(&sharing(&stranger), TENANT);
        let forged = KeyCertificate {
            certified_by: issuer.key_id(),
            ..another_authority.clone()
        };
        let cases = [
            (&another_issuer, LISTED, "another issuer"),
            (&another_tenant, LISTED, "another tenant"),
            (&another_authority, LISTED, "not trusted"),
            (&forged, LISTED, "signature does not verify"),
            (&good, TO - TICK, "longer than its tokens are trusted"),
        ];
        for (c, until, why) in cases {
            assert_refused(issuer.use_delegated_key(key.clone(), c, TENANT, until), why);
            assert_refused(issuer.trust_delegated_key(c, TENANT, until, &[]), why);
        }
        assert_refused(
            issuer.use_delegated_key(new_key(), &good, TENANT, LISTED),
            "another key",
        );
        assert_refused(
            issuer.use_delegated_key(key.clone(), &good, "alpha", LISTED),
            "another tenant",
        );
        assert_eq!(issuer.token_key_id(), Some(issuer.key_id()));
        assert_eq!(issuer.token_public_keys(FROM), issuer.trusted_public_keys());
        // At `not_after` exactly it may be listed until then.
        issuer
            .use_delegated_key(key.clone(), &good, TENANT, TO)
            .unwrap();
        // And a refusal leaves the key in use alone.
        assert_refused(
            issuer.use_delegated_key(new_key(), &good, TENANT, LISTED),
            "another key",
        );
        assert_eq!(issuer.token_key_id(), Some(key.kid()));
        assert_eq!(kids(&issuer.token_public_keys(TO - TICK)), [key.kid()]);
        assert!(issuer.token_public_keys(TO).is_empty());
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
            direct.issue_approval_at(&grant(), TO).unwrap()
        );
    }

    /// The verifier refuses the key from `listed_until` on, though the token lives longer.
    #[test]
    fn a_key_verifies_until_its_listed_time() {
        let (issuer, _, key) = delegated();
        let token = root(&issuer, FROM, Some(Duration::hours(5))).unwrap().token;
        let anonymous = resigned(&token, &key, None);
        let approval = issuer.issue_approval_at(&grant(), FROM).unwrap();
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

    /// The certificate of a second key, an hour after the first.
    fn next_key(issuer: &Issuer) -> (Arc<DelegatedKey>, KeyCertificate, OffsetDateTime) {
        let key = new_key();
        let (from, to) = (TO - Duration::minutes(5), TO + Duration::hours(1));
        let certificate = issuer.certify(&key, TENANT, NODE, from, to).unwrap();
        (key, certificate, to + Duration::minutes(10))
    }

    /// A rotation: the next key is listed before it signs, and the tokens of the first one
    /// verify and are exchanged until its time.
    #[test]
    fn a_rotation_keeps_the_tokens_of_the_old_key() {
        let (mut issuer, _, key1) = delegated();
        let (key2, certificate, listed2) = next_key(&issuer);
        issuer
            .trust_delegated_key(&certificate, TENANT, listed2, &[])
            .unwrap();
        assert_eq!(issuer.token_key_id(), Some(key1.kid()));
        assert_eq!(
            kids(&issuer.token_public_keys(FROM)),
            [key1.kid(), key2.kid()]
        );
        let parent = root(&issuer, TO - TICK, Some(Duration::hours(1))).unwrap();
        let approval = issuer.issue_approval_at(&grant(), TO - TICK).unwrap();

        issuer
            .use_delegated_key(key2.clone(), &certificate, TENANT, listed2)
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
        assert!(matches!(
            v.verify(&token, LISTED),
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
        let mut other = sharing(&signer);
        let key_b = new_key();
        let certificate = other.certify(&key_b, TENANT, "node-b", FROM, TO).unwrap();
        other
            .use_delegated_key(key_b.clone(), &certificate, TENANT, LISTED)
            .unwrap();
        let token = root(&other, FROM, Some(Duration::hours(2))).unwrap().token;
        assert!(matches!(
            child(&issuer, &token, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        issuer
            .trust_delegated_key(&certificate, TENANT, LISTED, &[])
            .unwrap();
        let mine = child(&issuer, &token, FROM).unwrap().token;
        assert_eq!(header_kid(&mine), key.kid());
        assert!(!kids(&issuer.trusted_public_keys()).contains(&key_b.kid()));
        // Trusting it again sets its time.
        issuer
            .trust_delegated_key(&certificate, TENANT, TO, &[])
            .unwrap();
        assert_eq!(kids(&issuer.token_public_keys(TO)), [key.kid()]);
        assert!(matches!(
            issuer.verifier().verify(&token, TO),
            Err(TokenError::UnknownKeyId(_))
        ));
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
                issuer.trust_delegated_key(&certificate, TENANT, LISTED, &named),
                "not trusted",
            );
        }
        issuer
            .trust_delegated_key(
                &certificate,
                TENANT,
                LISTED,
                &[raw(&stranger), raw(&old_signer)],
            )
            .unwrap();
        // An issuer that signs with its own key may trust delegated ones besides.
        assert_eq!(issuer.token_key_id(), Some(issuer.key_id()));
        assert_eq!(
            kids(&issuer.token_public_keys(FROM)),
            [issuer.key_id(), key.kid()]
        );
        assert_eq!(kids(&issuer.trusted_public_keys()), [issuer.key_id()]);
        // To sign with a key it must be certified by the issuer's own authority.
        assert_refused(
            issuer.use_delegated_key(key, &certificate, TENANT, LISTED),
            "not trusted",
        );
        // The authority itself is no delegated key, whoever certified it.
        let c = old.certify(&new_key(), TENANT, NODE, FROM, TO).unwrap();
        let c = KeyCertificate {
            x: URL_SAFE_NO_PAD.encode(raw(&signer)),
            kid: issuer.key_id(),
            ..c
        };
        assert_refused(
            issuer.trust_delegated_key(
                &signed(c, &old_signer),
                TENANT,
                LISTED,
                &[raw(&old_signer)],
            ),
            "audit log",
        );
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

        let (key, certificate, listed) = next_key(&issuer);
        issuer.trust_previous_public_key(key.public_key()).unwrap();
        assert_refused(
            issuer.use_delegated_key(key, &certificate, TENANT, listed),
            "audit log",
        );
        assert_refused(
            issuer.trust_delegated_key(&certificate, TENANT, listed, &[]),
            "audit log",
        );
    }

    /// A withdrawn key is refused at once. Without a key the issuer signs nothing: the
    /// authority does not take its place.
    #[test]
    fn a_withdrawn_key_is_gone_at_once() {
        let (mut issuer, signer, key1) = delegated();
        let parent = root(&issuer, FROM, None).unwrap().token;
        let (key2, certificate, listed2) = next_key(&issuer);
        issuer
            .use_delegated_key(key2.clone(), &certificate, TENANT, listed2)
            .unwrap();
        let now = TO - Duration::minutes(1);
        let parent2 = root(&issuer, now, None).unwrap().token;
        signer.take_classes();

        assert!(!issuer.withdraw_delegated_key("unknown"));
        assert!(!issuer.withdraw_delegated_key(&issuer.key_id()));
        issuer.verifier().verify(&parent, FROM).unwrap();
        assert!(issuer.withdraw_delegated_key(&key1.kid()));
        assert!(!issuer.withdraw_delegated_key(&key1.kid()));
        assert!(matches!(
            issuer.verifier().verify(&parent, FROM),
            Err(TokenError::UnknownKeyId(_))
        ));
        issuer.verifier().verify(&parent2, now).unwrap();
        root(&issuer, now, None).unwrap();

        assert!(issuer.withdraw_delegated_key(&key2.kid()));
        assert_eq!(issuer.token_key_id(), None);
        assert!(issuer.token_public_keys(now).is_empty());
        assert!(issuer.verifier().key_ids().is_empty());
        assert!(matches!(
            issuer.verifier().verify(&parent2, now),
            Err(TokenError::UnknownKeyId(_))
        ));
        assert_unavailable(root(&issuer, now, None), "withdrawn");
        assert_unavailable(issuer.issue_approval(&grant()), "withdrawn");
        assert_unavailable(issuer.issue_approval_at(&grant(), now), "withdrawn");
        assert!(signer.take_classes().is_empty(), "the signer was asked");

        let (key3, certificate, listed3) = next_key(&issuer);
        issuer
            .use_delegated_key(key3.clone(), &certificate, TENANT, listed3)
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
        let (mut issuer, _) = authority();
        let key = Arc::new(DelegatedKey::from_seed(&seed).unwrap());
        assert_eq!(
            format!("{key:?}"),
            format!("DelegatedKey {{ kid: {:?}, .. }}", key.kid())
        );
        let certificate = issuer.certify(&key, TENANT, NODE, FROM, TO).unwrap();
        let mut outputs = vec![
            format!("{key:?} {key:#?} {certificate:?}"),
            serde_json::to_string(&certificate).unwrap(),
            String::from_utf8_lossy(&certificate.statement()).into_owned(),
        ];
        issuer
            .use_delegated_key(key.clone(), &certificate, TENANT, LISTED)
            .unwrap();
        let errors = [
            root(&issuer, TO, None).unwrap_err(),
            issuer.issue_approval(&grant()).unwrap_err(),
            issuer
                .use_delegated_key(key.clone(), &certificate, "x", LISTED)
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
        let (mut issuer, _) = authority();
        let certificate = issuer.certify(&shared, TENANT, NODE, FROM, TO).unwrap();
        issuer
            .use_delegated_key(shared, &certificate, TENANT, LISTED)
            .unwrap();
        assert_eq!(WIPED.with(Cell::get), count);
        // The issuer held the last reference.
        issuer.withdraw_delegated_key(&certificate.kid);
        assert_eq!(WIPED.with(Cell::get), count + 1);
    }
}
