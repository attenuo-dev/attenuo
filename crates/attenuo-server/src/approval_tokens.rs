//! The approval tokens a tenant's node has signed, kept until they expire (ADR-0035, plan PR 11
//! of ADR-0041): polling a granted approval does not sign its token again, which with an
//! external signer is a request to it each time.
//!
//! The caller reads the approval from the store and checks its caller, state and expiry before
//! it asks here, on every request: what is kept decides nothing about who may see a token.
//!
//! One [`ApprovalTokens`] belongs to one [`TenantState`](crate::tenant::TenantState), so a
//! tenant's tokens are never looked up for another. It lives in this process only: each node of
//! a cluster signs a token once, and so does a node after a restart.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use attenuo_token::{ApprovalGrant, TokenError};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::issuer_keys::IssuerKeys;

/// Most tokens kept for one tenant. Past it the one that expires first is dropped, and signed
/// again if it is asked for.
const MAX_KEPT: usize = 1024;

/// A signed approval token.
struct Kept {
    /// What it was signed from ([`signed_from`]).
    from: [u8; 32],
    /// Its `exp`.
    exp: i64,
    token: String,
}

/// The signed tokens, by approval id (see the module docs). No `Debug`: it holds tokens.
pub(crate) struct ApprovalTokens {
    kept: Mutex<HashMap<String, Kept>>,
    capacity: usize,
}

impl Default for ApprovalTokens {
    fn default() -> Self {
        Self {
            kept: Mutex::new(HashMap::new()),
            capacity: MAX_KEPT,
        }
    }
}

impl ApprovalTokens {
    /// The token of `grant` signed with `keys`: the one kept, if it was signed with these very
    /// keys from this very grant and its `exp` is after `now`, else a new one, which is kept.
    ///
    /// The lock is not held while signing, which may wait for an external signer. So requests
    /// that find no token at the same moment may each sign; all of them that end after the
    /// first answer with the first one's token.
    ///
    /// # Errors
    ///
    /// As [`Issuer::issue_approval`](attenuo_token::Issuer::issue_approval); nothing is kept
    /// then.
    pub(crate) fn get_or_sign(
        &self,
        keys: &IssuerKeys,
        grant: &ApprovalGrant<'_>,
        now: OffsetDateTime,
    ) -> Result<String, TokenError> {
        let now = now.unix_timestamp();
        let from = signed_from(keys, grant);
        if let Some(token) = find(&self.lock(), grant.approval_id, &from, now) {
            return Ok(token);
        }
        let token = keys.issuer.issue_approval(grant)?;
        let exp = grant.expires_at.unix_timestamp();
        let mut kept = self.lock();
        if let Some(first) = find(&kept, grant.approval_id, &from, now) {
            return Ok(first);
        }
        kept.retain(|_, k| k.exp > now);
        if exp > now {
            if kept.len() >= self.capacity && !kept.contains_key(grant.approval_id) {
                let soonest = kept.iter().min_by_key(|(_, k)| k.exp);
                if let Some(id) = soonest.map(|(id, _)| id.clone()) {
                    kept.remove(&id);
                }
            }
            let entry = Kept {
                from,
                exp,
                token: token.clone(),
            };
            kept.insert(grant.approval_id.to_owned(), entry);
        }
        Ok(token)
    }

    /// The map. A panic elsewhere cannot leave it half changed.
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The token kept for `id`, if it was signed from `from` and has not expired at `now`.
fn find(kept: &HashMap<String, Kept>, id: &str, from: &[u8; 32], now: i64) -> Option<String> {
    kept.get(id)
        .filter(|k| k.from == *from && k.exp > now)
        .map(|k| k.token.clone())
}

/// A digest of all a token is made from: the keys in force (their generation, which every
/// reload changes, and the signing `kid`), `iss` and `aud`, and every field of the grant.
fn signed_from(keys: &IssuerKeys, grant: &ApprovalGrant<'_>) -> [u8; 32] {
    // By name and with no `..`, so that a new field does not build until it is added here.
    let ApprovalGrant {
        approval_id,
        approver,
        by,
        chain_id,
        lease,
        call_hash,
        granted_at,
        expires_at,
        jkt,
        x5t_s256,
    } = grant;
    let config = keys.issuer.config();
    // A JSON array, so that no two lists of values give the same text.
    let all = serde_json::json!([
        keys.generation(),
        keys.issuer.key_id(),
        config.issuer,
        config.audience,
        approval_id,
        approver,
        by,
        chain_id,
        lease,
        call_hash,
        granted_at.unix_timestamp(),
        expires_at.unix_timestamp(),
        jkt,
        x5t_s256,
    ]);
    Sha256::digest(all.to_string().as_bytes()).into()
}

#[cfg(test)]
pub(crate) use tests::CountingSigner;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use attenuo_token::{ExternalSigner, Issuer, IssuerConfig, SignerError};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use time::Duration;

    use crate::cluster::Changing;
    use crate::issuer_keys::SharedKeys;

    /// A signer that counts its signatures.
    pub(crate) struct CountingSigner {
        key: Ed25519KeyPair,
        signed: AtomicUsize,
    }

    impl CountingSigner {
        pub(crate) fn new() -> Arc<Self> {
            let rng = ring::rand::SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Arc::new(Self {
                key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
                signed: AtomicUsize::new(0),
            })
        }

        pub(crate) fn signed(&self) -> usize {
            self.signed.load(Ordering::SeqCst)
        }

        /// Keys that sign with it.
        pub(crate) fn keys(self: &Arc<Self>, config: IssuerConfig) -> IssuerKeys {
            IssuerKeys::new(Issuer::with_external_signer(config, self.clone()).unwrap()).unwrap()
        }
    }

    impl ExternalSigner for CountingSigner {
        fn backend(&self) -> &'static str {
            "counting"
        }
        fn public_key(&self) -> [u8; 32] {
            self.key.public_key().as_ref().try_into().unwrap()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.signed.fetch_add(1, Ordering::SeqCst);
            Ok(self.key.sign(message).as_ref().to_vec())
        }
    }

    fn config() -> IssuerConfig {
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        }
    }

    fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000)
    }

    fn grant(id: &str, seconds: i64) -> ApprovalGrant<'_> {
        ApprovalGrant {
            approval_id: id,
            approver: "alice",
            by: "user",
            chain_id: "chain",
            lease: "lease",
            call_hash: "hash",
            granted_at: t0(),
            expires_at: t0() + Duration::seconds(seconds),
            jkt: None,
            x5t_s256: None,
        }
    }

    #[test]
    fn a_token_is_signed_once_and_is_the_token_the_issuer_makes() {
        let signer = CountingSigner::new();
        let keys = signer.keys(config());
        let tokens = ApprovalTokens::default();
        let first = tokens.get_or_sign(&keys, &grant("a", 60), t0()).unwrap();
        for s in [0, 1, 59] {
            let now = t0() + Duration::seconds(s);
            assert_eq!(
                tokens.get_or_sign(&keys, &grant("a", 60), now).unwrap(),
                first
            );
        }
        assert_eq!(signer.signed(), 1);
        assert_eq!(keys.issuer.issue_approval(&grant("a", 60)).unwrap(), first);
    }

    /// At and after the token's `exp` the kept one is not used, though the approval's own
    /// expiry may be a fraction of a second later, and the token made then is not kept.
    #[test]
    fn a_kept_token_is_not_served_past_its_exp() {
        let signer = CountingSigner::new();
        let keys = signer.keys(config());
        let tokens = ApprovalTokens::default();
        let mut g = grant("a", 60);
        g.expires_at += Duration::milliseconds(900);
        tokens.get_or_sign(&keys, &g, t0()).unwrap();
        for n in 2..4 {
            let now = t0() + Duration::milliseconds(60_100);
            tokens.get_or_sign(&keys, &g, now).unwrap();
            assert_eq!(signer.signed(), n);
            assert!(tokens.lock().is_empty());
        }
    }

    /// A reload signs again with the new key, also when it goes back to an earlier key, and
    /// when the key stays the same.
    #[test]
    fn a_token_signed_before_a_key_reload_is_not_served() {
        let (one, two) = (CountingSigner::new(), CountingSigner::new());
        let shared = SharedKeys::new(one.keys(config()));
        let tokens = ApprovalTokens::default();
        let get = || {
            let keys = shared.snapshot();
            let t = tokens.get_or_sign(&keys, &grant("a", 60), t0()).unwrap();
            keys.verifier.verify_approval(&t, t0()).unwrap();
            t
        };
        let first = get();
        shared.swap(two.keys(config()), &Changing::for_tests());
        assert_ne!(get(), first);
        get();
        assert_eq!((one.signed(), two.signed()), (1, 1));
        shared.swap(two.keys(config()), &Changing::for_tests());
        get();
        assert_eq!((one.signed(), two.signed()), (1, 2));
        shared.swap(one.keys(config()), &Changing::for_tests());
        assert_eq!(get(), first, "Ed25519 signs the same bytes");
        assert_eq!((one.signed(), two.signed()), (2, 2));
    }

    /// A kept token answers only for the very grant, `iss` and `aud` it was signed from.
    #[test]
    fn any_other_input_signs_again() {
        let signer = CountingSigner::new();
        let base = grant("a", 60);
        let mut others = vec![base.clone(); 9];
        others[0].approver = "bob";
        others[1].by = "operator";
        others[2].chain_id = "other";
        others[3].lease = "other";
        others[4].call_hash = "other";
        others[5].granted_at += Duration::seconds(1);
        others[6].expires_at += Duration::seconds(1);
        others[7].jkt = Some("thumbprint");
        others[8].x5t_s256 = Some("thumbprint");
        let keys = signer.keys(config());
        for other in &others {
            assert_ne!(signed_from(&keys, &base), signed_from(&keys, other));
        }
        assert_ne!(
            signed_from(&keys, &others[7]),
            signed_from(&keys, &others[8])
        );
        let tokens = ApprovalTokens::default();
        tokens.get_or_sign(&keys, &base, t0()).unwrap();
        let t = tokens.get_or_sign(&keys, &others[0], t0()).unwrap();
        assert_eq!(signer.signed(), 2);
        let claims = keys.verifier.verify_approval(&t, t0()).unwrap();
        assert_eq!(claims.sub, "bob");
        for (iss, aud) in [
            ("https://other.test", "attenuo"),
            ("https://attenuo.test", "x"),
        ] {
            let mut c = config();
            (c.issuer, c.audience) = (iss.into(), aud.into());
            assert_ne!(
                signed_from(&keys, &base),
                signed_from(&signer.keys(c), &base)
            );
        }
    }

    /// At most `capacity` tokens are kept: expired ones go first, then the one that expires
    /// first.
    #[test]
    fn the_kept_tokens_are_bounded() {
        let signer = CountingSigner::new();
        let keys = signer.keys(config());
        let tokens = ApprovalTokens {
            capacity: 3,
            ..ApprovalTokens::default()
        };
        let ids = || {
            let mut ids: Vec<String> = tokens.lock().keys().cloned().collect();
            ids.sort();
            ids
        };
        for (id, seconds) in [("a", 10), ("b", 50), ("c", 40), ("d", 60)] {
            tokens
                .get_or_sign(&keys, &grant(id, seconds), t0())
                .unwrap();
            assert!(tokens.lock().len() <= 3);
        }
        assert_eq!(ids(), ["b", "c", "d"]);
        // `b` and `c` have expired: one new token drops both.
        let later = t0() + Duration::seconds(50);
        tokens.get_or_sign(&keys, &grant("e", 90), later).unwrap();
        assert_eq!(ids(), ["d", "e"]);
        // The default bound holds too.
        let tokens = ApprovalTokens::default();
        for i in 0..MAX_KEPT + 5 {
            tokens
                .get_or_sign(&keys, &grant(&i.to_string(), 60), t0())
                .unwrap();
        }
        assert_eq!(tokens.lock().len(), MAX_KEPT);
    }
}
