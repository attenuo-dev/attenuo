//! When the self-test of a key held by a key service runs.
//!
//! The self-test asks for two signatures ([`Issuer::self_test`]): the service signs with the key
//! whose public half it gave, and gives the same signature twice. It runs each time a key is
//! read, but for a takeover. A takeover reads the platform's key and every tenant's again, and a
//! takeover that is refused is tried again for as long as its cause stands. With thousands of
//! tenants that is thousands of signatures for each try, each one paid for and counted against
//! the service's rate limit, though nothing was signed that a key in use does not sign anyway.
//! So a takeover does not test a key again that passed on this node before.
//!
//! What a takeover still finds out: the public key is read from the service each time, so a key
//! that was replaced has another `kid` and is tested; and the record of the digests in force and
//! the checkpoints are signed with the keys that go in force, each signature checked under the
//! public key when it is made.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use attenuo_token::{Issuer, TokenError};

use crate::cluster::Scope;

/// The `kid` that passed last, by where its key is held. One entry for each key the config of
/// this process names. Not kept over a restart: a start tests every key.
static PASSED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// Run the self-test of `issuer`, whose key is held at `place`: the service, its address and the
/// name of the key there. Not in a takeover, for a key that passed at that place before.
///
/// # Errors
///
/// As [`Issuer::self_test`]. The key is tested again next time.
pub(crate) fn self_test(place: &str, issuer: &Issuer) -> Result<(), TokenError> {
    let passed = || PASSED.lock().unwrap_or_else(PoisonError::into_inner);
    let kid = issuer.key_id();
    let in_takeover = matches!(Scope::current(), Some(Scope::Takeover { .. }));
    if in_takeover && passed().get(place) == Some(&kid) {
        return Ok(());
    }
    let tested = issuer.self_test();
    if tested.is_ok() {
        passed().insert(place.to_owned(), kid);
    } else {
        passed().remove(place);
    }
    tested
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use attenuo_token::{ExternalSigner, IssuerConfig, SignerError, SignerErrorKind};
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;

    struct Counting {
        key: Ed25519KeyPair,
        asked: AtomicUsize,
        down: AtomicBool,
    }

    impl ExternalSigner for Counting {
        fn backend(&self) -> &'static str {
            "counting"
        }

        fn public_key(&self) -> [u8; 32] {
            self.key.public_key().as_ref().try_into().unwrap()
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                let kind = SignerErrorKind::Unavailable;
                return Err(SignerError::new("counting", kind, "switched off"));
            }
            Ok(self.key.sign(message).as_ref().to_vec())
        }
    }

    fn key() -> (Issuer, Arc<Counting>) {
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let signer = Arc::new(Counting {
            key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            asked: AtomicUsize::new(0),
            down: AtomicBool::new(false),
        });
        let config = IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        };
        let issuer = Issuer::with_external_signer(config, signer.clone()).unwrap();
        (issuer, signer)
    }

    /// Outside a takeover every read tests the key. In one, only a key that did not pass before
    /// at that place: another key there, the same key elsewhere, and one whose last test failed
    /// are tested.
    #[test]
    fn a_takeover_tests_only_a_key_that_did_not_pass_before() {
        let takeover = Scope::Takeover {
            term: 1,
            epoch: 1,
            attempt: 1,
        };
        let term = Scope::Term { term: 1, epoch: 1 };
        // A place of its own: the memory is the process's.
        let place = uuid::Uuid::new_v4().to_string();
        let run = |scope, at: &str, issuer: &Issuer, signer: &Counting| {
            let before = signer.asked.load(Ordering::SeqCst);
            let tested = Scope::run(scope, || self_test(at, issuer));
            (tested.is_ok(), signer.asked.load(Ordering::SeqCst) - before)
        };
        let (a, a_signer) = key();
        assert_eq!(run(Some(takeover), &place, &a, &a_signer), (true, 2));
        assert_eq!(run(Some(takeover), &place, &a, &a_signer), (true, 0));
        for scope in [None, Some(term)] {
            assert_eq!(run(scope, &place, &a, &a_signer), (true, 2), "{scope:?}");
        }
        let other = format!("{place}/other");
        assert_eq!(run(Some(takeover), &other, &a, &a_signer), (true, 2));
        let (b, b_signer) = key();
        assert_eq!(run(Some(takeover), &place, &b, &b_signer), (true, 2));
        assert_eq!(run(Some(takeover), &place, &a, &a_signer), (true, 2));

        a_signer.down.store(true, Ordering::SeqCst);
        assert_eq!(run(None, &place, &a, &a_signer), (false, 1));
        a_signer.down.store(false, Ordering::SeqCst);
        assert_eq!(run(Some(takeover), &place, &a, &a_signer), (true, 2));
    }
}
