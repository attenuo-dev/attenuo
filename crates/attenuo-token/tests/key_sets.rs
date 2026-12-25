//! Which key is for what, over every short sequence of calls that change the keys of an
//! `Issuer`. A small model of the rules says what each call answers and what every output is
//! after it. The first test uses no call of the audit key and no end for direct tokens: it is
//! what an issuer without them has always done. The second makes the same sequences with an audit
//! key: nothing about tokens changes, and in the audit log one key takes the place of another.

use std::sync::Arc;

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{
    verify_detached, DelegatedKey, Issuer, IssuerConfig, KeyCertificate, Verifier,
};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const TENANT: &str = "default";
const NOW: OffsetDateTime = datetime!(2026-12-31 12:00 UTC);
/// When the delegated keys sign no more, and when they verify no more.
const TO: OffsetDateTime = datetime!(2026-12-31 13:00 UTC);
const LISTED: OffsetDateTime = datetime!(2026-12-31 13:10 UTC);
const TICK: Duration = Duration::nanoseconds(1);

fn config() -> IssuerConfig {
    IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    }
}

/// A call that changes the keys. The number is the key it is made with.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Call {
    Retire(Key),
    SignDelegated,
    Trust(Key),
    Use(Key),
    Withdraw(Key),
    Fresh,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Key {
    Issuer,
    /// A retired key.
    Old,
    /// Two delegated keys.
    One,
    Two,
}

const CALLS: [Call; 9] = [
    Call::Retire(Key::Issuer),
    Call::Retire(Key::Old),
    Call::Retire(Key::One),
    Call::SignDelegated,
    Call::Trust(Key::One),
    Call::Use(Key::One),
    Call::Use(Key::Two),
    Call::Withdraw(Key::One),
    Call::Fresh,
];

/// The keys of a run, and what is signed with them.
struct Keys {
    /// The private key of the issuer, to make the issuer again for each sequence.
    issuer: String,
    issuer_kid: String,
    /// Trusts the issuer key and no other.
    own: Verifier,
    old: Issuer,
    one: (Arc<DelegatedKey>, KeyCertificate),
    two: (Arc<DelegatedKey>, KeyCertificate),
    /// A token signed directly with the issuer key, and one with the retired key.
    direct: String,
    retired: String,
}

impl Keys {
    fn new() -> Self {
        let issuer = Issuer::generate(config());
        let old = Issuer::generate(config());
        let delegated = || {
            let key = Arc::new(DelegatedKey::generate().unwrap());
            let certificate = issuer.certify(&key, TENANT, "node", NOW, TO, LISTED);
            (key, certificate.unwrap())
        };
        Self {
            one: delegated(),
            two: delegated(),
            direct: token(&issuer).unwrap(),
            retired: token(&old).unwrap(),
            issuer_kid: issuer.key_id(),
            own: issuer.verifier(),
            issuer: issuer.private_key_pem(),
            old,
        }
    }

    fn pair(&self, key: Key) -> &(Arc<DelegatedKey>, KeyCertificate) {
        match key {
            Key::One => &self.one,
            Key::Two => &self.two,
            Key::Issuer | Key::Old => unreachable!("no delegated key"),
        }
    }

    fn raw(&self, key: Key) -> [u8; 32] {
        let of = |issuer: &Issuer| issuer.detached_signer().public_key().try_into().unwrap();
        match key {
            Key::Issuer => of(&self.make()),
            Key::Old => of(&self.old),
            key => self.pair(key).0.public_key(),
        }
    }

    fn kid(&self, key: Key) -> String {
        match key {
            Key::Issuer => self.issuer_kid.clone(),
            Key::Old => self.old.key_id(),
            key => self.pair(key).0.kid(),
        }
    }

    fn kids(&self, keys: &[Key]) -> Vec<String> {
        keys.iter().map(|k| self.kid(*k)).collect()
    }

    fn make(&self) -> Issuer {
        Issuer::from_pem(config(), &self.issuer).unwrap()
    }

    /// Make `call`. Returns the issuer after it, and whether it was accepted.
    fn call(&self, mut issuer: Issuer, call: Call) -> (Issuer, bool) {
        let ok = match call {
            Call::Retire(key) => issuer.trust_previous_public_key(self.raw(key)).is_ok(),
            Call::SignDelegated => {
                issuer = issuer.with_delegated_tokens();
                true
            }
            Call::Trust(key) => issuer
                .trust_delegated_key(&self.pair(key).1, TENANT, &[])
                .is_ok(),
            Call::Use(key) => {
                let (key, certificate) = self.pair(key);
                issuer
                    .use_delegated_key(key.clone(), certificate, TENANT, NOW)
                    .is_ok()
            }
            Call::Withdraw(key) => issuer.withdraw_delegated_key(&self.kid(key)).is_ok(),
            Call::Fresh => {
                issuer = issuer.without_delegated_keys();
                true
            }
        };
        (issuer, ok)
    }
}

fn token(issuer: &Issuer) -> Option<String> {
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.test".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    issuer
        .issue_root(user, AgentId::new("planner"), caps, None, NOW)
        .ok()
        .map(|t| t.token)
}

/// The rules of an issuer without an audit key.
#[derive(Clone, Default)]
struct Model {
    retired: Vec<Key>,
    delegated: bool,
    listed: Vec<Key>,
    signing: Option<Key>,
    withdrawn: Vec<Key>,
}

impl Model {
    fn call(&mut self, call: Call) -> bool {
        match call {
            Call::Retire(Key::Issuer) => true,
            Call::Retire(key) => {
                let free = !self.listed.contains(&key) && !self.withdrawn.contains(&key);
                if free && !self.retired.contains(&key) {
                    self.retired.push(key);
                }
                free
            }
            Call::SignDelegated => {
                self.delegated = true;
                true
            }
            Call::Trust(key) => self.list(key),
            Call::Use(key) => {
                let ok = self.delegated && self.list(key);
                if ok {
                    self.signing = Some(key);
                }
                ok
            }
            Call::Withdraw(key) => {
                let ok = !self.retired.contains(&key);
                if ok {
                    self.listed.retain(|k| *k != key);
                    self.signing = self.signing.filter(|k| *k != key);
                    self.withdrawn.push(key);
                }
                ok
            }
            Call::Fresh => {
                self.listed.clear();
                self.signing = None;
                true
            }
        }
    }

    fn list(&mut self, key: Key) -> bool {
        let ok = !self.retired.contains(&key) && !self.withdrawn.contains(&key);
        if ok && !self.listed.contains(&key) {
            self.listed.push(key);
        }
        ok
    }

    /// The keys that verify tokens: the signing one, the retired ones, the other delegated ones.
    fn tokens(&self) -> Vec<Key> {
        let mut keys = self.tokens_for_ever();
        let at = usize::from(!self.delegated);
        if let Some(key) = self.signing {
            keys.insert(at, key);
        }
        keys.extend(self.listed.iter().filter(|k| Some(**k) != self.signing));
        keys
    }

    /// Those of them that have no end.
    fn tokens_for_ever(&self) -> Vec<Key> {
        let own = (!self.delegated).then_some(Key::Issuer);
        own.into_iter()
            .chain(self.retired.iter().copied())
            .collect()
    }
}

/// Every sequence of `n` calls or fewer.
fn sequences(n: usize) -> Vec<Vec<Call>> {
    let mut all = vec![Vec::new()];
    let mut last = all.clone();
    for _ in 0..n {
        last = last
            .iter()
            .flat_map(|s| {
                CALLS.map(|c| {
                    let mut s = s.clone();
                    s.push(c);
                    s
                })
            })
            .collect();
        all.extend(last.iter().cloned());
    }
    all
}

fn kids(keys: &[(String, String)]) -> Vec<String> {
    keys.iter().map(|(kid, _)| kid.clone()).collect()
}

/// Every output about tokens and about the issuer key is what the model says.
fn check_tokens(keys: &Keys, issuer: &Issuer, model: &Model, at: &str) {
    let tokens = keys.kids(&model.tokens());
    assert_eq!(kids(&issuer.token_public_keys(NOW)), tokens, "{at}");
    let last = kids(&issuer.token_public_keys(LISTED - TICK));
    assert_eq!(last, tokens, "{at}");
    assert_eq!(
        kids(&issuer.token_public_keys(LISTED)),
        keys.kids(&model.tokens_for_ever()),
        "{at}"
    );
    let verifier = issuer.verifier();
    assert_eq!(verifier.key_ids(), tokens, "{at}");
    for (token, key) in [(&keys.direct, Key::Issuer), (&keys.retired, Key::Old)] {
        let verified = verifier.verify(token, NOW).ok();
        assert_eq!(
            verified.map(|t| t.trusted_until),
            model.tokens().contains(&key).then_some(None),
            "{at}"
        );
    }
    let signs = match model.delegated {
        true => model.signing,
        false => Some(Key::Issuer),
    };
    assert_eq!(issuer.token_key_id(), signs.map(|k| keys.kid(k)), "{at}");
    // A token signed now is signed with that key, and there is none without one.
    let signed = token(issuer);
    assert_eq!(signed.is_some(), signs.is_some(), "{at}");
    if let Some(signed) = signed {
        verifier
            .verify(&signed, NOW)
            .unwrap_or_else(|e| panic!("{e}: {at}"));
        if signs == Some(Key::Issuer) {
            keys.own
                .verify(&signed, NOW)
                .unwrap_or_else(|e| panic!("{e}: {at}"));
        }
    }
    assert_eq!(issuer.signs_with_delegated_keys(), model.delegated, "{at}");
    let retired: Vec<_> = model.retired.iter().map(|k| keys.raw(*k)).collect();
    assert_eq!(issuer.previous_public_keys(), retired, "{at}");
    assert_eq!(issuer.key_id(), keys.issuer_kid, "{at}");
    assert_eq!(issuer.try_private_key_pem().as_ref(), Some(&keys.issuer));
}

/// The key that signs the audit log is the first of the keys that verify it, and these are
/// `expected`.
fn check_audit(issuer: &Issuer, expected: &[String], at: &str) {
    let audit = issuer.trusted_public_keys();
    assert_eq!(kids(&audit), expected, "{at}");
    let signer = issuer.detached_signer();
    assert_eq!(signer.kid(), expected[0], "{at}");
    let signature = signer.sign("attenuo-checkpoint-v1", b"head").unwrap();
    let context = "attenuo-checkpoint-v1";
    assert!(
        verify_detached(&signer.public_key(), context, b"head", &signature),
        "{at}"
    );
}

/// Without an audit key, a key for the audit log only and an end for direct tokens, every call
/// answers, and every output is, what the model says.
#[test]
fn an_issuer_without_an_audit_key_is_what_it_was() {
    let keys = Keys::new();
    let shown = format!("{:?}", keys.make());
    assert!(!shown.contains("audit"), "{shown}");
    for sequence in sequences(4) {
        let at = format!("{sequence:?}");
        let (mut issuer, mut model) = (keys.make(), Model::default());
        for call in &sequence {
            let (next, ok) = keys.call(issuer, *call);
            issuer = next;
            assert_eq!(ok, model.call(*call), "{at}");
        }
        check_tokens(&keys, &issuer, &model, &at);
        let audit = [&[Key::Issuer][..], &model.retired].concat();
        check_audit(&issuer, &keys.kids(&audit), &at);
        assert_eq!(format!("{issuer:?}"), shown, "{at}");
        if !model.delegated && model.listed.is_empty() {
            let one_set = issuer.trusted_public_keys();
            assert_eq!(issuer.token_public_keys(NOW), one_set, "{at}");
        }
    }
}

/// The same sequences with an audit key that has another version, given at each place of the
/// sequence, and with a key for the audit log only. Every call answers the same, and everything
/// about tokens is the same. In the audit log these keys take the place of the issuer key.
#[test]
fn an_audit_key_changes_nothing_about_tokens() {
    let keys = Keys::new();
    let audit = Issuer::generate(config());
    let other_version = Issuer::generate(config());
    let only = Issuer::generate(config());
    let give = |mut issuer: Issuer| {
        issuer
            .trust_previous_audit_key(&only.public_key_pem())
            .unwrap();
        let mut key = Issuer::from_pem(config(), &audit.private_key_pem()).unwrap();
        key.trust_previous_key(&other_version.public_key_pem())
            .unwrap();
        issuer.with_audit_key(key).unwrap()
    };
    for sequence in sequences(3) {
        for place in 0..=sequence.len() {
            let at = format!("{sequence:?} at {place}");
            let (mut issuer, mut model) = (keys.make(), Model::default());
            for (n, call) in sequence.iter().enumerate() {
                if n == place {
                    issuer = give(issuer);
                }
                let (next, ok) = keys.call(issuer, *call);
                issuer = next;
                assert_eq!(ok, model.call(*call), "{at}");
            }
            if place == sequence.len() {
                issuer = give(issuer);
            }
            check_tokens(&keys, &issuer, &model, &at);
            let mut expected = vec![audit.key_id(), other_version.key_id()];
            expected.extend(keys.kids(&model.retired));
            expected.push(only.key_id());
            check_audit(&issuer, &expected, &at);
        }
    }
}
