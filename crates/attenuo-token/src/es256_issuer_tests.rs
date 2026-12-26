//! An issuer whose key is a P-256 key of an external signer (ADR-0047, step 13b): what it signs
//! with ES256, what it never does, and a change of the issuer key from one algorithm to the other.

use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

use crate::signer::IssuerKey;
use crate::testing::{der, other_s, Es256Key, Es256Signer, HedgedSigner, P256_ORDER};
use crate::{
    verify_detached, ApprovalGrant, DelegatedKey, EcdsaSignature, ExternalSigner, IssuedToken,
    Issuer, IssuerConfig, KeyAlgorithm, Sha256Digest, SignatureClass, SignerError, SignerErrorKind,
    TokenError, UserKeyClaim, UserStatement, Verifier, VerifyingKey, APPROVAL_TOKEN_TYPE,
    TOKEN_TYPE, USER_STATEMENT_TYPE,
};

const ISSUER: &str = "https://attenuo.test";
const AUDIENCE: &str = "attenuo";
const NOW: OffsetDateTime = datetime!(2026-12-25 12:00 UTC);

fn config() -> IssuerConfig {
    IssuerConfig {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    }
}

/// An Ed25519 issuer with a key of its own.
fn ed25519() -> Issuer {
    Issuer::generate(config())
}

/// The same issuer again: one with the same key, and nothing else of it.
fn same(issuer: &Issuer) -> Issuer {
    Issuer::from_pem(config(), &issuer.private_key_pem()).unwrap()
}

/// An issuer with the key of `signer` and no audit key.
fn alone(signer: &Arc<Es256Signer>) -> Issuer {
    Issuer::with_external_signer(config(), signer.clone()).unwrap()
}

/// An issuer with the key of `signer`, and an audit key.
fn es256(signer: &Arc<Es256Signer>) -> Issuer {
    alone(signer).with_audit_key(ed25519()).unwrap()
}

fn signer() -> Arc<Es256Signer> {
    Arc::new(Es256Signer::new())
}

fn caps() -> CapabilitySet {
    CapabilitySet::from_iter([Capability::new("github", "read_file")])
}

fn root(issuer: &Issuer) -> Result<IssuedToken, TokenError> {
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.test".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    issuer.issue_root(user, AgentId::new("agent:0"), caps(), None, NOW)
}

fn child(issuer: &Issuer, parent: &str) -> Result<IssuedToken, TokenError> {
    issuer.exchange(parent, AgentId::new("agent:1"), caps(), None, NOW)
}

fn approval(issuer: &Issuer) -> Result<String, TokenError> {
    issuer.issue_approval(&ApprovalGrant {
        approval_id: "a1",
        approver: "user:alice",
        by: "user",
        chain_id: "L0",
        lease: "L1",
        call_hash: "ch1",
        granted_at: NOW,
        expires_at: NOW + Duration::minutes(2),
        jkt: None,
        x5t_s256: None,
    })
}

fn statement(issuer: &Issuer) -> Result<String, TokenError> {
    let statement = UserStatement {
        provider: "https://idp.test",
        user_key: "alice",
        user_key_claim: UserKeyClaim::Sub,
        agents: &[AgentId::new("agent:0")],
        audience: "https://broker.test",
    };
    issuer.issue_user_statement(&statement, NOW)
}

/// The header, the claims and the signature of a compact JWS, and the text that is signed.
fn parts(token: &str) -> (Value, Value, Vec<u8>, String) {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    let bytes = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
    let json = |part: &str| serde_json::from_slice(&bytes(part)).unwrap();
    (
        json(header),
        json(claims),
        bytes(signature),
        signed.to_owned(),
    )
}

/// The text of the [`TokenError::Key`] that `result` is.
fn key_error<T>(result: Result<T, TokenError>) -> String {
    match result {
        Err(TokenError::Key(why)) => why,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("not refused"),
    }
}

fn signer_error<T>(result: Result<T, TokenError>) -> SignerErrorKind {
    match result {
        Err(TokenError::Signer(e)) => e.kind,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("not refused"),
    }
}

/// A verifier of what `issuer` publishes for tokens at [`NOW`], in the order of the JWKS or the
/// reverse one.
fn of_jwks(issuer: &Issuer, reverse: bool) -> Verifier {
    let keys = issuer.token_public_keys(NOW);
    let jwk = |(_, pem): &(String, String)| VerifyingKey::from_public_pem(pem).unwrap().to_jwk();
    let mut keys: Vec<Value> = keys.iter().map(jwk).collect();
    if reverse {
        keys.reverse();
    }
    Verifier::from_jwks(ISSUER, AUDIENCE, 4, &json!({ "keys": keys })).unwrap()
}

/// A token, a child of it, an approval and a user statement: each says ES256 and the key, and has
/// `R` and the lower `S`, which verify with that key. The key service was given the digest of the
/// text that is signed, for tokens, and the audit key had no part in it.
#[test]
fn what_goes_with_tokens_is_signed_with_es256() {
    let signer = signer();
    let audit = Arc::new(HedgedSigner::new());
    let audit_issuer = Issuer::with_external_signer(config(), audit.clone()).unwrap();
    let issuer = alone(&signer).with_audit_key(audit_issuer).unwrap();
    let key = signer.key().public();
    assert_eq!(issuer.key_id(), key.kid());
    assert_eq!(issuer.public_key_pem(), key.to_public_pem());
    assert_eq!(issuer.signer_backend(), Some("es256"));
    assert_eq!(issuer.token_key_id(), Some(key.kid()));

    let parent = root(&issuer).unwrap().token;
    let of_root = signer.take();
    let (_, claims, _, _) = parts(&parent);
    let ou_sig = URL_SAFE_NO_PAD
        .decode(claims["ou_sig"].as_str().unwrap())
        .unwrap();
    assert_eq!(ou_sig.len(), 64);
    assert_eq!(claims["ou_kid"], key.kid());
    assert_eq!(claims["ou_sig_v"], 3);
    // One signature over the user and the first hop, then one over the token.
    assert_eq!(of_root.len(), 2);
    let mut signed = vec![of_root[1]];

    let child = child(&issuer, &parent).unwrap().token;
    let approval = approval(&issuer).unwrap();
    let statement = statement(&issuer).unwrap();
    signed.extend(signer.take());
    assert_eq!(signed.len(), 4);
    for ((token, typ), (class, digest, deadline)) in [
        (&parent, TOKEN_TYPE),
        (&child, TOKEN_TYPE),
        (&approval, APPROVAL_TOKEN_TYPE),
        (&statement, USER_STATEMENT_TYPE),
    ]
    .into_iter()
    .zip(signed)
    {
        let (header, _, signature, text) = parts(token);
        assert_eq!(header.as_object().unwrap().len(), 3);
        assert_eq!(header["typ"], typ);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], key.kid());
        assert_eq!(signature.len(), 64);
        assert!(key.verify(text.as_bytes(), &signature), "{typ}");
        assert_eq!(class, SignatureClass::Token);
        assert_eq!(digest, Sha256Digest::of(text.as_bytes()), "{typ}");
        assert_eq!(deadline, None);
    }
    assert_eq!(audit.calls(), 0);

    for verifier in [
        issuer.verifier(),
        of_jwks(&issuer, false),
        Verifier::from_public_pem(ISSUER, AUDIENCE, 4, &key.to_public_pem()).unwrap(),
    ] {
        assert_eq!(verifier.verify(&parent, NOW).unwrap().chain.hops.len(), 1);
        assert_eq!(verifier.verify(&child, NOW).unwrap().chain.hops.len(), 2);
        verifier.verify_approval(&approval, NOW).unwrap();
    }
}

/// `ou_sig` is an ES256 signature over the message it has with an Ed25519 key.
#[test]
fn ou_sig_is_over_the_message_it_always_was() {
    let signer = signer();
    let token = root(&es256(&signer)).unwrap().token;
    let (_, claims, _, _) = parts(&token);
    let claims: crate::Claims = serde_json::from_value(claims).unwrap();
    let chain = &claims.chain;
    let message =
        crate::claims::ou_sig_message(&claims.iss, &chain.originating_user, &chain.hops[0]);
    assert_eq!(signer.take()[0].1, Sha256Digest::of(&message));
    let signature = URL_SAFE_NO_PAD.decode(&claims.ou_sig).unwrap();
    assert!(signer.key().public().verify(&message, &signature));
}

/// A key service may answer in DER or with 64 bytes, and with either `S`. The token has the lower
/// `S` each time.
#[test]
fn every_form_of_a_good_answer_gives_the_lower_s() {
    let signer = signer();
    let issuer = es256(&signer);
    let forms: [fn(Vec<u8>) -> EcdsaSignature; 4] = [
        |low| EcdsaSignature::Der(der(&low)),
        |low| EcdsaSignature::Der(der(&other_s(&low))),
        EcdsaSignature::Fixed,
        |low| EcdsaSignature::Fixed(other_s(&low)),
    ];
    for form in forms {
        signer.answer(move |low| Ok(form(low)));
        for _ in 0..8 {
            let token = root(&issuer).unwrap().token;
            let (_, _, signature, _) = parts(&token);
            assert!(signature < other_s(&signature));
            issuer.verifier().verify(&token, NOW).unwrap();
        }
    }
}

/// An answer that is no signature of the text under the pinned key gives no token: a signature of
/// another key or of another digest, one in the other form, or with a byte too many or too few.
/// What the service says when it fails is passed on.
#[test]
fn an_answer_that_does_not_verify_is_no_token() {
    let signer = signer();
    let issuer = es256(&signer);
    let other = Es256Key::generate();
    type Answer = Box<dyn Fn(Vec<u8>) -> EcdsaSignature + Send + Sync>;
    let bad: Vec<(&str, Answer)> = vec![
        (
            "of another key",
            Box::new(move |_| EcdsaSignature::Fixed(other.sign_digest(&Sha256Digest::of(b"m")))),
        ),
        (
            "a changed R",
            Box::new(|mut s| {
                s[5] ^= 1;
                EcdsaSignature::Der(der(&s))
            }),
        ),
        (
            "DER as 64 bytes",
            Box::new(|s| EcdsaSignature::Fixed(der(&s))),
        ),
        ("64 bytes as DER", Box::new(EcdsaSignature::Der)),
        (
            "63 bytes",
            Box::new(|s| EcdsaSignature::Fixed(s[..63].to_vec())),
        ),
        (
            "65 bytes",
            Box::new(|s| EcdsaSignature::Fixed([&s[..], &[0]].concat())),
        ),
        (
            "DER and a byte",
            Box::new(|s| EcdsaSignature::Der([der(&s), vec![0]].concat())),
        ),
        ("nothing", Box::new(|_| EcdsaSignature::Der(Vec::new()))),
        ("zeros", Box::new(|_| EcdsaSignature::Fixed(vec![0; 64]))),
        (
            "an S of the order",
            Box::new(|s| EcdsaSignature::Fixed([&s[..32], &P256_ORDER].concat())),
        ),
    ];
    for (name, answer) in bad {
        signer.answer(move |low| Ok(answer(low)));
        let refused = SignerErrorKind::BadSignature;
        assert_eq!(signer_error(root(&issuer)), refused, "{name}");
        assert_eq!(signer_error(approval(&issuer)), refused, "{name}");
        assert_eq!(signer_error(statement(&issuer)), refused, "{name}");
        assert_eq!(signer_error(issuer.self_test()), refused, "{name}");
    }
    // The digest signed as a message is another digest: what a service does that hashes again.
    struct HashesAgain(Es256Key);
    impl ExternalSigner for HashesAgain {
        fn backend(&self) -> &'static str {
            "again"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(self.0.public())
        }
        fn sign_digest(
            &self,
            _: SignatureClass,
            digest: &Sha256Digest,
            _: Option<Instant>,
        ) -> Result<EcdsaSignature, SignerError> {
            Ok(EcdsaSignature::Fixed(self.0.sign(digest.as_bytes())))
        }
    }
    let again = Arc::new(HashesAgain(Es256Key::generate()));
    let again = Issuer::with_external_signer(config(), again).unwrap();
    let again = again.with_audit_key(ed25519()).unwrap();
    assert_eq!(
        signer_error(again.self_test()),
        SignerErrorKind::BadSignature
    );

    for kind in [SignerErrorKind::Unavailable, SignerErrorKind::Timeout] {
        signer.answer(move |_| Err(SignerError::new("es256", kind, "away")));
        assert_eq!(signer_error(root(&issuer)), kind);
    }
}

/// A signer that has one kind of key and the method of the other is an error, and is never
/// asked for what it could sign by mistake.
#[test]
fn a_signer_is_asked_in_the_way_of_its_key_only() {
    /// Has the key it is given, and signs both ways.
    struct Both(VerifyingKey, Es256Key, HedgedSigner);
    impl ExternalSigner for Both {
        fn backend(&self) -> &'static str {
            "both"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(self.0.clone())
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            assert_eq!(self.0.algorithm(), KeyAlgorithm::EdDsa, "asked the message");
            self.2.sign(message)
        }
        fn sign_digest(
            &self,
            _: SignatureClass,
            digest: &Sha256Digest,
            _: Option<Instant>,
        ) -> Result<EcdsaSignature, SignerError> {
            assert_eq!(self.0.algorithm(), KeyAlgorithm::Es256, "asked the digest");
            Ok(EcdsaSignature::Fixed(self.1.sign_digest(digest)))
        }
        fn is_deterministic(&self) -> bool {
            false
        }
    }
    for p256 in [false, true] {
        let (ec, ed) = (Es256Key::generate(), HedgedSigner::new());
        let public = if p256 {
            ec.public()
        } else {
            ed.public_key().unwrap()
        };
        let issuer = Issuer::with_external_signer(config(), Arc::new(Both(public, ec, ed)));
        let issuer = issuer.unwrap().with_audit_key(ed25519()).unwrap();
        issuer.self_test().unwrap();
        root(&issuer).unwrap();
    }

    /// Has the key it is given, and the methods of no key.
    struct Neither(VerifyingKey);
    impl ExternalSigner for Neither {
        fn backend(&self) -> &'static str {
            "neither"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(self.0.clone())
        }
    }
    let raw = HedgedSigner::new().raw_public_key();
    for key in [
        Es256Key::generate().public(),
        VerifyingKey::from_ed25519(raw).unwrap(),
    ] {
        let issuer = Issuer::with_external_signer(config(), Arc::new(Neither(key))).unwrap();
        let issuer = issuer.with_audit_key(ed25519()).unwrap();
        assert_eq!(signer_error(root(&issuer)), SignerErrorKind::BadResponse);
    }
}

/// A signer whose public key is refused gives no issuer.
#[test]
fn a_public_key_off_the_curve_gives_no_issuer() {
    struct Off;
    impl ExternalSigner for Off {
        fn backend(&self) -> &'static str {
            "off"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            VerifyingKey::from_p256_point(&[&[4][..], &[1; 64]].concat())
        }
    }
    let refused = Issuer::with_external_signer(config(), Arc::new(Off));
    assert!(key_error(refused).contains("not a point on the curve"));
}

/// The audit log and the certificates of delegated keys are never signed with ES256. Without an
/// audit key there is nothing that signs the log, and its signer is not asked for anything.
#[test]
fn nothing_of_the_audit_log_is_signed_with_es256() {
    let signer = signer();
    let issuer = alone(&signer);
    let key = DelegatedKey::generate().unwrap();
    let certify = |issuer: &Issuer| {
        let to = NOW + Duration::hours(1);
        issuer.certify(&key, "default", "node", NOW, to, to + Duration::hours(1))
    };
    let log = issuer.detached_signer();
    assert!(key_error(log.sign("ctx", b"head")).contains("with_audit_key"));
    let within = log.within(Instant::now() + StdDuration::from_secs(60));
    assert!(key_error(within.sign("ctx", b"head")).contains("with_audit_key"));
    assert!(log.public_key().is_empty());
    assert!(!verify_detached(&log.public_key(), "ctx", b"head", ""));
    assert!(key_error(certify(&issuer)).contains("certifies no delegated"));
    assert_eq!(issuer.trusted_public_keys(), []);

    let audit = ed25519();
    let issuer = issuer.with_audit_key(same(&audit)).unwrap();
    let log = issuer.detached_signer();
    assert_eq!(log.kid(), audit.key_id());
    let signature = log.sign("ctx", b"head").unwrap();
    assert!(verify_detached(
        &log.public_key(),
        "ctx",
        b"head",
        &signature
    ));
    // The audit key does not certify in its place.
    assert!(key_error(certify(&issuer)).contains("certifies no delegated"));
    let kids = |keys: Vec<(String, String)>| keys.into_iter().map(|(k, _)| k).collect::<Vec<_>>();
    assert_eq!(kids(issuer.trusted_public_keys()), [audit.key_id()]);
    assert_eq!(kids(issuer.token_public_keys(NOW)), [issuer.key_id()]);
    assert_eq!(signer.take(), []);
}

/// An issuer with a P-256 key needs an audit key and has no delegated keys. Whatever order the
/// calls come in, it signs nothing until that is so, and says what to do.
#[test]
fn keys_that_do_not_go_together_sign_nothing_in_any_order() {
    type Step = fn(Issuer) -> Issuer;
    let audit: Step = |i| i.with_audit_key(ed25519()).unwrap();
    let delegated: Step = Issuer::with_delegated_tokens;
    let retired: Step = |mut i| {
        i.trust_previous_key(&ed25519().public_key_pem()).unwrap();
        i.trust_previous_audit_key(&ed25519().public_key_pem())
            .unwrap();
        i
    };
    let again: Step = |i| i.without_delegated_keys();
    let needs_audit = "give the issuer an Ed25519 audit key too";
    let no_authority = "certifies no delegated token key";
    for (steps, wrong) in [
        (vec![], Some(needs_audit)),
        (vec![retired], Some(needs_audit)),
        (vec![again], Some(needs_audit)),
        (vec![delegated], Some(no_authority)),
        (vec![delegated, audit], Some(no_authority)),
        (vec![audit, delegated], Some(no_authority)),
        (vec![audit, delegated, again], Some(no_authority)),
        (vec![audit], None),
        (vec![audit, again, retired], None),
        (vec![retired, audit], None),
    ] {
        let signer = signer();
        let parent = {
            // A good token of the same key, to exchange.
            let token = root(&es256(&signer)).unwrap().token;
            signer.take();
            token
        };
        let count = steps.len();
        let issuer = steps.into_iter().fold(alone(&signer), |i, step| step(i));
        let Some(why) = wrong else {
            issuer.check_keys().unwrap();
            issuer.self_test().unwrap();
            root(&issuer).unwrap();
            continue;
        };
        for refusal in [
            key_error(issuer.check_keys()),
            key_error(issuer.self_test()),
            key_error(root(&issuer)),
            key_error(approval(&issuer)),
            key_error(statement(&issuer)),
        ] {
            assert!(refusal.contains(why), "{count}: {refusal}");
        }
        if !issuer.signs_with_delegated_keys() {
            assert!(key_error(child(&issuer, &parent)).contains(why));
        }
        assert_eq!(signer.take(), [], "{count}: the signer was asked");
    }
    // Nor does a delegated key come into use, also one of a key that may have certified it.
    let mut old = ed25519().with_delegated_tokens();
    let key = Arc::new(DelegatedKey::generate().unwrap());
    let to = NOW + Duration::hours(1);
    let certificate = old
        .certify(&key, "default", "node", NOW, to, to + Duration::hours(1))
        .unwrap();
    old.use_delegated_key(key.clone(), &certificate, "default", NOW)
        .unwrap();
    let mut new = es256(&signer()).with_delegated_tokens();
    let refused = new.use_delegated_key(key, &certificate, "default", NOW);
    assert!(key_error(refused).contains(no_authority));
    // An Ed25519 issuer needs none of it.
    ed25519().check_keys().unwrap();
    ed25519().with_delegated_tokens().check_keys().unwrap();
}

/// A P-256 key is no audit key, no other version of one and no retired one, before and after the
/// other calls.
#[test]
fn a_p256_key_is_never_a_key_of_the_audit_log() {
    let p256 = Es256Key::generate().public();
    let says = |refusal: String| {
        assert!(refusal.contains(&p256.kid()), "{refusal}");
        assert!(refusal.contains("never the audit log"), "{refusal}");
    };
    // As the audit key.
    for issuer in [
        ed25519(),
        alone(&signer()),
        ed25519().with_delegated_tokens(),
    ] {
        let of_log = signer();
        let kid = of_log.key().public().kid();
        let refusal = key_error(issuer.with_audit_key(alone(&of_log)));
        assert!(refusal.contains("never the audit log"), "{refusal}");
        assert!(refusal.contains(&kid), "{refusal}");
    }
    // As another version of it.
    let mut audit = ed25519();
    audit.trust_previous_key(&p256.to_public_pem()).unwrap();
    says(key_error(ed25519().with_audit_key(audit)));
    // As a retired one: of a fresh issuer, of one with an audit key, and of one that lists it for
    // tokens already.
    let mut listed = ed25519();
    listed.trust_previous_key(&p256.to_public_pem()).unwrap();
    for mut issuer in [ed25519(), es256(&signer()), listed] {
        let before = issuer.trusted_public_keys();
        says(key_error(
            issuer.trust_previous_audit_key(&p256.to_public_pem()),
        ));
        assert_eq!(issuer.trusted_public_keys(), before);
    }
}

/// A retired P-256 key, given with either call and any number of times, verifies tokens and is in
/// no set of the audit log. The key that signs is no retired one.
#[test]
fn a_retired_p256_key_verifies_tokens_only() {
    let old = signer();
    let token = root(&es256(&old)).unwrap().token;
    let approval = approval(&es256(&old)).unwrap();
    let kid = old.key().public().kid();
    let pem = old.key().public().to_public_pem();
    assert_eq!(Issuer::previous_key_id(&pem).unwrap(), kid);
    assert_eq!(Issuer::previous_key(&pem).unwrap(), old.key().public());
    type Call = fn(&mut Issuer, &str) -> Result<(), TokenError>;
    let calls: [Call; 2] = [Issuer::trust_previous_key, Issuer::trust_previous_token_key];
    for (first, second) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        let mut issuer = ed25519();
        let own = issuer.key_id();
        assert!(issuer.verifier().verify(&token, NOW).is_err());
        calls[first](&mut issuer, &pem).unwrap();
        calls[second](&mut issuer, &pem).unwrap();
        for issuer in [&issuer, &issuer.without_delegated_keys()] {
            for verifier in [
                issuer.verifier(),
                of_jwks(issuer, false),
                of_jwks(issuer, true),
            ] {
                verifier.verify(&token, NOW).unwrap();
                verifier.verify_approval(&approval, NOW).unwrap();
            }
            let kids =
                |keys: Vec<(String, String)>| keys.into_iter().map(|(k, _)| k).collect::<Vec<_>>();
            assert_eq!(
                kids(issuer.token_public_keys(NOW)),
                [own.clone(), kid.clone()]
            );
            assert_eq!(kids(issuer.trusted_public_keys()), [&*own]);
            assert_eq!(issuer.previous_public_keys(), [[0; 32]; 0]);
            let all: Vec<_> = issuer
                .issuer_public_keys()
                .iter()
                .map(|k| k.kid())
                .collect();
            assert_eq!(all, [own.clone(), kid.clone()]);
        }
        // It certified no delegated key, and is none.
        assert!(issuer.withdraw_delegated_key(&kid).is_err());
    }
    // With the calls that end the trust in tokens signed directly, as an Ed25519 key.
    let mut issuer = ed25519().with_delegated_tokens();
    issuer.trust_previous_key(&pem).unwrap();
    let end = NOW + Duration::minutes(5);
    issuer.trust_directly_until(&kid, end).unwrap();
    issuer.verifier().verify(&token, NOW).unwrap();
    assert!(issuer.verifier().verify(&token, end).is_err());
    assert_eq!(issuer.token_public_keys(end), []);

    let mut own = es256(&old);
    own.trust_previous_key(&pem).unwrap();
    assert_eq!(own.issuer_public_keys().len(), 1);
    assert!(key_error(own.trust_previous_token_key(&pem)).contains("the issuer key"));
}

/// A private P-256 key is not read as a retired one: it has no business in a file.
#[test]
fn a_p256_private_key_is_not_read() {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pem = crate::keys::pem_encode(pkcs8.as_ref(), "PRIVATE KEY");
    key_error(Issuer::previous_key(&pem));
    key_error(ed25519().trust_previous_key(&pem));
    key_error(ed25519().trust_previous_token_key(&pem));
    key_error(ed25519().trust_previous_audit_key(&pem));
    key_error(Issuer::from_pem(config(), &pem));
}

/// The issuer key changes from one algorithm to the other and back. Tokens of before verify and
/// are exchanged: the token has the new key's algorithm outside and the old one's in `ou_sig`.
#[test]
fn a_change_of_algorithm_keeps_the_tokens_of_before() {
    let p256 = signer();
    let file = ed25519();
    for to_es256 in [true, false] {
        let (old, mut new) = if to_es256 {
            (same(&file), es256(&p256))
        } else {
            (es256(&p256), same(&file))
        };
        new.trust_previous_key(&old.public_key_pem()).unwrap();
        let alg = |es256| if es256 { "ES256" } else { "EdDSA" };
        let before = root(&old).unwrap().token;
        assert_eq!(parts(&before).0["alg"], alg(!to_es256));
        let mixed = child(&new, &before).unwrap().token;
        let (header, claims, _, _) = parts(&mixed);
        assert_eq!(header["alg"], alg(to_es256));
        assert_eq!(header["kid"], new.key_id());
        assert_eq!(claims["ou_kid"], old.key_id());
        let after = root(&new).unwrap().token;
        // Without a `kid`, each key of the algorithm is tried.
        let nameless = new.resign_with_header(&after, |header| {
            header.remove("kid");
        });
        for verifier in [new.verifier(), of_jwks(&new, false), of_jwks(&new, true)] {
            for token in [&before, &mixed, &after, &nameless] {
                verifier.verify(token, NOW).unwrap();
            }
        }
        // The header does not choose: each algorithm with the other key's name, and the reverse.
        for (alg, kid) in [
            (alg(!to_es256), new.key_id()),
            (alg(to_es256), old.key_id()),
            (alg(!to_es256), old.key_id()),
            ("ES384", new.key_id()),
            ("none", new.key_id()),
            ("HS256", new.key_id()),
        ] {
            let wrong = new.resign_with_header(&after, |header| {
                header.insert("alg".into(), alg.into());
                header.insert("kid".into(), kid.clone().into());
            });
            assert!(new.verifier().verify(&wrong, NOW).is_err(), "{alg} {kid}");
        }
        // Without the old key neither its tokens nor their children verify.
        let fresh = if to_es256 { es256(&p256) } else { same(&file) };
        assert!(fresh.verifier().verify(&before, NOW).is_err());
        assert!(fresh.verifier().verify(&mixed, NOW).is_err());
        fresh.verifier().verify(&after, NOW).unwrap();
    }
}

/// The delegated keys that an Ed25519 key certified before the change stay trusted until their
/// time, beside a P-256 issuer key, and none comes into use.
#[test]
fn delegated_keys_of_before_are_trusted_beside_a_p256_key() {
    let mut old = ed25519().with_delegated_tokens();
    let key = Arc::new(DelegatedKey::generate().unwrap());
    let (to, until) = (NOW + Duration::hours(1), NOW + Duration::hours(2));
    let certificate = old
        .certify(&key, "default", "node", NOW, to, until)
        .unwrap();
    old.use_delegated_key(key.clone(), &certificate, "default", NOW)
        .unwrap();
    let before = root(&old).unwrap().token;

    let mut new = es256(&signer());
    new.trust_previous_key(&old.public_key_pem()).unwrap();
    let earlier = new.previous_public_keys();
    new.trust_delegated_key(&certificate, "default", &earlier)
        .unwrap();
    assert_eq!(new.token_public_keys(NOW).len(), 3);
    new.verifier().verify(&before, NOW).unwrap();
    let mixed = child(&new, &before).unwrap().token;
    assert_eq!(parts(&mixed).0["alg"], "ES256");
    new.verifier().verify(&mixed, NOW).unwrap();
    assert_eq!(new.token_public_keys(until).len(), 2);
    assert!(new
        .use_delegated_key(key, &certificate, "default", NOW)
        .is_err());
}

/// A token signed with an audit key is refused, whichever way that key became one: it names a key
/// no token is checked with.
#[test]
fn a_token_of_an_audit_key_is_refused() {
    let (audit, version, retired) = (ed25519(), ed25519(), ed25519());
    let mut with = same(&audit);
    with.trust_previous_key(&version.public_key_pem()).unwrap();
    let mut issuer = alone(&signer()).with_audit_key(with).unwrap();
    issuer
        .trust_previous_audit_key(&retired.public_key_pem())
        .unwrap();
    assert_eq!(issuer.trusted_public_keys().len(), 3);
    for key in [&audit, &version, &retired] {
        for token in [root(key).unwrap().token, approval(key).unwrap()] {
            let nameless = key.resign_with_header(&token, |header| {
                header.remove("kid");
            });
            for token in [token, nameless] {
                assert!(issuer.verifier().verify(&token, NOW).is_err());
                assert!(issuer.verifier().verify_approval(&token, NOW).is_err());
            }
        }
    }
}

/// The self-test asks for two signatures of the issuer key, which both verify and differ, and then
/// for two of the audit key.
#[test]
fn the_self_test_takes_two_signatures_that_differ() {
    let signer = signer();
    let issuer = es256(&signer);
    let given = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = given.clone();
    signer.answer(move |low| {
        seen.lock().unwrap().push(low.clone());
        Ok(EcdsaSignature::Fixed(low))
    });
    issuer.self_test().unwrap();
    let message = Issuer::self_test_message(&issuer.key_id());
    let asked = (SignatureClass::Token, Sha256Digest::of(&message), None);
    assert_eq!(signer.take(), [asked, asked]);
    let given = given.lock().unwrap();
    assert_ne!(given[0], given[1]);
}

/// No secret is made from signatures that differ, whatever the signer says of itself: it has to
/// come from elsewhere. The signer is not asked.
#[test]
fn no_secret_is_made_from_es256_signatures() {
    let signer = signer();
    assert!(signer.is_deterministic(), "the default of the trait");
    let issuer = es256(&signer);
    assert!(!issuer.signs_deterministically());
    assert!(key_error(issuer.secret_material()).contains("does not sign deterministically"));
    assert_eq!(signer.take(), []);
    assert_eq!(issuer.try_private_key_pem(), None);
}

/// A deadline goes to the signer as it does to one of an Ed25519 key, and a signer is not asked
/// past it.
#[test]
fn a_deadline_holds_for_a_digest_too() {
    let signer = signer();
    let key = IssuerKey::external(signer.clone()).unwrap();
    let sign = |deadline| key.sign_raw_as(SignatureClass::Token, b"m", deadline);
    let later = Instant::now() + StdDuration::from_secs(60);
    sign(Some(later)).unwrap();
    let asked = (SignatureClass::Token, Sha256Digest::of(b"m"), Some(later));
    assert_eq!(signer.take(), [asked]);
    assert_eq!(
        signer_error(sign(Some(Instant::now()))),
        SignerErrorKind::Timeout
    );
    assert_eq!(signer.take(), []);
}

/// `Debug` shows the public key as its kind and `kid`.
#[test]
fn debug_shows_the_kind_of_a_p256_key() {
    let signer = signer();
    let shown = format!("{:?}", es256(&signer));
    assert!(shown.contains("Es256"), "{shown}");
    assert!(shown.contains(&signer.key().public().kid()), "{shown}");
}

/// A signer that has a P-256 key and signs messages only is not given the digest as a message:
/// the default of `sign_digest` answers without asking it.
#[test]
fn a_digest_is_never_handed_to_sign() {
    struct MessagesOnly(Es256Key);
    impl ExternalSigner for MessagesOnly {
        fn backend(&self) -> &'static str {
            "messages"
        }
        fn public_key(&self) -> Result<VerifyingKey, TokenError> {
            Ok(self.0.public())
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
            panic!("asked to sign a message");
        }
    }
    let signer = Arc::new(MessagesOnly(Es256Key::generate()));
    let issuer = Issuer::with_external_signer(config(), signer).unwrap();
    let issuer = issuer.with_audit_key(ed25519()).unwrap();
    assert_eq!(signer_error(root(&issuer)), SignerErrorKind::BadResponse);
}
