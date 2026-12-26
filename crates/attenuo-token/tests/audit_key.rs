//! An audit key beside the issuer key (ADR-0041 section 1), the keys that are for the audit log
//! only or for tokens only, and the end of the trust in tokens that a key signed directly.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{
    verify_detached, ApprovalGrant, DelegatedKey, ExternalSigner, Issuer, IssuerConfig,
    KeyCertificate, SignatureClass, SignerError, SignerErrorKind, TokenError, Verifier, TOKEN_TYPE,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const TENANT: &str = "default";
const NOW: OffsetDateTime = datetime!(2026-12-31 12:00 UTC);
/// Until when a delegated key signs, and until when it verifies.
const TO: OffsetDateTime = datetime!(2026-12-31 13:00 UTC);
const LISTED: OffsetDateTime = datetime!(2026-12-31 13:10 UTC);
/// The end of direct tokens. A token made at `NOW` says that it lives longer.
const END: OffsetDateTime = datetime!(2026-12-31 12:05 UTC);
const TICK: Duration = Duration::nanoseconds(1);

const CONTEXT: &str = "attenuo-checkpoint-v1";

fn config() -> IssuerConfig {
    IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    }
}

/// A key service that holds one key and notes what it is asked to sign.
struct Service {
    pair: Ed25519KeyPair,
    /// The public key it names, its own unless a test says otherwise.
    public: [u8; 32],
    asked: Mutex<Vec<(SignatureClass, Vec<u8>)>>,
    wrong: AtomicBool,
    /// Gives no signature, for this reason.
    fails: Mutex<Option<SignerErrorKind>>,
    backend: &'static str,
    deterministic: bool,
}

impl Service {
    fn new() -> Arc<Self> {
        let mut seed = [0; 32];
        SystemRandom::new().fill(&mut seed).unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let public = pair.public_key().as_ref().try_into().unwrap();
        Arc::new(Self::naming(pair, public))
    }

    /// Another kind of service, whose signatures are said to differ each time.
    fn of_another_kind() -> Arc<Self> {
        let service = Arc::into_inner(Self::new()).unwrap();
        Arc::new(Self {
            backend: "other",
            deterministic: false,
            ..service
        })
    }

    fn naming(pair: Ed25519KeyPair, public: [u8; 32]) -> Self {
        Self {
            pair,
            public,
            asked: Mutex::default(),
            wrong: AtomicBool::new(false),
            fails: Mutex::default(),
            backend: "service",
            deterministic: true,
        }
    }

    /// An issuer that signs with this key.
    fn issuer(self: &Arc<Self>) -> Issuer {
        Issuer::with_external_signer(config(), self.clone()).unwrap()
    }

    fn kid(&self) -> String {
        Issuer::public_key_id(self.public)
    }

    fn take(&self) -> Vec<(SignatureClass, Vec<u8>)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    /// `token` with another header, signed with this key.
    fn resign(&self, token: &str, header: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(header.to_string());
        let message = format!("{header}.{}", token.split('.').nth(1).unwrap());
        let signature = self.pair.sign(message.as_bytes());
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// `token` signed again without a `kid`.
    fn anonymous(&self, token: &str) -> String {
        self.resign(token, &json!({"alg": "EdDSA", "typ": TOKEN_TYPE}))
    }
}

impl ExternalSigner for Service {
    fn backend(&self) -> &'static str {
        self.backend
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(self.public)
    }

    fn is_deterministic(&self) -> bool {
        self.deterministic
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
        unreachable!("the issuer states the class")
    }

    fn sign_class(
        &self,
        class: SignatureClass,
        message: &[u8],
        _: Option<Instant>,
    ) -> Result<Vec<u8>, SignerError> {
        self.asked.lock().unwrap().push((class, message.to_vec()));
        if let Some(kind) = *self.fails.lock().unwrap() {
            return Err(SignerError::new(self.backend, kind, "no signature"));
        }
        let mut signature = self.pair.sign(message).as_ref().to_vec();
        if self.wrong.load(Ordering::SeqCst) {
            signature[0] ^= 1;
        }
        Ok(signature)
    }
}

/// The issuer key, the audit key, another version of that, and a key for the audit log only.
struct Services {
    issuer: Arc<Service>,
    audit: Arc<Service>,
    version: Arc<Service>,
    only: Arc<Service>,
}

impl Services {
    fn new() -> Self {
        Self {
            issuer: Service::new(),
            audit: Service::new(),
            version: Service::new(),
            only: Service::new(),
        }
    }

    /// The issuer that the audit key comes in.
    fn audit(&self) -> Issuer {
        let mut audit = self.audit.issuer();
        audit
            .trust_previous_public_key(self.version.public)
            .unwrap();
        audit
    }

    fn joined(&self) -> Issuer {
        let mut issuer = self.issuer.issuer().with_audit_key(self.audit()).unwrap();
        issuer
            .trust_previous_audit_public_key(self.only.public)
            .unwrap();
        issuer
    }

    /// The keys that are for the audit log only.
    fn for_the_log(&self) -> [&Arc<Service>; 3] {
        [&self.audit, &self.version, &self.only]
    }
}

fn root(issuer: &Issuer) -> Result<String, TokenError> {
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.test".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let agent = AgentId::new("planner");
    let issued = issuer.issue_root(user, agent, caps("read_*"), None, NOW)?;
    Ok(issued.token)
}

fn child(issuer: &Issuer, parent: &str, now: OffsetDateTime) -> Result<String, TokenError> {
    let agent = AgentId::new("coder");
    let issued = issuer.exchange(parent, agent, caps("read_file"), None, now)?;
    Ok(issued.token)
}

fn caps(tool: &str) -> CapabilitySet {
    CapabilitySet::from_iter([Capability::new("github", tool)])
}

fn approval(issuer: &Issuer) -> String {
    let grant = ApprovalGrant {
        approval_id: "a1",
        approver: "user:alice",
        by: "user",
        chain_id: "L0",
        lease: "L1",
        call_hash: "ch1",
        granted_at: NOW,
        expires_at: NOW + Duration::minutes(10),
        jkt: None,
        x5t_s256: None,
    };
    issuer.issue_approval(&grant).unwrap()
}

/// A delegated key that `authority` certified.
fn certified(authority: &Issuer) -> (Arc<DelegatedKey>, KeyCertificate) {
    let key = Arc::new(DelegatedKey::generate().unwrap());
    let certificate = authority
        .certify(&key, TENANT, "node", NOW, TO, LISTED)
        .unwrap();
    (key, certificate)
}

/// `issuer`, changed to sign with a delegated key.
fn delegated(issuer: Issuer) -> (Issuer, Arc<DelegatedKey>) {
    let mut issuer = issuer.with_delegated_tokens();
    let (key, certificate) = certified(&issuer);
    issuer
        .use_delegated_key(key.clone(), &certificate, TENANT, NOW)
        .unwrap();
    (issuer, key)
}

fn kids(keys: &[(String, String)]) -> Vec<String> {
    keys.iter().map(|(kid, _)| kid.clone()).collect()
}

fn audit_kids(issuer: &Issuer) -> Vec<String> {
    kids(&issuer.trusted_public_keys())
}

fn token_kids(issuer: &Issuer, now: OffsetDateTime) -> Vec<String> {
    kids(&issuer.token_public_keys(now))
}

#[track_caller]
fn assert_refused<T>(result: Result<T, TokenError>, words: &[&str]) {
    match result {
        Err(TokenError::Key(e)) => {
            for word in words {
                assert!(e.contains(word), "`{word}` is not in: {e}");
            }
        }
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("accepted, not refused with {words:?}"),
    }
}

#[track_caller]
fn assert_unknown<T>(result: Result<T, TokenError>, kid: &str) {
    match result {
        Err(TokenError::UnknownKeyId(unknown)) => assert_eq!(unknown, kid),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("a signature of {kid} was accepted"),
    }
}

/// The audit log is signed with the audit key and a certificate with the issuer key, and
/// neither key service is asked for what is the other's.
#[test]
fn the_audit_key_signs_the_log_and_the_issuer_key_certifies() {
    let services = Services::new();
    let secret = services.issuer.issuer().secret_material().unwrap();
    services.issuer.take();
    let issuer = services.joined();
    assert!(services.audit.take().is_empty() && services.issuer.take().is_empty());

    let signer = issuer.detached_signer();
    assert_eq!(signer.kid(), services.audit.kid());
    assert_eq!(signer.public_key(), services.audit.public);
    assert_eq!(signer.backend(), Some("service"));
    let signature = signer.sign(CONTEXT, b"head").unwrap();
    assert!(verify_detached(
        &services.audit.public,
        CONTEXT,
        b"head",
        &signature
    ));
    assert!(!verify_detached(
        &services.issuer.public,
        CONTEXT,
        b"head",
        &signature
    ));
    let classes = |s: &Service| s.take().iter().map(|(c, _)| *c).collect::<Vec<_>>();
    assert_eq!(classes(&services.audit), [SignatureClass::Audit]);
    assert!(services.issuer.take().is_empty());

    let (_, certificate) = certified(&issuer);
    assert_eq!(certificate.certified_by, services.issuer.kid());
    certificate.verify(&services.issuer.public).unwrap();
    assert!(certificate.verify(&services.audit.public).is_err());
    assert_eq!(classes(&services.issuer), [SignatureClass::Audit]);

    // The issuer key signs the tokens, and what is said of the issuer key stays about it.
    let token = root(&issuer).unwrap();
    issuer.verifier().verify(&token, NOW).unwrap();
    assert_eq!(issuer.key_id(), services.issuer.kid());
    assert_eq!(issuer.token_key_id(), Some(services.issuer.kid()));
    assert_eq!(token_kids(&issuer, NOW), [services.issuer.kid()]);
    assert_eq!(issuer.secret_material().unwrap(), secret);
    assert!(services.audit.take().is_empty(), "the audit key was asked");
}

/// With both keys in files, the tokens and what they carry are signed with the issuer key and the
/// log with the audit key.
#[test]
fn each_key_in_a_file_signs_what_is_its_own() {
    let (own, audit) = (Issuer::generate(config()), Issuer::generate(config()));
    let secret = own.secret_material().unwrap();
    let (own_pem, audit_pem) = (own.public_key_pem(), audit.public_key_pem());
    let audit_kid = audit.key_id();
    let raw = |issuer: &Issuer| <[u8; 32]>::try_from(issuer.detached_signer().public_key());
    let (own_raw, audit_raw) = (raw(&own).unwrap(), raw(&audit).unwrap());
    let issuer = own.with_audit_key(audit).unwrap();

    // Only the public half of each key, as another server would have it.
    let trusting = |pem: &str| Verifier::from_public_pem("https://attenuo.test", "attenuo", 4, pem);
    let own = trusting(&own_pem).unwrap();
    let token = root(&issuer).unwrap();
    let child = child(&issuer, &token, NOW).unwrap();
    for token in [&token, &child] {
        own.verify(token, NOW).unwrap();
        assert!(trusting(&audit_pem).unwrap().verify(token, NOW).is_err());
    }
    own.verify_approval(&approval(&issuer), NOW).unwrap();
    let (_, certificate) = certified(&issuer);
    certificate.verify(&own_raw).unwrap();
    assert_eq!(issuer.secret_material().unwrap(), secret);

    let signer = issuer.detached_signer();
    assert_eq!(signer.kid(), audit_kid);
    let signature = signer.sign(CONTEXT, b"head").unwrap();
    assert!(verify_detached(&audit_raw, CONTEXT, b"head", &signature));
    assert!(!verify_detached(&own_raw, CONTEXT, b"head", &signature));
}

/// The audit part brings its keys and nothing else: the configuration, and what an issuer says of
/// its key, stay those of the issuer key.
#[test]
fn an_audit_key_brings_nothing_but_its_keys() {
    let (service, audit) = (Service::new(), Service::of_another_kind());
    let elsewhere = IssuerConfig {
        issuer: "https://audit.test".into(),
        audience: "audit".into(),
        max_depth: 1,
        default_ttl: Duration::minutes(1),
    };
    let audit_part = Issuer::with_external_signer(elsewhere, audit.clone()).unwrap();
    assert_eq!(audit_part.signer_backend(), Some("other"));
    assert!(!audit_part.signs_deterministically());

    let plain = service.issuer();
    let issuer = service.issuer().with_audit_key(audit_part).unwrap();
    assert_eq!(issuer.config(), &config());
    let token = root(&issuer).unwrap();
    let verified = plain.verifier().verify(&token, NOW).unwrap();
    assert_eq!(
        verified.chain.hops[0].expires_at,
        NOW + config().default_ttl
    );
    child(&issuer, &token, NOW).unwrap();

    assert_eq!(issuer.signer_backend(), Some("service"));
    assert_eq!(issuer.detached_signer().backend(), Some("other"));
    assert!(issuer.signs_deterministically());
    assert_eq!(issuer.public_key_pem(), plain.public_key_pem());
    assert_ne!(issuer.trusted_public_keys()[0].1, issuer.public_key_pem());
    let secret = plain.secret_material().unwrap();
    assert_eq!(issuer.secret_material().unwrap(), secret);
    issuer.self_test().unwrap();
    // The other way round it is the issuer key that can give no secret.
    let issuer = audit.issuer().with_audit_key(service.issuer()).unwrap();
    assert!(!issuer.signs_deterministically());
    assert!(issuer.secret_material().is_err());
    assert_eq!(issuer.signer_backend(), Some("other"));
}

/// The audit set, its order, and that a key is in it once however often it was named.
#[test]
fn the_issuer_key_leaves_the_audit_set() {
    let s = Services::new();
    let retired = Service::new();
    let [issuer_kid, audit, version, only] =
        [&s.issuer, &s.audit, &s.version, &s.only].map(|k| k.kid());

    // Without an audit key the keys for the log only come last, the issuer key once.
    let mut issuer = s.issuer.issuer();
    for key in [&s.only, &s.issuer, &s.audit] {
        issuer.trust_previous_audit_public_key(key.public).unwrap();
    }
    issuer.trust_previous_public_key(retired.public).unwrap();
    assert_eq!(
        audit_kids(&issuer),
        [&issuer_kid, &retired.kid(), &only, &audit].map(String::clone)
    );
    assert_eq!(
        token_kids(&issuer, NOW),
        [issuer_kid.clone(), retired.kid()]
    );
    assert_eq!(issuer.previous_public_keys(), [retired.public]);
    assert_eq!(issuer.detached_signer().kid(), issuer_kid);

    // The audit key was listed ahead. The issuer key signed the log before, and is listed.
    let issuer = issuer.with_audit_key(s.audit()).unwrap();
    assert_eq!(
        audit_kids(&issuer),
        [&audit, &version, &retired.kid(), &only, &issuer_kid].map(String::clone)
    );
    assert_eq!(
        token_kids(&issuer, NOW),
        [issuer_kid.clone(), retired.kid()]
    );
    assert_eq!(issuer.previous_public_keys(), [retired.public]);

    // Not listed, it vouches for no log.
    let mut issuer = s.issuer.issuer().with_audit_key(s.audit()).unwrap();
    assert_eq!(audit_kids(&issuer), [audit.clone(), version.clone()]);
    // The order of the calls does not matter.
    for key in [&s.audit, &s.version, &s.only, &s.issuer] {
        issuer.trust_previous_audit_public_key(key.public).unwrap();
    }
    assert_eq!(audit_kids(&issuer), [audit, version, only, issuer_kid]);
    // A PEM does as well, and gives the same key.
    let pem = issuer.trusted_public_keys()[2].1.clone();
    let mut other = Issuer::generate(config());
    other.trust_previous_audit_key(&pem).unwrap();
    assert_eq!(audit_kids(&other), [other.key_id(), s.only.kid()]);
    assert_refused(other.trust_previous_audit_key("no PEM"), &[]);
}

/// The issuer key listed for the audit log is an issuer key all the same.
#[test]
fn an_issuer_key_listed_for_the_log_still_signs_and_certifies() {
    let s = Services::new();
    let mut issuer = s.joined();
    issuer
        .trust_previous_audit_public_key(s.issuer.public)
        .unwrap();
    issuer.trust_previous_public_key(s.issuer.public).unwrap();
    let token = root(&issuer).unwrap();
    issuer.verifier().verify(&token, NOW).unwrap();
    let (issuer, key) = delegated(issuer);
    assert_eq!(token_kids(&issuer, NOW), [key.kid()]);
    assert!(audit_kids(&issuer).contains(&s.issuer.kid()));
}

/// Tokens and approvals that a key for the audit log signed are refused, whatever way the
/// issuer signs its own.
#[test]
fn a_token_of_a_key_for_the_log_is_refused() {
    let services = Services::new();
    let direct = services.joined();
    let (delegated, _) = delegated(services.joined());
    // Listed ahead, before it is the audit key.
    let mut ahead = services.issuer.issuer();
    for key in services.for_the_log() {
        ahead.trust_previous_audit_public_key(key.public).unwrap();
    }
    let good = root(&direct).unwrap();
    for key in services.for_the_log() {
        let kid = key.kid();
        let own = key.issuer();
        let (token, approval) = (root(&own).unwrap(), approval(&own));
        let anonymous = key.anonymous(&token);
        own.verifier().verify(&token, NOW).unwrap();
        own.verifier().verify(&anonymous, NOW).unwrap();
        own.verifier().verify_approval(&approval, NOW).unwrap();
        // Signed by the issuer key over the originating-user signature of this one.
        let header = json!({"alg": "EdDSA", "typ": TOKEN_TYPE, "kid": services.issuer.kid()});
        let borrowed = services.issuer.resign(&token, &header);
        for issuer in [&direct, &delegated, &ahead] {
            let verifier = issuer.verifier();
            assert!(!verifier.key_ids().contains(&kid));
            assert!(!token_kids(issuer, NOW).contains(&kid));
            assert_unknown(verifier.verify(&token, NOW), &kid);
            assert_unknown(verifier.verify_approval(&approval, NOW), &kid);
            assert_unknown(child(issuer, &token, NOW), &kid);
            assert!(matches!(
                verifier.verify(&anonymous, NOW),
                Err(TokenError::InvalidSignature)
            ));
        }
        for issuer in [&direct, &ahead] {
            issuer.verifier().verify(&good, NOW).unwrap();
            assert!(issuer.verifier().verify(&borrowed, NOW).is_err());
        }
    }
}

/// A key for the audit log certifies nothing, also when a caller names it as an earlier
/// authority.
#[test]
fn a_certificate_by_a_key_for_the_log_is_refused() {
    let services = Services::new();
    let retired = Service::new();
    let mut issuer = services.joined();
    issuer.trust_previous_public_key(retired.public).unwrap();
    let mut issuer = issuer.with_delegated_tokens();
    for by in services.for_the_log() {
        let (key, certificate) = certified(&by.issuer());
        certificate.verify(&by.public).unwrap();
        assert_refused(
            issuer.trust_delegated_key(&certificate, TENANT, &[]),
            &["not trusted"],
        );
        for named in [vec![by.public], vec![retired.public, by.public]] {
            let why = ["for the audit log only"];
            assert_refused(
                issuer.trust_delegated_key(&certificate, TENANT, &named),
                &why,
            );
            assert_refused(
                issuer.keep_delegated_key(key.clone(), &certificate, TENANT, &named, NOW),
                &why,
            );
        }
        assert_refused(
            issuer.use_delegated_key(key, &certificate, TENANT, NOW),
            &["not trusted"],
        );
    }
    assert_eq!(token_kids(&issuer, NOW), [retired.kid()]);
    // A retired key may have.
    let (key, certificate) = certified(&retired.issuer());
    let named = issuer.previous_public_keys();
    issuer
        .keep_delegated_key(key.clone(), &certificate, TENANT, &named, NOW)
        .unwrap();
    assert_eq!(issuer.token_key_id(), Some(key.kid()));
}

/// No key is both a delegated one and one for the audit log, whichever comes first, also after
/// it was withdrawn.
#[test]
fn a_certificate_for_a_key_of_the_log_is_refused() {
    let services = Services::new();
    // Three ways to give a key to the audit log.
    let audit_key = |mut issuer: Issuer, key: [u8; 32]| {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let named = Arc::new(Service::naming(pair, key));
        issuer = issuer.with_audit_key(named.issuer())?;
        Ok(issuer)
    };
    let version = |issuer: Issuer, key: [u8; 32]| {
        let mut audit = services.audit.issuer();
        audit.trust_previous_public_key(key)?;
        issuer.with_audit_key(audit)
    };
    let only = |mut issuer: Issuer, key: [u8; 32]| {
        issuer.trust_previous_audit_public_key(key)?;
        Ok(issuer)
    };
    type Give<'a> = &'a dyn Fn(Issuer, [u8; 32]) -> Result<Issuer, TokenError>;
    let ways: [Give<'_>; 3] = [&audit_key, &version, &only];
    for give in ways {
        let fresh = || services.issuer.issuer().with_delegated_tokens();
        let (key, certificate) = certified(&fresh());
        // The audit log first.
        let mut issuer = give(fresh(), key.public_key()).unwrap();
        let why = ["one for the audit log only", "no delegated key"];
        assert_refused(issuer.trust_delegated_key(&certificate, TENANT, &[]), &why);
        assert_refused(
            issuer.use_delegated_key(key.clone(), &certificate, TENANT, NOW),
            &why,
        );
        assert_refused(
            issuer.withdraw_delegated_key(&key.kid()),
            &["one for the audit log only", "not a delegated one"],
        );
        assert!(token_kids(&issuer, NOW).is_empty());
        assert!(audit_kids(&issuer).contains(&key.kid()));

        // The delegated key first, in force or withdrawn.
        for withdrawn in [false, true] {
            let mut issuer = fresh();
            issuer
                .use_delegated_key(key.clone(), &certificate, TENANT, NOW)
                .unwrap();
            if withdrawn {
                issuer.withdraw_delegated_key(&key.kid()).unwrap();
            }
            assert_refused(
                give(issuer, key.public_key()),
                &["a delegated token key", &key.kid()],
            );
        }
    }
}

/// A key that is given two jobs is refused by the call that comes second, with its `kid` in the
/// error.
#[test]
fn a_key_has_one_job() {
    let s = Services::new();
    let retired = Service::new();
    let with_retired = || {
        let mut issuer = s.issuer.issuer();
        issuer.trust_previous_public_key(retired.public).unwrap();
        issuer
    };
    let with_version = |version: &Service| {
        let mut audit = s.audit.issuer();
        audit.trust_previous_public_key(version.public).unwrap();
        audit
    };
    // The audit key, or another version of it, is a key of the issuer.
    for audit in [s.issuer.issuer(), with_version(&s.issuer)] {
        assert_refused(
            with_retired().with_audit_key(audit),
            &[
                "the audit key is refused",
                &s.issuer.kid(),
                "is the issuer key",
            ],
        );
    }
    for audit in [retired.issuer(), with_version(&retired)] {
        assert_refused(
            with_retired().with_audit_key(audit),
            &[&retired.kid(), "a retired issuer key"],
        );
    }

    // The other way round, and between the retired keys. A refused call changes nothing.
    let mut issuer = s.joined();
    issuer.trust_previous_public_key(retired.public).unwrap();
    let before = (audit_kids(&issuer), token_kids(&issuer, NOW));
    for key in s.for_the_log() {
        assert_refused(
            issuer.trust_previous_public_key(key.public),
            &[&key.kid(), "for the audit log only"],
        );
    }
    assert_refused(
        issuer.trust_previous_audit_public_key(retired.public),
        &[&retired.kid(), "a retired issuer key"],
    );
    assert_refused(
        issuer.trust_previous_audit_public_key(s.only.public),
        &[&s.only.kid(), "already"],
    );
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_refused(
        issuer.trust_previous_audit_public_key(identity),
        &["small order"],
    );
    assert_eq!((audit_kids(&issuer), token_kids(&issuer, NOW)), before);

    // The keys of the log are not delegated ones to be withdrawn.
    for key in s.for_the_log() {
        assert_refused(
            issuer.withdraw_delegated_key(&key.kid()),
            &["one for the audit log only", "not a delegated one"],
        );
    }
}

/// There is one audit key, and it is a key and its versions, nothing more.
#[test]
fn an_audit_key_is_given_once_and_plain() {
    let s = Services::new();
    let another = Service::new();
    assert_refused(
        s.joined().with_audit_key(another.issuer()),
        &["one already", &s.audit.kid()],
    );
    // The same one again is no exception.
    assert_refused(s.joined().with_audit_key(s.audit()), &["one already"]);

    let nested = another.issuer().with_audit_key(s.audit()).unwrap();
    let mut listing = another.issuer();
    listing
        .trust_previous_audit_public_key(s.only.public)
        .unwrap();
    for audit in [nested, listing] {
        assert_refused(
            s.issuer.issuer().with_audit_key(audit),
            &["audit-only keys of its own"],
        );
    }
    let mut listing = another.issuer();
    listing
        .trust_previous_token_public_key(s.only.public)
        .unwrap();
    assert_refused(
        s.issuer.issuer().with_audit_key(listing),
        &["comes with keys for tokens only"],
    );

    let mut trusting = another.issuer();
    let (key, certificate) = certified(&trusting);
    trusting
        .trust_delegated_key(&certificate, TENANT, &[])
        .unwrap();
    let mut withdrawing = another.issuer();
    withdrawing.withdraw_delegated_key(&key.kid()).unwrap();
    for audit in [
        another.issuer().with_delegated_tokens(),
        trusting,
        withdrawing,
    ] {
        assert_refused(
            s.issuer.issuer().with_audit_key(audit),
            &["comes with delegated token keys"],
        );
    }
}

/// The issuer that takes over from another one signs the log with the same key and verifies it
/// with the same ones.
#[test]
fn a_fresh_issuer_keeps_the_keys_of_the_log() {
    let services = Services::new();
    let (issuer, _) = delegated(services.joined());
    for s in [&services.issuer, &services.audit] {
        s.take();
    }
    let mut fresh = issuer.without_delegated_keys();
    assert_eq!(fresh.detached_signer().kid(), services.audit.kid());
    assert_eq!(fresh.trusted_public_keys(), issuer.trusted_public_keys());
    assert_eq!(format!("{fresh:?}"), format!("{issuer:?}"));
    for key in services.for_the_log() {
        assert_refused(
            fresh.trust_previous_public_key(key.public),
            &["for the audit log only"],
        );
    }
    for s in [&services.issuer, &services.audit] {
        assert!(s.take().is_empty(), "a key service was asked");
    }
}

/// `Debug` shows the audit key's public half, and nothing new without one.
#[test]
fn debug_shows_the_public_audit_key() {
    let services = Services::new();
    let shown = format!("{:?}", services.joined());
    let public = |s: &Service| format!("PublicKey({})", URL_SAFE_NO_PAD.encode(s.public));
    assert!(shown.contains(&format!("public_key: {}", public(&services.issuer))));
    assert!(shown.contains(&format!("audit_key: {}", public(&services.audit))));
    let mut plain = services.issuer.issuer();
    let before = format!("{plain:?}");
    assert!(!before.contains("audit_key"));
    plain
        .trust_previous_audit_public_key(services.only.public)
        .unwrap();
    assert_eq!(format!("{plain:?}"), before);

    // A key in a file has a private half here. No output has it.
    let audit = Issuer::generate(config());
    let pem = audit.private_key_pem();
    let secret = pem.lines().nth(1).unwrap().to_owned();
    let issuer = services.issuer.issuer().with_audit_key(audit).unwrap();
    assert!(!format!("{issuer:?} {:?}", issuer.detached_signer()).contains(&secret));
    assert_eq!(issuer.try_private_key_pem(), None);
}

/// Each key is tested with two signatures of its own over a message that names it, the audit key
/// in the audit class. One that fails is told from the other.
#[test]
fn the_self_test_signs_with_each_key_its_own() {
    let services = Services::new();
    let issuer = services.joined();
    issuer.self_test().unwrap();
    for (service, class) in [
        (&services.issuer, SignatureClass::Token),
        (&services.audit, SignatureClass::Audit),
    ] {
        let asked = service.take();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[0], asked[1]);
        assert_eq!(asked[0].0, class);
        assert!(asked[0].1.ends_with(service.kid().as_bytes()));
    }
    // The same two as without an audit key.
    services.issuer.issuer().self_test().unwrap();
    assert_eq!(services.issuer.take().len(), 2);

    // The error says which key failed, and is otherwise what the signer gave: its backend and its
    // kind are the labels of a metric.
    let failed = |issuer: &Issuer| match issuer.self_test() {
        Err(TokenError::Signer(e)) => e,
        other => panic!("{other:?}"),
    };
    services.audit.wrong.store(true, Ordering::SeqCst);
    let e = failed(&issuer);
    assert!(e.detail.starts_with("the audit key: "), "{e:?}");
    assert_eq!(
        (e.backend, e.kind),
        ("service", SignerErrorKind::BadSignature)
    );
    services.audit.wrong.store(false, Ordering::SeqCst);
    for kind in SignerErrorKind::ALL {
        *services.audit.fails.lock().unwrap() = Some(kind);
        let e = failed(&issuer);
        assert_eq!(e.detail, "the audit key: no signature");
        assert_eq!((e.backend, e.kind), ("service", kind));
    }
    *services.audit.fails.lock().unwrap() = None;
    services.issuer.wrong.store(true, Ordering::SeqCst);
    let e = failed(&issuer);
    assert!(!e.detail.contains("audit key"), "{e:?}");
    assert_eq!(e.kind, SignerErrorKind::BadSignature);

    // With the issuer key in a file the audit key is tested all the same.
    let file = Issuer::generate(config())
        .with_audit_key(services.audit())
        .unwrap();
    services.audit.take();
    file.self_test().unwrap();
    assert_eq!(services.audit.take().len(), 2);
}

/// After a change to delegated signing, what the issuer key signed directly is trusted before
/// the end and not at it, and so is what a retired key signed.
#[test]
fn direct_tokens_are_trusted_until_their_end() {
    let services = Services::new();
    let retired = Service::new();
    let plain = || {
        let mut issuer = services.joined();
        issuer.trust_previous_public_key(retired.public).unwrap();
        issuer
    };
    for key in [&services.issuer, &retired] {
        let direct = key.issuer();
        let (token, approval) = (root(&direct).unwrap(), approval(&direct));
        let anonymous = key.anonymous(&token);
        let (mut issuer, delegated_key) = delegated(plain());
        let audit = issuer.trusted_public_keys();
        issuer.trust_directly_until(&key.kid(), END).unwrap();
        issuer.trust_directly_until(&key.kid(), END).unwrap();

        let last = END - TICK;
        let verifier = issuer.verifier();
        for now in [NOW, last] {
            let verified = verifier.verify(&token, now).unwrap();
            assert_eq!(verified.trusted_until, Some(END));
            verifier.verify(&anonymous, now).unwrap();
            verifier.verify_approval(&approval, now).unwrap();
            assert!(token_kids(&issuer, now).contains(&key.kid()));
        }
        // Adding the key to the verifier again gives it no more time.
        let pem = direct.public_key_pem();
        let again = issuer.verifier().with_public_pem(&pem).unwrap();
        again.verify(&token, last).unwrap();
        assert_unknown(again.verify(&token, END), &key.kid());
        // A child is signed with the delegated key, and its originating-user signature is of the
        // key that ends.
        let child = child(&issuer, &token, last).unwrap();
        let verified = verifier.verify(&child, last).unwrap();
        assert_eq!(verified.trusted_until, Some(END));
        for now in [END, END + Duration::minutes(1)] {
            assert_unknown(verifier.verify(&token, now), &key.kid());
            assert_unknown(verifier.verify_approval(&approval, now), &key.kid());
            assert!(verifier.verify(&child, now).is_err());
            assert!(matches!(
                verifier.verify(&anonymous, now),
                Err(TokenError::InvalidSignature)
            ));
            assert!(!token_kids(&issuer, now).contains(&key.kid()));
        }
        // Nothing else changed: who signs, who certifies, what verifies the log.
        assert_eq!(issuer.token_key_id(), Some(delegated_key.kid()));
        assert_eq!(certified(&issuer).1.certified_by, services.issuer.kid());
        assert_eq!(issuer.trusted_public_keys(), audit);
        assert_eq!(issuer.previous_public_keys(), [retired.public]);

        // A time that has passed takes the key out of the token set.
        let (mut issuer, _) = delegated(plain());
        issuer
            .trust_directly_until(&key.kid(), OffsetDateTime::UNIX_EPOCH)
            .unwrap();
        assert_unknown(issuer.verifier().verify(&token, NOW), &key.kid());
        assert!(!token_kids(&issuer, NOW).contains(&key.kid()));
    }

    // Each key has its own end. The signing key comes first, then the issuer key.
    let (mut issuer, key) = delegated(plain());
    issuer.trust_directly_until(&retired.kid(), END).unwrap();
    let later = END + Duration::minutes(1);
    issuer
        .trust_directly_until(&services.issuer.kid(), later)
        .unwrap();
    let kids = [key.kid(), services.issuer.kid(), retired.kid()];
    assert_eq!(token_kids(&issuer, NOW), kids);
    assert_eq!(token_kids(&issuer, END), kids[..2]);
    assert_eq!(token_kids(&issuer, later), kids[..1]);
}

/// The issuer trusts for a time, and signs nothing: without a delegated key there is no token.
#[test]
fn an_end_for_direct_tokens_signs_none() {
    let services = Services::new();
    let mut issuer = services.issuer.issuer().with_delegated_tokens();
    issuer
        .trust_directly_until(&services.issuer.kid(), END)
        .unwrap();
    assert!(matches!(root(&issuer), Err(TokenError::Signer(_))));
    assert_eq!(issuer.token_key_id(), None);
    assert!(services.issuer.take().is_empty());
}

/// Only a key that may have signed tokens directly gets an end, only one, and only where delegated
/// keys sign now. The end is not taken over by the next issuer.
#[test]
fn an_end_is_for_the_issuer_key_or_a_retired_one() {
    let services = Services::new();
    let retired = Service::new();
    let mut issuer = services.joined();
    issuer.trust_previous_public_key(retired.public).unwrap();
    for kid in [services.issuer.kid(), retired.kid()] {
        assert_refused(
            issuer.trust_directly_until(&kid, END),
            &["signs its tokens with the issuer key"],
        );
    }
    let everything = [services.issuer.kid(), retired.kid()];
    assert_eq!(token_kids(&issuer, END), everything);

    let (mut issuer, key) = delegated(issuer);
    let log = services.for_the_log().map(|s| s.kid());
    for kid in log.iter().chain([&key.kid(), &"unknown".to_owned()]) {
        assert_refused(
            issuer.trust_directly_until(kid, END),
            &[kid, "neither the issuer key nor a retired one"],
        );
    }
    assert_eq!(token_kids(&issuer, NOW), [key.kid(), retired.kid()]);

    for kid in &everything {
        issuer.trust_directly_until(kid, END).unwrap();
        for other in [END - TICK, END + TICK] {
            assert_refused(issuer.trust_directly_until(kid, other), &[kid, "already"]);
        }
    }
    let last = END - TICK;
    assert_eq!(
        token_kids(&issuer, last),
        [key.kid(), services.issuer.kid(), retired.kid()]
    );
    assert_eq!(token_kids(&issuer, END), [key.kid()]);

    // The issuer key is out again until the caller says otherwise, and the retired one has no
    // end.
    let mut fresh = issuer.without_delegated_keys();
    assert_eq!(token_kids(&fresh, NOW), [retired.kid()]);
    assert_eq!(token_kids(&fresh, END), [retired.kid()]);
    for kid in &everything {
        fresh.trust_directly_until(kid, END + TICK).unwrap();
    }
    assert_eq!(token_kids(&fresh, END), everything);
}

/// A retired key that is listed for tokens only is a retired key in everything but the audit log.
#[test]
fn a_key_for_tokens_only_verifies_no_log() {
    let services = Services::new();
    let (both, tokens) = (Service::new(), Service::new());
    let retired = [&both, &tokens].map(|s| s.kid());
    let token = root(&tokens.issuer()).unwrap();
    let approval = approval(&tokens.issuer());
    for (plain, log) in [
        (services.issuer.issuer(), vec![services.issuer.kid()]),
        (
            services.joined(),
            vec![services.audit.kid(), services.version.kid()],
        ),
    ] {
        let mut issuer = plain;
        let only: Vec<_> = audit_kids(&issuer)[log.len()..].to_vec();
        issuer.trust_previous_public_key(both.public).unwrap();
        // A second time adds nothing.
        for _ in 0..2 {
            issuer
                .trust_previous_token_public_key(tokens.public)
                .unwrap();
        }
        let audit = [log, vec![both.kid()], only].concat();
        assert_eq!(audit_kids(&issuer), audit);
        assert_eq!(issuer.previous_public_keys(), [both.public, tokens.public]);
        let direct = [&[services.issuer.kid()][..], &retired].concat();
        assert_eq!(token_kids(&issuer, NOW), direct);
        issuer.verifier().verify(&token, NOW).unwrap();
        issuer.verifier().verify_approval(&approval, NOW).unwrap();
        child(&issuer, &token, NOW).unwrap();

        // What it certified before is taken when a caller names it, and it gets an end.
        let mut issuer = issuer.with_delegated_tokens();
        let (key, certificate) = certified(&tokens.issuer());
        let earlier = issuer.previous_public_keys();
        issuer
            .keep_delegated_key(key.clone(), &certificate, TENANT, &earlier, NOW)
            .unwrap();
        issuer.trust_directly_until(&tokens.kid(), END).unwrap();
        let signing = [&[key.kid()][..], &retired].concat();
        assert_eq!(token_kids(&issuer, END - TICK), signing);
        assert_eq!(token_kids(&issuer, END), signing[..2]);
        issuer.verifier().verify(&token, END - TICK).unwrap();
        assert_unknown(issuer.verifier().verify(&token, END), &tokens.kid());
        assert_eq!(audit_kids(&issuer), audit);

        // The next issuer knows what each retired key is for.
        let mut fresh = issuer.without_delegated_keys();
        assert_eq!(audit_kids(&fresh), audit);
        assert_eq!(token_kids(&fresh, NOW), retired);
        assert_refused(
            issuer.withdraw_delegated_key(&tokens.kid()),
            &[&tokens.kid(), "a retired one"],
        );
        assert_refused(
            fresh.trust_previous_public_key(tokens.public),
            &[&tokens.kid(), "for tokens only"],
        );
    }

    // A PEM does as well.
    let mut issuer = services.issuer.issuer();
    let pem = tokens.issuer().public_key_pem();
    issuer.trust_previous_token_key(&pem).unwrap();
    assert_eq!(issuer.previous_public_keys(), [tokens.public]);
    assert_eq!(audit_kids(&issuer), [services.issuer.kid()]);
    assert_refused(issuer.trust_previous_token_key("no PEM"), &[]);
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_refused(
        issuer.trust_previous_token_public_key(identity),
        &["small order"],
    );
    // The issuer key is no retired one, with an audit key or without.
    for mut issuer in [issuer, services.joined()] {
        assert_refused(
            issuer.trust_previous_token_public_key(services.issuer.public),
            &[&services.issuer.kid(), "is the issuer key"],
        );
    }
}

/// A key that certified a delegated one does not become a key of the log afterwards: not the audit
/// key, not another version of it, not one listed for the log. Nor does it become a delegated key.
#[test]
fn an_earlier_authority_is_no_key_of_the_log_afterwards() {
    let services = Services::new();
    let earlier = Service::new();
    let (key, certificate) = certified(&earlier.issuer());
    let version = || {
        let mut audit = services.audit.issuer();
        audit.trust_previous_public_key(earlier.public).unwrap();
        audit
    };
    let why = [&earlier.kid()[..], "certified a delegated token key"];
    for how in ["kept", "trusted", "withdrawn"] {
        let given = || {
            let mut issuer = services.issuer.issuer().with_delegated_tokens();
            let named = [earlier.public];
            match how {
                "kept" => issuer.keep_delegated_key(key.clone(), &certificate, TENANT, &named, NOW),
                _ => issuer.trust_delegated_key(&certificate, TENANT, &named),
            }
            .unwrap();
            if how == "withdrawn" {
                issuer.withdraw_delegated_key(&key.kid()).unwrap();
            }
            issuer
        };
        assert_refused(given().with_audit_key(earlier.issuer()), &why);
        assert_refused(given().with_audit_key(version()), &why);
        let mut issuer = given();
        assert_refused(issuer.trust_previous_audit_public_key(earlier.public), &why);
        assert_eq!(audit_kids(&issuer), [services.issuer.kid()]);
        let of_it = services.certificate_for(earlier.public);
        assert_refused(
            issuer.trust_delegated_key(&of_it, TENANT, &[]),
            &["was the issuer key before"],
        );
        // It may be a retired issuer key, which is what it is.
        issuer.trust_previous_public_key(earlier.public).unwrap();

        // An issuer that lists no key it certified has no reason to refuse it.
        let fresh = given().without_delegated_keys();
        let fresh = fresh.with_audit_key(version()).unwrap();
        assert!(audit_kids(&fresh).contains(&earlier.kid()));
    }
}

/// The authority that is remembered is the one that signed: not another one that a caller named, not
/// the issuer key, and each one when two signed for the same key.
#[test]
fn only_an_authority_that_signed_is_remembered() {
    let services = Services::new();
    let [earlier, named] = [Service::new(), Service::new()];
    let (key, certificate) = certified(&services.issuer.issuer());
    let mut issuer = services.issuer.issuer().with_delegated_tokens();
    issuer
        .use_delegated_key(key.clone(), &certificate, TENANT, NOW)
        .unwrap();
    issuer
        .trust_previous_audit_public_key(services.issuer.public)
        .unwrap();

    let second = earlier.issuer();
    let second = second.certify(&key, TENANT, "node", NOW, TO, LISTED);
    let both = [named.public, earlier.public];
    // A call that is refused after the certificate was read leaves nothing behind.
    let (_, other) = certified(&named.issuer());
    assert_refused(
        issuer.keep_delegated_key(key.clone(), &other, TENANT, &both, NOW),
        &["it is for another key"],
    );
    issuer
        .trust_delegated_key(&second.unwrap(), TENANT, &both)
        .unwrap();
    assert_eq!(token_kids(&issuer, NOW), [key.kid()]);
    assert_refused(
        issuer.trust_previous_audit_public_key(earlier.public),
        &["certified a delegated token key"],
    );
    assert_refused(
        issuer.withdraw_delegated_key(&earlier.kid()),
        &[&earlier.kid(), "an earlier"],
    );
    assert_eq!(token_kids(&issuer, NOW), [key.kid()]);
    let issuer = issuer.with_audit_key(named.issuer()).unwrap();
    let log = [named.kid(), services.issuer.kid()];
    assert_eq!(audit_kids(&issuer), log);
}

/// A job for a key, given with one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Job {
    /// The audit key.
    Audit,
    /// Another version of the audit key.
    Version,
    LogOnly,
    /// A retired key, for the log and for tokens.
    Retired,
    TokensOnly,
    /// It certified a delegated key that is trusted here.
    Authority,
    /// It is a delegated key.
    Delegated,
    /// It was withdrawn as a delegated key.
    Withdrawn,
    /// Not a job: the end of the direct tokens of the key, and the call that must come before.
    End,
    SignDelegated,
}

impl Job {
    const ALL: [Job; 10] = [
        Job::Audit,
        Job::Version,
        Job::LogOnly,
        Job::Retired,
        Job::TokensOnly,
        Job::Authority,
        Job::Delegated,
        Job::Withdrawn,
        Job::End,
        Job::SignDelegated,
    ];

    /// May one key have both?
    fn goes_with(self, other: Job) -> bool {
        use Job::{Audit, Authority, LogOnly, Retired, TokensOnly, Version};
        let pairs = [
            (Audit, LogOnly),
            (Version, LogOnly),
            (Retired, Authority),
            (TokensOnly, Authority),
        ];
        pairs.contains(&(self, other)) || pairs.contains(&(other, self))
    }

    fn is_a_job(self) -> bool {
        !matches!(self, Job::End | Job::SignDelegated)
    }
}

/// Every order of `items`.
fn orders<T: Copy>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for n in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(n);
        for mut order in orders(&rest) {
            order.insert(0, first);
            all.push(order);
        }
    }
    all
}

/// What an issuer trusts and signs with, as a caller sees it.
fn outcome(issuer: &Issuer) -> String {
    let tokens = [NOW, END, LISTED].map(|now| token_kids(issuer, now));
    let audit = audit_kids(issuer);
    let previous = issuer.previous_public_keys();
    let signer = issuer.detached_signer().kid();
    let delegated = issuer.signs_with_delegated_keys();
    format!("{tokens:?} {audit:?} {previous:?} {signer} {delegated} {issuer:?}")
}

impl Services {
    /// A certificate of the issuer key for any public key, also for one that is no
    /// [`DelegatedKey`] of a test.
    fn certificate_for(&self, key: [u8; 32]) -> KeyCertificate {
        let mut certificate = certified(&self.issuer.issuer()).1;
        certificate.kid = Issuer::public_key_id(key);
        certificate.x = URL_SAFE_NO_PAD.encode(key);
        let signature = self.issuer.pair.sign(&certificate.statement());
        certificate.signature = URL_SAFE_NO_PAD.encode(signature);
        certificate
    }
}

/// One key is given one, two or three jobs, in every order of the calls. Two jobs that do not go
/// together are refused in every order. Whatever the calls are, the orders that no call refuses
/// give the same issuer.
#[test]
fn the_order_of_the_calls_never_gives_a_key_two_jobs() {
    let services = Services::new();
    let key = Service::new();
    let by_it = certified(&key.issuer()).1;
    let for_it = services.certificate_for(key.public);
    let give = |mut issuer: Issuer, job: Job| -> Result<Issuer, TokenError> {
        match job {
            Job::Audit => return issuer.with_audit_key(key.issuer()),
            Job::Version => {
                let mut audit = services.audit.issuer();
                audit.trust_previous_public_key(key.public).unwrap();
                return issuer.with_audit_key(audit);
            }
            Job::LogOnly => issuer.trust_previous_audit_public_key(key.public)?,
            Job::Retired => issuer.trust_previous_public_key(key.public)?,
            Job::TokensOnly => issuer.trust_previous_token_public_key(key.public)?,
            Job::Authority => issuer.trust_delegated_key(&by_it, TENANT, &[key.public])?,
            Job::Delegated => issuer.trust_delegated_key(&for_it, TENANT, &[])?,
            Job::Withdrawn => drop(issuer.withdraw_delegated_key(&key.kid())?),
            Job::End => issuer.trust_directly_until(&key.kid(), END)?,
            Job::SignDelegated => return Ok(issuer.with_delegated_tokens()),
        }
        Ok(issuer)
    };
    let run = |order: &[Job]| {
        let start = services.issuer.issuer();
        order
            .iter()
            .try_fold(start, |issuer, job| give(issuer, *job))
            .map(|issuer| outcome(&issuer))
    };

    let mut sets: Vec<Vec<Job>> = vec![Vec::new()];
    for job in Job::ALL {
        let with = sets.iter().filter(|s| s.len() < 4).cloned();
        let with: Vec<_> = with.map(|s| [s, vec![job]].concat()).collect();
        sets.extend(with);
    }
    for set in sets {
        let jobs: Vec<Job> = set.iter().copied().filter(|j| j.is_a_job()).collect();
        let results: Vec<_> = orders(&set).iter().map(|o| (o.clone(), run(o))).collect();
        let taken: Vec<_> = results
            .iter()
            .filter_map(|(o, r)| Some((o, r.as_ref().ok()?)))
            .collect();
        for (order, outcome) in &taken {
            assert_eq!(*outcome, taken[0].1, "{order:?} and {:?}", taken[0].0);
        }
        let apart = jobs
            .iter()
            .enumerate()
            .any(|(n, a)| jobs[n + 1..].iter().any(|b| !a.goes_with(*b)));
        // A withdrawal may come after the call that gave the key its job.
        if apart && !jobs.contains(&Job::Withdrawn) {
            assert!(taken.is_empty(), "{:?} was accepted", taken[0].0);
        }
        // Nothing but an end needs another call before it.
        if !apart && !set.contains(&Job::End) {
            assert_eq!(taken.len(), results.len(), "{set:?} was refused");
        }
    }
}

/// Seven calls that give keys of their own their jobs, in every order: none is refused but an end
/// that comes too early, and every other order gives the same issuer.
#[test]
fn the_order_of_calls_for_different_keys_does_not_matter() {
    let s = Services::new();
    let [retired, tokens, before] = [(); 3].map(|()| Service::new());
    let certificate = certified(&before.issuer()).1;
    let end = 6;
    let call = |mut issuer: Issuer, n: usize| -> Result<Issuer, TokenError> {
        match n {
            0 => return issuer.with_audit_key(s.audit()),
            1 => issuer.trust_previous_audit_public_key(s.only.public)?,
            2 => issuer.trust_previous_public_key(retired.public)?,
            3 => issuer.trust_previous_token_public_key(tokens.public)?,
            4 => issuer.trust_delegated_key(&certificate, TENANT, &[before.public])?,
            5 => return Ok(issuer.with_delegated_tokens()),
            _ => issuer.trust_directly_until(&tokens.kid(), END)?,
        }
        Ok(issuer)
    };
    let mut seen = Vec::new();
    for order in orders(&[0, 1, 2, 3, 4, 5, end]) {
        let start = s.issuer.issuer();
        let made = order.iter().try_fold(start, |i, n| call(i, *n));
        let at = |n: usize| order.iter().position(|m| *m == n).unwrap();
        let in_time = at(end) > at(3) && at(end) > at(5);
        assert_eq!(made.is_ok(), in_time, "{order:?}");
        if let Ok(issuer) = made {
            let sorted = |mut kids: Vec<String>| {
                kids.sort();
                kids
            };
            let made = [NOW, END, LISTED].map(|now| sorted(token_kids(&issuer, now)));
            let log = audit_kids(&issuer);
            assert_eq!(log[..2], [s.audit.kid(), s.version.kid()], "{order:?}");
            seen.push((order, made, log));
        }
    }
    assert_eq!(seen.len(), 5040 / 3);
    for (order, tokens, log) in &seen {
        assert_eq!((tokens, log), (&seen[0].1, &seen[0].2), "{order:?}");
    }
    assert_eq!(seen[0].2[2..], [retired.kid(), s.only.kid()]);
    assert_eq!(seen[0].1[0].len(), 3);
}
