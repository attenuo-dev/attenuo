//! What an issuer with an Ed25519 key signs, to the byte (ADR-0047: a deployment that keeps its
//! Ed25519 key gives out what it gave out before there was another kind of key).
//!
//! The digests were taken from the code before an issuer could have a P-256 key. They change only
//! when tokens of deployments that changed nothing change.

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{ApprovalGrant, DelegatedKey, Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::signature::Ed25519KeyPair;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const NOW: OffsetDateTime = datetime!(2026-12-25 12:00 UTC);

/// The private key file of the 32 bytes `seed`: PKCS#8 version 1.
fn pem(seed: [u8; 32]) -> String {
    let head = [
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    let body = STANDARD.encode([&head[..], &seed].concat());
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}

fn issuer(seed: [u8; 32]) -> Issuer {
    let config = IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    };
    Issuer::from_pem(config, &pem(seed)).unwrap()
}

/// The start of the SHA-256 of `text`, in hex.
fn of(text: impl AsRef<[u8]>) -> String {
    let hash = digest(&SHA256, text.as_ref());
    let hex = |b: &u8| format!("{b:02x}");
    hash.as_ref()[..12].iter().map(hex).collect()
}

#[test]
fn an_ed25519_issuer_signs_the_bytes_it_signed_before() {
    let mut issuer = issuer([7; 32]);
    issuer
        .trust_previous_key(&self::issuer([8; 32]).public_key_pem())
        .unwrap();
    let grant = ApprovalGrant {
        approval_id: "approval-1",
        approver: "user:bob",
        by: "console",
        chain_id: "chain-1",
        lease: "lease-1",
        call_hash: "hash-1",
        granted_at: NOW,
        expires_at: NOW + Duration::minutes(5),
        jkt: None,
        x5t_s256: None,
    };
    let key = DelegatedKey::generate().unwrap();
    let certificate = issuer
        .certify(
            &key,
            "default",
            "node",
            NOW,
            NOW + Duration::hours(1),
            NOW + Duration::hours(2),
        )
        .unwrap();
    let keys = |keys: Vec<(String, String)>| format!("{keys:?}");
    let got = [
        ("the kid", of(issuer.key_id())),
        ("the public key", of(issuer.public_key_pem())),
        ("an approval", of(issuer.issue_approval(&grant).unwrap())),
        (
            "a signature of the log",
            of(issuer.detached_signer().sign("ctx", b"head").unwrap()),
        ),
        ("the secret material", of(issuer.secret_material().unwrap())),
        (
            "the keys of tokens",
            of(keys(issuer.token_public_keys(NOW))),
        ),
        (
            "the keys of the log",
            of(keys(issuer.trusted_public_keys())),
        ),
    ];
    let expected = [
        ("the kid", "5c72e28d743753aaa14191b2"),
        ("the public key", "5cc558a6d81dbb983bb823d9"),
        ("an approval", "d40198e9aad37fccb743707d"),
        ("a signature of the log", "2dfcd09b9a62b2a953645d78"),
        ("the secret material", "ad8d88bf416cfc119aadf340"),
        ("the keys of tokens", "b8aa48784976490a317f869e"),
        ("the keys of the log", "b8aa48784976490a317f869e"),
    ];
    assert_eq!(
        got,
        expected.map(|(name, digest)| (name, digest.to_owned()))
    );
    // The certificate is of a random key, so it is compared with what `ring` signs.
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signed = |message: &[u8]| URL_SAFE_NO_PAD.encode(pair.sign(message));
    assert_eq!(certificate.signature, signed(&certificate.statement()));
}

/// A token has random parts, so its header is compared as text and both signatures with what
/// `ring` signs.
#[test]
fn a_token_of_an_ed25519_issuer_has_the_header_and_the_signatures_it_had() {
    let issuer = issuer([7; 32]);
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.test".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let root = issuer
        .issue_root(user, AgentId::new("planner"), caps.clone(), None, NOW)
        .unwrap();
    let child = issuer
        .exchange(&root.token, AgentId::new("coder"), caps, None, NOW)
        .unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signed = |message: &[u8]| URL_SAFE_NO_PAD.encode(pair.sign(message));
    let header = format!(
        r#"{{"typ":"attenuo+jwt","alg":"EdDSA","kid":"{}"}}"#,
        issuer.key_id()
    );
    for token in [&root.token, &child.token] {
        let (message, signature) = token.rsplit_once('.').unwrap();
        assert_eq!(signature, signed(message.as_bytes()));
        let (head, _) = message.split_once('.').unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(head).unwrap(), header.as_bytes());
    }
    let claims = issuer.verifier().verify(&child.token, NOW).unwrap().claims;
    assert_eq!((claims.ou_sig_v, &claims.ou_kid), (3, &issuer.key_id()));
    let chain = &claims.chain;
    let message =
        attenuo_token::claims::ou_sig_message(&claims.iss, &chain.originating_user, &chain.hops[0]);
    assert_eq!(claims.ou_sig, signed(&message));
}
