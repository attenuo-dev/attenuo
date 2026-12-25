//! The certificates and keys `provider` accepts: the types of the list in `src/lib.rs`, each
//! public key in one encoding.

use attenuo_tls::{provider, KeyExchange};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, PqdsaKeyPair,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING,
    ML_DSA_65_SIGNING, RSA_PKCS1_SHA256,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SignatureVerificationAlgorithm};
use rustls::SignatureScheme as S;

fn load(pkcs8: &[u8]) -> bool {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
    provider(KeyExchange::PreferPostQuantum)
        .key_provider
        .load_private_key(key)
        .is_ok()
}

fn ecdsa(alg: &'static EcdsaSigningAlgorithm) -> Vec<u8> {
    EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec()
}

#[test]
fn p521_and_ml_dsa_keys_are_refused_and_the_others_load() {
    assert!(load(&ecdsa(&ECDSA_P256_SHA256_ASN1_SIGNING)));
    assert!(load(&ecdsa(&ECDSA_P384_SHA384_ASN1_SIGNING)));
    let ed25519 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    assert!(load(ed25519.as_ref()));

    let ml_dsa = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    for refused in [
        ecdsa(&ECDSA_P521_SHA512_ASN1_SIGNING),
        ml_dsa.to_pkcs8v1().unwrap().as_ref().to_vec(),
    ] {
        // The library alone would load it.
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(refused.clone()));
        assert!(rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).is_ok());
        assert!(!load(&refused));
    }
}

/// What a peer may sign its handshake and its certificate with. ML-DSA (0x0904 to 0x0906) and
/// P-521 are not in the list.
#[test]
fn the_signature_schemes_are_a_fixed_list() {
    for key_exchange in [
        KeyExchange::PreferPostQuantum,
        KeyExchange::RequirePostQuantum,
    ] {
        let algs = provider(key_exchange).signature_verification_algorithms;
        assert_eq!(
            algs.supported_schemes(),
            [
                S::ECDSA_NISTP384_SHA384,
                S::ECDSA_NISTP256_SHA256,
                S::ED25519,
                S::RSA_PSS_SHA512,
                S::RSA_PSS_SHA384,
                S::RSA_PSS_SHA256,
                S::RSA_PKCS1_SHA512,
                S::RSA_PKCS1_SHA384,
                S::RSA_PKCS1_SHA256,
            ]
        );
        // The algorithms of certificate paths: none for P-521 (its curve id in `all` below)
        // or ML-DSA.
        let ids: Vec<Vec<u8>> = algs
            .all
            .iter()
            .map(|a| a.public_key_alg_id().as_ref().to_vec())
            .collect();
        assert_eq!(ids.len(), 14);
        let p521 = webpki::aws_lc_rs::ECDSA_P521_SHA512
            .public_key_alg_id()
            .as_ref()
            .to_vec();
        assert!(!ids.contains(&p521));
    }
}

/// The public key of a certificate counts in one encoding only. The library reads the other one
/// of each pair as well.
#[test]
fn a_public_key_has_one_encoding() {
    let rng = SystemRandom::new();
    let msg = b"signed";

    let p256 = ecdsa(&ECDSA_P256_SHA256_ASN1_SIGNING);
    let p256 = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &p256).unwrap();
    let point = p256.public_key().as_ref().to_vec();
    let mut compressed = vec![2 + (point[64] & 1)];
    compressed.extend(&point[1..33]);
    let p256_sig = p256.sign(&rng, msg).unwrap().as_ref().to_vec();

    let ed = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed = Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap();
    let ed_key = ed.public_key().as_ref().to_vec();
    let ed_wrapped = ed.public_key().as_der().unwrap().as_ref().to_vec();
    let ed_sig = ed.sign(msg).as_ref().to_vec();

    let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let rsa_key = rsa.public_key().as_ref().to_vec();
    let rsa_wrapped = rsa.public_key().as_der().unwrap().as_ref().to_vec();
    let mut rsa_sig = vec![0; rsa.public_modulus_len()];
    rsa.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut rsa_sig)
        .unwrap();

    let library = webpki::aws_lc_rs::ECDSA_P256_SHA256;
    let cases: [(&dyn SignatureVerificationAlgorithm, _, _, _); 3] = [
        (library, point, compressed, p256_sig),
        (webpki::aws_lc_rs::ED25519, ed_key, ed_wrapped, ed_sig),
        (
            webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
            rsa_key,
            rsa_wrapped,
            rsa_sig,
        ),
    ];
    let algs = provider(KeyExchange::PreferPostQuantum).signature_verification_algorithms;
    for (library, key, other, sig) in cases {
        let same = |a: &&&dyn SignatureVerificationAlgorithm| {
            a.public_key_alg_id() == library.public_key_alg_id()
                && a.signature_alg_id() == library.signature_alg_id()
        };
        let mapped = algs.mapping.iter().flat_map(|(_, algs)| algs.iter());
        let ours: Vec<_> = algs.all.iter().chain(mapped).filter(same).collect();
        assert_eq!(ours.len(), 2, "{library:?}");
        for ours in ours {
            assert!(ours.verify_signature(&key, msg, &sig).is_ok());
            assert!(ours.verify_signature(&key, b"other", &sig).is_err());
            assert!(library.verify_signature(&other, msg, &sig).is_ok());
            assert!(ours.verify_signature(&other, msg, &sig).is_err());
            assert!(ours.verify_signature(&[], msg, &sig).is_err());
        }
    }
}
