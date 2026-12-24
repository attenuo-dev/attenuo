//! The certificates and keys `provider` accepts are the ones attenuo accepted before it had a
//! post-quantum key exchange.

use attenuo_tls::{provider, KeyExchange};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, PqdsaKeyPair,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING,
    ML_DSA_65_SIGNING,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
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
