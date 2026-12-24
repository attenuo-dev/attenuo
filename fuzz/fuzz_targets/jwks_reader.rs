//! The JWKS reader of the token verifier (`Verifier::from_jwks`, `VerifyingKey::from_jwk`,
//! ADR-0047).
//!
//! - **raw**: any JSON. A key that is read has the members its kind asks for, comes back from its
//!   own PEM as the same key, and is the key of its coordinates.
//! - **built**: a JWKS of the fixture's Ed25519 key, a P-256 key and others, with members
//!   changed. A token by the fixture's key verifies exactly when the first usable key of its
//!   `kid` is that key.
#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use attenuo_fuzz::{edge_string, json_value, AUD, ISS, MAX_DEPTH};
use attenuo_token::{KeyAlgorithm, Verifier, VerifyingKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

#[derive(Debug)]
enum Input {
    Raw(Vec<u8>),
    Built(Vec<Value>),
}

const MEMBERS: &[&str] = &["kty", "crv", "alg", "use", "kid", "x", "y", "d", "key_ops"];

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        if u.ratio(1u8, 4u8)? {
            return Ok(Self::Raw(u.arbitrary()?));
        }
        let keys = (0..u.int_in_range(0usize..=4)?)
            .map(|_| -> Result<Value> {
                let mut jwk = u.choose(&attenuo_fuzz::public_jwks())?.clone();
                for _ in 0..u.int_in_range(0usize..=2)? {
                    let member = *u.choose(MEMBERS)?;
                    let value = match u.int_in_range(0u8..=4)? {
                        0 => json_value(u, 1)?,
                        1 => Value::String(edge_string(u)?),
                        2 => json!(*u.choose(&["OKP", "EC", "Ed25519", "P-256", "sig", "enc"])?),
                        3 => json!(*u.choose(&["EdDSA", "ES256", "ES384", "none", "Ed25519"])?),
                        _ => {
                            // The bytes of a coordinate, changed or of another length.
                            let mut raw = URL_SAFE_NO_PAD
                                .decode(jwk["x"].as_str().unwrap_or_default())
                                .unwrap_or_default();
                            raw.resize(u.int_in_range(30usize..=34)?, 0);
                            let at = u.choose_index(raw.len())?;
                            raw[at] ^= u.arbitrary::<u8>()?;
                            Value::String(URL_SAFE_NO_PAD.encode(raw))
                        }
                    };
                    jwk[member] = value;
                }
                Ok(jwk)
            })
            .collect::<Result<_>>()?;
        Ok(Self::Built(keys))
    }
}

/// What is true of every key that is read.
fn check_key(jwk: &Value, key: &VerifyingKey) {
    let raw = |name: &str| {
        let text = jwk[name].as_str().expect("a coordinate is a string");
        let raw = URL_SAFE_NO_PAD.decode(text).expect("strict base64url");
        assert_eq!(raw.len(), 32);
        raw
    };
    let pem = key.to_public_pem();
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM body");
    let (alg, tail) = match key.algorithm() {
        KeyAlgorithm::EdDsa => {
            assert_eq!(
                (&jwk["kty"], &jwk["crv"]),
                (&json!("OKP"), &json!("Ed25519"))
            );
            assert!(!attenuo_token::is_weak_ed25519_key(
                &raw("x").try_into().expect("32 bytes")
            ));
            ("EdDSA", raw("x"))
        }
        _ => {
            assert_eq!((&jwk["kty"], &jwk["crv"]), (&json!("EC"), &json!("P-256")));
            ("ES256", [raw("x"), raw("y")].concat())
        }
    };
    assert!(der.ends_with(&tail));
    assert!(jwk.get("alg").is_none_or(|v| v == alg));
    assert!(jwk.get("use").is_none_or(|v| v == "sig"));
    assert_eq!(&VerifyingKey::from_public_pem(&pem).expect("own PEM"), key);
}

fn check(jwks: &Value) {
    let f = attenuo_fuzz::fixture();
    let Ok(verifier) = Verifier::from_jwks(ISS, AUD, MAX_DEPTH, jwks) else {
        assert!(!jwks["keys"].is_array());
        return;
    };
    let mut named = Vec::new();
    for jwk in jwks["keys"].as_array().expect("checked") {
        if let Ok(Some(key)) = VerifyingKey::from_jwk(jwk) {
            check_key(jwk, &key);
            if let Some(kid) = jwk["kid"].as_str() {
                named.push((kid.to_owned(), key));
            }
        }
    }
    let kids: Vec<String> = named.iter().map(|(kid, _)| kid.clone()).collect();
    assert_eq!(verifier.key_ids(), kids);
    let first = named.iter().find(|(kid, _)| *kid == f.kid);
    let own = first.is_some_and(|(_, key)| {
        VerifyingKey::from_jwk(&attenuo_fuzz::public_jwks()[0])
            .is_ok_and(|fixture| fixture.as_ref() == Some(key))
    });
    assert_eq!(verifier.verify(&f.token, f.now).is_ok(), own);
}

fuzz_target!(|input: Input| {
    match input {
        Input::Raw(bytes) => {
            if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                check(&value);
                check(&json!({ "keys": [value] }));
            }
        }
        Input::Built(keys) => check(&json!({ "keys": keys })),
    }
});
