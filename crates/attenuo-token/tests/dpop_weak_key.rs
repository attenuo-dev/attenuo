//! A DPoP proof under a small-order Ed25519 key is refused. `aws-lc-rs` accepts the constant
//! signature (R = the identity, s = 0) for every message under such a key, so a token bound to
//! it would pass as key-bound while anyone holding the token could make proofs for it.

use attenuo_token::dpop::{verify_proof, DpopError, ProofCheck, DPOP_PROOF_TYPE};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use time::{Duration, OffsetDateTime};

#[test]
fn a_proof_under_the_identity_key_is_refused() {
    let url = "https://attenuo.example/token";
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut signature = [0u8; 64];
    signature[0] = 1;
    let header = json!({
        "typ": DPOP_PROOF_TYPE,
        "alg": "EdDSA",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(identity)},
    });
    let claims = json!({"jti": "one", "htm": "POST", "htu": url, "iat": now.unix_timestamp()});
    let proof = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        URL_SAFE_NO_PAD.encode(signature)
    );
    let check = ProofCheck {
        method: "POST",
        url,
        access_token: None,
        now,
        max_age: Duration::seconds(300),
        future_skew: Duration::seconds(10),
    };
    assert!(matches!(
        verify_proof(&proof, &check),
        Err(DpopError::BadKey(_))
    ));
}
