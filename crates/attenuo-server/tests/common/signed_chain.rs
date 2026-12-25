//! Any chain, signed with a server's own key: a token whose signature is good and whose chain
//! is not the one the server issued its leases for. The lease store refuses it
//! (`chain_not_issued`), which is what the tests that use this check.

use attenuo_core::DelegationChain;
use attenuo_token::claims::{ou_sig_message, ActClaim, OU_SIG_VERSION};
use attenuo_token::Issuer;
use aws_lc_rs::signature::Ed25519KeyPair;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

/// `like`, a token of `issuer`, with the chain `chain` instead of its own and every claim that
/// is derived from the chain made to agree with it, signed with the key of `issuer`. With the
/// chain it already carries this is an honest token but for its `jti` and signature.
pub fn sign_chain(issuer: &Issuer, like: &str, chain: &DelegationChain) -> String {
    let pem = issuer.private_key_pem();
    let der: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(der).unwrap();
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).unwrap();
    let sign = |message: &[u8]| URL_SAFE_NO_PAD.encode(key.sign(message).as_ref());

    let mut parts = like.split('.');
    let header = parts.next().unwrap();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap()).unwrap();
    let iss = claims["iss"].as_str().unwrap().to_owned();
    claims["chain"] = serde_json::to_value(chain).unwrap();
    claims["sub"] = json!(chain.originating_user.subject);
    claims["act"] = serde_json::to_value(ActClaim::from_chain(chain).unwrap()).unwrap();
    claims["exp"] = json!(chain.hops.last().unwrap().expires_at.unix_timestamp());
    claims["ou_sig"] = json!(sign(&ou_sig_message(
        &iss,
        &chain.originating_user,
        &chain.hops[0]
    )));
    claims["ou_sig_v"] = json!(OU_SIG_VERSION);
    claims["ou_kid"] = json!(issuer.key_id());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let message = format!("{header}.{payload}");
    let signature = sign(message.as_bytes());
    format!("{message}.{signature}")
}
