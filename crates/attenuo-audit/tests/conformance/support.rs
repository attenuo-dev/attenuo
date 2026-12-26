//! What the signed-log cases share: a signer that can be switched off, the keys that verify
//! it, and the records the slack and a prune take.

use std::sync::{Arc, Mutex};

use attenuo_audit::CheckpointKeys;
use attenuo_core::{Decision, DecisionRecord, RecordKind, ToolCall};
use attenuo_token::{ExternalSigner, Issuer, IssuerConfig, SignerError, SignerErrorKind};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::signature::KeyPair as _;
use serde_json::{json, Value};
use time::Duration;

use crate::common::{record, t0};

/// An Ed25519 key in memory that can be switched off, as an external signer that is down.
pub struct Switch {
    key: ring::signature::Ed25519KeyPair,
    down: Mutex<bool>,
}

impl Switch {
    /// Sign (`false`) or refuse every signature (`true`).
    pub fn set_down(&self, down: bool) {
        *self.down.lock().unwrap() = down;
    }
}

impl ExternalSigner for Switch {
    fn backend(&self) -> &'static str {
        "switch"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().unwrap(),
        )
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        if *self.down.lock().unwrap() {
            return Err(SignerError::new(
                "switch",
                SignerErrorKind::Unavailable,
                "switched off",
            ));
        }
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

fn config() -> IssuerConfig {
    IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    }
}

/// An issuer whose key is behind a [`Switch`].
pub fn switched_issuer() -> (Arc<Switch>, Issuer) {
    let rng = ring::rand::SystemRandom::new();
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let switch = Arc::new(Switch {
        key: ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
        down: Mutex::new(false),
    });
    let issuer = Issuer::with_external_signer(config(), switch.clone()).unwrap();
    (switch, issuer)
}

/// The keys that verify what `issuer` signed, as the server's JWKS lists them.
pub fn keys(issuer: &Issuer) -> CheckpointKeys {
    keys_of(&[issuer])
}

/// The keys that verify what any of `issuers` signed, in one JWKS.
pub fn keys_of(issuers: &[&Issuer]) -> CheckpointKeys {
    let keys: Vec<Value> = issuers
        .iter()
        .flat_map(|i| i.trusted_public_keys())
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                   "kid": kid, "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    CheckpointKeys::from_jwks(&json!({ "keys": keys })).unwrap()
}

/// A record of the server's own (`attenuo`), as its admin routes write it.
pub fn own_record(i: usize, kind: RecordKind, tool: &str) -> DecisionRecord {
    let mut r = record(i);
    let call = ToolCall::new("attenuo", tool, json!({ "i": i }));
    r.kind = kind;
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r.decision = Decision::Allow;
    r.chain_id = None;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin:ops".into();
    r
}

/// An operator's lease revocation: a record the checkpoint slack takes.
pub fn revocation(i: usize) -> DecisionRecord {
    own_record(i, RecordKind::LeaseRevoke, "admin.lease.revoke")
}

/// A policies reload: a record of the server's own the slack does not take.
pub fn policies_reload(i: usize) -> DecisionRecord {
    own_record(i, RecordKind::Admin, "admin.policies.reload")
}

/// The prune record, as the server writes it.
pub fn prune_record(arguments: &Value) -> DecisionRecord {
    let mut r = own_record(0, RecordKind::Admin, attenuo_audit::PRUNE_TOOL);
    let call = ToolCall::new("attenuo", attenuo_audit::PRUNE_TOOL, arguments.clone());
    r.arguments_digest = call.arguments_digest();
    r.originating_subject = "urn:attenuo:admin".into();
    r.at = t0() + Duration::days(200);
    r
}
