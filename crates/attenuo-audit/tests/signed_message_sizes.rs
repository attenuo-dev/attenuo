//! Sizes of the messages the audit log asks its signer to sign (ADR-0041 section 2). A key
//! held in a key service signs each one, and AWS KMS takes at most 4,096 bytes. The lengths are
//! those of the messages as the signer receives them, context framing included. A change to
//! the shape of one fails here; update the number and ADR-0041 together.
//!
//! The token and issuer messages are in `attenuo-token`, `tests/signing_input_sizes.rs`.

use std::sync::{Arc, Mutex};

use attenuo_audit::{Anchor, ChainRef, Checkpoint};
use attenuo_core::TenantId;
use attenuo_token::{DetachedSigner, ExternalSigner, Issuer, IssuerConfig, SignerError};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

/// An external signer that records the length of every message it is asked to sign.
struct Recorder {
    key: Ed25519KeyPair,
    lengths: Mutex<Vec<usize>>,
}

impl ExternalSigner for Recorder {
    fn backend(&self) -> &'static str {
        "recorder"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().expect("32 bytes"),
        )
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.lengths.lock().expect("lock").push(message.len());
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

fn signer() -> (DetachedSigner, Arc<Recorder>) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key");
    let recorder = Arc::new(Recorder {
        key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key"),
        lengths: Mutex::default(),
    });
    let config = IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 8,
        default_ttl: Duration::minutes(10),
    };
    let issuer = Issuer::with_external_signer(config, recorder.clone()).expect("an issuer");
    (issuer.detached_signer(), recorder)
}

/// The length of the one message signed since the last call.
fn signed(recorder: &Recorder) -> usize {
    let mut lengths = recorder.lengths.lock().expect("lock");
    assert_eq!(lengths.len(), 1);
    lengths.pop().expect("one")
}

fn now() -> OffsetDateTime {
    datetime!(2026-12-01 09:30:00 UTC)
}

/// The largest integer canonical JSON holds exactly.
const MOST_SEQ: u64 = (1 << 53) - 1;

fn longest_tenant() -> ChainRef {
    let name = "t".repeat(TenantId::MAX_LEN);
    ChainRef::of(&TenantId::parse(&name).expect("a tenant name"))
}

fn hash() -> String {
    "ab".repeat(32)
}

#[test]
fn checkpoints_are_under_256_bytes() {
    let (signer, recorder) = signer();
    Checkpoint::sign(&signer, 1_000_000, &hash(), now()).expect("a checkpoint");
    assert_eq!(signed(&recorder), 149);
    let tenant = longest_tenant();
    Checkpoint::sign_in(&signer, &tenant, MOST_SEQ, &hash(), now()).expect("a checkpoint");
    let largest = signed(&recorder);
    assert_eq!(largest, 225);
    assert!(largest < 256);
}

/// An anchor holds two or three hashes, so it is not under 256 bytes: the largest is measured.
#[test]
fn anchors_are_under_512_bytes() {
    let (signer, recorder) = signer();
    Anchor::sign(&signer, 1_000, &hash(), 2_001, &hash(), None, None, now()).expect("an anchor");
    assert_eq!(signed(&recorder), 230);
    let tenant = longest_tenant();
    Anchor::sign_in(
        &signer,
        &tenant,
        MOST_SEQ,
        &hash(),
        MOST_SEQ,
        &hash(),
        Some(MOST_SEQ),
        Some(hash()),
        now(),
    )
    .expect("an anchor");
    let largest = signed(&recorder);
    assert_eq!(largest, 397);
    assert!(largest < 512);
}

/// The other two signatures a Postgres store asks for that have a bounded size.
#[cfg(feature = "postgres")]
#[test]
fn delivery_rows_and_key_ceilings_are_under_512_bytes() {
    use attenuo_audit::postgres::{Delivery, DeliveryKind};
    use attenuo_audit::{KeyCeiling, KEY_CEILING_V2_CONTEXT};

    let (signer, recorder) = signer();
    // A sink id is a SHA-256 in hex.
    let tenant = longest_tenant();
    Delivery::signed_in(
        &tenant,
        DeliveryKind::Checkpoint,
        MOST_SEQ,
        &hash(),
        &hash(),
        &signer,
    )
    .expect("a delivery row");
    let delivery = signed(&recorder);
    assert_eq!(delivery, 287);
    let chain = "t".repeat(TenantId::MAX_LEN);
    let payload = KeyCeiling::signing_payload_in(&chain, &signer.kid(), &[7; 32], MOST_SEQ);
    signer
        .sign(KEY_CEILING_V2_CONTEXT, &payload)
        .expect("a ceiling");
    let ceiling = signed(&recorder);
    assert_eq!(ceiling, 210);
    assert!(delivery < 512 && ceiling < 512);
}

/// The record of the digests in force, which a leader on Postgres signs, holds one SHA-256 per
/// set it enforces, and one over the digests of all tenants, which are rows of their own. So it
/// has one size for any number of tenants. The text here is as the server writes it
/// (`cluster_status`, a JSON object in name order) with every set there is; the server's own
/// tests hold its text to this size.
#[cfg(feature = "postgres")]
#[test]
fn the_record_of_the_digests_in_force_is_under_1024_bytes_for_any_number_of_tenants() {
    use std::collections::BTreeMap;

    use attenuo_audit::{InForceRecord, IN_FORCE_CONTEXT};

    let (signer, recorder) = signer();
    let size = |sets: &[&str], epoch: u64| {
        let digests: BTreeMap<&str, String> = sets.iter().map(|set| (*set, hash())).collect();
        let record = InForceRecord {
            epoch,
            seq: epoch,
            // The longest node id there is: 64 characters of its name.
            node_id: format!("{}/{}", "n".repeat(64), "0f".repeat(16)),
            digests: serde_json::to_string(&digests).expect("JSON"),
            kid: signer.kid(),
            signature: String::new(),
            recorded_at: None,
            entries: Some(BTreeMap::new()),
        };
        signer
            .sign(IN_FORCE_CONTEXT, &record.signing_payload())
            .expect("a record");
        signed(&recorder)
    };
    let mut sets = vec!["keys", "policies", "operators", "agents", "tls"];
    assert_eq!(size(&sets, 12), 591);
    sets.extend(["console_roles", "guard", "platform-keys", "tenants"]);
    let largest = size(&sets, MOST_SEQ);
    assert_eq!(largest, 937);
    assert!(largest < 1024);
}
