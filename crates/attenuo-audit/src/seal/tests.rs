//! The primitives against published vectors, and records whose ciphertext is valid but whose
//! header lies, which only the module itself can make.

use super::*;

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// RFC 5869, appendix A.3: HKDF-SHA256 with an empty salt and empty info, the salt this
/// module always uses.
#[test]
fn hkdf_matches_rfc5869_case_3() {
    let mut okm = [0u8; 42];
    hkdf_sha256(&[0x0b; 22], &[], &mut okm);
    assert_eq!(
        hex::encode(okm),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );
}

/// RFC 4231, test cases 1 and 2: HMAC-SHA256 as tags and commitments use it.
#[test]
fn hmac_matches_rfc4231() {
    let case1 = hmac::sign(&hmac_key(&[0x0b; 20]), b"Hi There");
    assert_eq!(
        hex::encode(case1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let case2 = hmac::sign(&hmac_key(b"Jefe"), b"what do ya want for nothing?");
    assert_eq!(
        hex::encode(case2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

/// The GCM specification (McGrew and Viega), test cases 13, 14 and 16: AES-256, 96-bit IV,
/// the output laid out as ciphertext then tag, as `ct` stores it.
#[test]
fn aes_gcm_matches_the_gcm_specification() {
    let zero = aead_key(&[0u8; 32]);
    let mut buf = Vec::new();
    aead_seal(&zero, [0u8; 12], &[], &mut buf);
    assert_eq!(hex::encode(&buf), "530f8afbc74536b9a963b4f1c4cb738b");

    let mut buf = vec![0u8; 16];
    aead_seal(&zero, [0u8; 12], &[], &mut buf);
    assert_eq!(
        hex::encode(&buf),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    );

    // Test case 16: the published 16-byte pattern, twice.
    let pattern = unhex("feffe9928665731c6d6a8f9467308308");
    let bytes: [u8; 32] = [pattern.clone(), pattern].concat().try_into().unwrap();
    let k16 = aead_key(&bytes);
    let nonce: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = unhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let mut buf = plaintext.clone();
    aead_seal(&k16, nonce, &aad, &mut buf);
    assert_eq!(
        hex::encode(&buf),
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
         76fc6ece0f4e1768cddf8853bb2d551b"
    );
    assert_eq!(*aead_open(&k16, nonce, &aad, &buf).unwrap(), plaintext);
    assert_eq!(
        aead_open(&k16, nonce, &aad[1..], &buf),
        Err(SealError::OpenFailed)
    );
}

fn record() -> DecisionRecord {
    serde_json::from_value(serde_json::json!({
        "id": "4f5c1f53-3b0f-4d55-9f43-1c2a8e6b7d10",
        "at": "2026-12-09T10:00:00Z",
        "kind": "decision",
        "chain_id": "lease-root",
        "decision": "deny",
        "reason": "policy_deny",
        "originating_subject": "user:alice",
        "agents": ["agent:planner", "agent:coder"],
        "chain_depth": 2,
        "chain_digest": "cd",
        "leases": ["lease-root", "lease-child"],
        "server": "github",
        "tool": "create_issue",
        "arguments_digest": "ad",
        "tenant": "acme"
    }))
    .unwrap()
}

/// Seal `record` under a header that `edit` changed: a valid ciphertext whose associated data
/// is the changed header. Opening must find that the record does not match.
fn liar(edit: impl FnOnce(&mut RecordHeader)) -> Result<DecisionRecord, SealError> {
    let (dek, _) = SealingDek::generate("acme", "d1").unwrap();
    let (ix, _) = IndexKey::generate("acme", "ix1").unwrap();
    let record = record();
    let plaintext = jcs::to_vec(&record).unwrap();
    let mut header =
        RecordHeader::for_record(&record, &plaintext, dek.id(), dek.tenant(), &ix).unwrap();
    edit(&mut header);
    let (nonce, ct) = dek.seal_raw(&header.associated_data(), &plaintext).unwrap();
    dek.open_record(&ix, &RecordEnvelope { header, nonce, ct })
}

#[test]
fn an_honest_header_opens() {
    assert_eq!(liar(|_| {}).unwrap(), record());
}

#[test]
fn every_header_member_is_checked_against_the_record() {
    let other_tag = |t: &mut String| *t = format!("{TAG_PREFIX}{}", "0".repeat(TAG_HEX_LEN));
    type Edit = Box<dyn FnOnce(&mut RecordHeader)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "id",
            Box::new(|h| h.id = "4f5c1f53-3b0f-4d55-9f43-1c2a8e6b7d11".into()),
        ),
        ("at", Box::new(|h| h.at = "2026-12-09T10:00:01Z".into())),
        ("kind", Box::new(|h| h.kind = "admin".into())),
        ("decision", Box::new(|h| h.decision = "allow".into())),
        ("reason", Box::new(|h| h.reason = "policy_allow".into())),
        ("chain_id", Box::new(|h| h.chain_id = None)),
        ("leases", Box::new(|h| h.leases.pop().map(drop).unwrap())),
        ("subject", Box::new(move |h| other_tag(&mut h.subject))),
        ("agents", Box::new(|h| h.agents.swap(0, 1))),
        ("server", Box::new(|h| h.server = h.tool.clone())),
        ("tool", Box::new(|h| h.tool = h.server.clone())),
    ];
    for (member, edit) in cases {
        assert_eq!(
            liar(edit),
            Err(SealError::HeaderMismatch),
            "member `{member}`"
        );
    }
}

#[test]
fn a_ciphertext_that_is_not_a_canonical_record_is_refused() {
    let (dek, _) = SealingDek::generate("acme", "d1").unwrap();
    let (ix, _) = IndexKey::generate("acme", "ix1").unwrap();
    let record = record();
    let mut text = jcs::to_vec(&record).unwrap();
    let header = RecordHeader::for_record(&record, &text, dek.id(), dek.tenant(), &ix).unwrap();
    // The same record with a space after the first brace: valid JSON, not canonical.
    text.insert(1, b' ');
    let (nonce, ct) = dek.seal_raw(&header.associated_data(), &text).unwrap();
    assert_eq!(
        dek.open_record(&ix, &RecordEnvelope { header, nonce, ct }),
        Err(SealError::BadPlaintext)
    );
}
