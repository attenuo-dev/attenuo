//! The published sealing vectors, `tests/vectors/sealed-v1.json` (ADR-0040, "Confirmation").
//!
//! The file is made here from fixed seeds, never by hand. Each value is computed twice: once
//! by `attenuo_audit::seal`, once by the code in this file straight from the ADR's
//! definitions (`aws-lc-rs` and RFC 8785 JSON, none of the module's code), and the two must agree
//! before the file is compared byte for byte. The file also holds envelopes that must not
//! parse and envelopes that must not open, each with the error expected.
//! `scripts/check-seal-vectors.py`, which CI runs, recomputes and checks all of it with
//! another AES-GCM and HKDF implementation and its own strict parser.
//!
//! To write the file again after a deliberate format change (refused when `CI` is set):
//! `ATTENUO_WRITE_SEAL_VECTORS=1 cargo test -p attenuo-audit --test seal_vectors`.

use std::path::PathBuf;

use attenuo_audit::seal::{
    entry_hash_sealed, Cell, Commitment, IndexKey, KeyMaterial, KeyPart, OpenOnlyDek,
    RecordEnvelope, SealError, SealingDek, TagField, ValueEnvelope,
};
use attenuo_core::{jcs, DecisionRecord};
use aws_lc_rs::{aead, hkdf, hmac};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/sealed-v1.json")
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Key bytes from a seed: SHA-256 of its UTF-8.
fn material(seed: &str) -> [u8; 32] {
    sha256(seed.as_bytes())
}

fn key_material(seed: &str) -> KeyMaterial {
    KeyMaterial::from_bytes(Zeroizing::new(material(seed)))
}

/// A nonce from a seed: the first 12 bytes of SHA-256 of its UTF-8.
fn nonce(seed: &str) -> [u8; 12] {
    sha256(seed.as_bytes())[..12].try_into().unwrap()
}

fn canonical(v: &Value) -> String {
    jcs::to_string(v).unwrap()
}

/// The name of an error variant, as the vectors write it.
fn error_name(e: &SealError) -> String {
    let debug = format!("{e:?}");
    debug.split('(').next().unwrap().to_owned()
}

// --- The ADR's definitions, written out without the module. --------------------------------

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn spec_hkdf(ikm: &[u8], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, b"")
        .extract(ikm)
        .expand(&[info.as_bytes()], Len(32))
        .unwrap()
        .fill(&mut out)
        .unwrap();
    out
}

fn spec_hmac(key: &[u8], msg: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg.as_bytes())
        .as_ref()
        .to_vec()
}

fn spec_tag_key(index: &[u8], tenant: &str, ix: &str) -> [u8; 32] {
    spec_hkdf(
        index,
        &canonical(&json!(["attenuo-index-tag-v1", tenant, ix])),
    )
}

fn spec_tag(tag_key: &[u8], field: &str, value: &str) -> String {
    let mac = spec_hmac(
        tag_key,
        &canonical(&json!(["attenuo-tag-v1", field, value])),
    );
    format!("t1:{}", hex::encode(&mac[..16]))
}

fn spec_seal(okm_aead: &[u8; 32], nonce: [u8; 12], aad: &str, plaintext: &[u8]) -> Vec<u8> {
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, okm_aead).unwrap());
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad.as_bytes()),
        &mut buf,
    )
    .unwrap();
    buf
}

/// The clear header of the record `r` under `d` and `i`, from the ADR's table.
fn spec_header(d: &DekIn, i: &IndexIn, r: &Value) -> Map<String, Value> {
    let tag_key = spec_tag_key(&material(&seed(i.seed_of)), i.tenant, i.ix);
    let mut header = Map::new();
    for clear in [
        "id", "at", "kind", "decision", "reason", "chain_id", "leases", "tenant",
    ] {
        if let Some(v) = r.get(clear) {
            header.insert(clear.into(), v.clone());
        }
    }
    header.insert("dek".into(), json!(d.dek_id));
    header.insert("ix".into(), json!(i.ix));
    header.insert("sealed".into(), json!("attenuo-sealed-record-v1"));
    let s = |name: &str| r[name].as_str().unwrap().to_owned();
    header.insert(
        "subject".into(),
        json!(spec_tag(&tag_key, "subject", &s("originating_subject"))),
    );
    header.insert(
        "server".into(),
        json!(spec_tag(&tag_key, "server", &s("server"))),
    );
    header.insert("tool".into(), json!(spec_tag(&tag_key, "tool", &s("tool"))));
    let agents: Vec<String> = r["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| spec_tag(&tag_key, "agents", a.as_str().unwrap()))
        .collect();
    header.insert("agents".into(), json!(agents));
    header
}

/// The associated data of a record with `header`.
fn spec_record_aad(header: &Map<String, Value>) -> String {
    canonical(&json!([
        "attenuo-seal-record-v1",
        Value::Object(header.clone())
    ]))
}

/// A record envelope with `header` around `plaintext`, sealed under `d` as the ADR says, with
/// no check that the plaintext is the record the header describes. The good vectors use it
/// with the honest header and plaintext; the bad ones with a header or a plaintext that only
/// a broken or hostile writer would produce.
fn spec_record_envelope(
    d: &DekIn,
    header: &Map<String, Value>,
    nonce: [u8; 12],
    plaintext: &[u8],
) -> String {
    let okm_aead = spec_hkdf(
        &material(&seed(d.seed_of)),
        &canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id])),
    );
    let ct = spec_seal(&okm_aead, nonce, &spec_record_aad(header), plaintext);
    let mut envelope = header.clone();
    envelope.insert("nonce".into(), json!(URL_SAFE_NO_PAD.encode(nonce)));
    envelope.insert("ct".into(), json!(URL_SAFE_NO_PAD.encode(&ct)));
    canonical(&Value::Object(envelope))
}

// --- Inputs. --------------------------------------------------------------------------------

struct DekIn {
    name: &'static str,
    tenant: &'static str,
    dek_id: &'static str,
    /// Whose seed the bytes come from (the same bytes under another id or tenant).
    seed_of: &'static str,
}

const ACME_DEK_ID: &str = "6c1f0e9d-2b3a-4c5d-8e7f-a0b1c2d3e4f5";

const DEKS: [DekIn; 5] = [
    DekIn {
        name: "dek-default",
        tenant: "default",
        dek_id: "0b7e3c2a-5f61-4d0e-8a43-9c1d2e3f4a5b",
        seed_of: "dek-default",
    },
    DekIn {
        name: "dek-acme",
        tenant: "acme",
        dek_id: ACME_DEK_ID,
        seed_of: "dek-acme",
    },
    // Other bytes under acme's DEK id.
    DekIn {
        name: "dek-acme-other",
        tenant: "acme",
        dek_id: ACME_DEK_ID,
        seed_of: "dek-acme-other",
    },
    // acme's bytes under another id.
    DekIn {
        name: "dek-acme-2",
        tenant: "acme",
        dek_id: "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
        seed_of: "dek-acme",
    },
    // acme's bytes and id under another tenant.
    DekIn {
        name: "dek-beta",
        tenant: "beta",
        dek_id: ACME_DEK_ID,
        seed_of: "dek-acme",
    },
];

struct IndexIn {
    name: &'static str,
    tenant: &'static str,
    ix: &'static str,
    seed_of: &'static str,
}

const INDEXES: [IndexIn; 5] = [
    IndexIn {
        name: "ix-default",
        tenant: "default",
        ix: "ix-2026-12",
        seed_of: "ix-default",
    },
    IndexIn {
        name: "ix-acme",
        tenant: "acme",
        ix: "ix-2026-12",
        seed_of: "ix-acme",
    },
    // acme's index bytes under the next epoch's id.
    IndexIn {
        name: "ix-acme-2",
        tenant: "acme",
        ix: "ix-2027-01",
        seed_of: "ix-acme",
    },
    // acme's index bytes and id under another tenant.
    IndexIn {
        name: "ix-beta",
        tenant: "beta",
        ix: "ix-2026-12",
        seed_of: "ix-acme",
    },
    // Other bytes under acme's index id.
    IndexIn {
        name: "ix-acme-other",
        tenant: "acme",
        ix: "ix-2026-12",
        seed_of: "ix-acme-other",
    },
];

fn records() -> Vec<(&'static str, &'static str, Value)> {
    vec![
        (
            "dek-default",
            "ix-default",
            json!({
                "id": "2f1d6c3e-8b4a-4e5f-9a1b-0c2d3e4f5a6b",
                "at": "2026-12-09T10:00:00Z",
                "kind": "decision",
                "chain_id": "7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e",
                "decision": "deny",
                "reason": "policy_deny",
                "originating_subject": "user:alice",
                "agents": ["spiffe://example.test/planner", "spiffe://example.test/coder"],
                "chain_depth": 2,
                "chain_digest": hex::encode(sha256(b"vector chain digest")),
                "leases": ["7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e", "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"],
                "server": "github",
                "tool": "create_issue",
                "arguments_digest": hex::encode(sha256(b"vector arguments")),
                "session_id": "session-1",
                "policy_ids": ["deny-writes"]
            }),
        ),
        (
            "dek-acme",
            "ix-acme",
            json!({
                "id": "5e4d3c2b-1a09-4f8e-9d7c-6b5a49382716",
                "at": "2026-12-09T10:00:01.5Z",
                "kind": "decision",
                "decision": "allow",
                "reason": "policy_allow",
                "originating_subject": "user:bob",
                "agents": ["spiffe://example.test/reader"],
                "chain_depth": 1,
                "chain_digest": "",
                "leases": [],
                "server": "files",
                "tool": "r\u{e9}sum\u{e9}.read",
                "arguments_digest": "",
                "session_id": "s\u{7}1",
                "tenant": "acme"
            }),
        ),
    ]
}

struct ValueIn {
    dek: &'static str,
    table: &'static str,
    column: &'static str,
    row_key: Vec<Value>,
    plaintext: &'static str,
}

fn values() -> Vec<ValueIn> {
    vec![
        ValueIn {
            dek: "dek-acme",
            table: "approvals",
            column: "arguments",
            row_key: vec![json!("3c2b1a09-8f7e-4d6c-9b5a-493827161504")],
            plaintext: r#"{"repo":"acme/site","title":"fix"}"#,
        },
        ValueIn {
            dek: "dek-default",
            table: "notice_outbox",
            column: "body",
            row_key: vec![json!(42)],
            plaintext: "notice body",
        },
        ValueIn {
            dek: "dek-acme",
            table: "hop_limits",
            column: "limits",
            row_key: vec![json!("9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"), json!(3)],
            plaintext: "",
        },
        // Integer row keys at the bounds, which open: only beyond them is refused.
        ValueIn {
            dek: "dek-acme",
            table: "notice_outbox",
            column: "body",
            row_key: vec![json!(9_007_199_254_740_992_i64)],
            plaintext: "at plus 2^53",
        },
        ValueIn {
            dek: "dek-acme",
            table: "notice_outbox",
            column: "body",
            row_key: vec![json!(-9_007_199_254_740_992_i64)],
            plaintext: "at minus 2^53",
        },
        // A stored connection: who it is of, beside the tag above, and what the provider gave.
        ValueIn {
            dek: "dek-acme",
            table: "user_connections",
            column: "user_info",
            row_key: vec![json!("00112233445566778899aabbccddeeff")],
            plaintext: r#"{"issuer":"https://idp.example.test","ix":"ix-2026-12","provider":"github","user_key":"alice"}"#,
        },
        ValueIn {
            dek: "dek-acme",
            table: "user_connections",
            column: "credential",
            row_key: vec![json!("00112233445566778899aabbccddeeff")],
            plaintext: r#"{"data":{"scope":"repo"},"kind":"refresh_token","provider":"github","token":"not a real one"}"#,
        },
    ]
}

fn dek_in(name: &str) -> &'static DekIn {
    DEKS.iter().find(|d| d.name == name).unwrap()
}

fn index_in(name: &str) -> &'static IndexIn {
    INDEXES.iter().find(|i| i.name == name).unwrap()
}

fn seed(name: &str) -> String {
    format!("attenuo seal vector {name}")
}

/// The module's key for `d`, taking `nonces` in order.
fn module_dek(d: &DekIn, nonces: Vec<[u8; 12]>) -> SealingDek {
    SealingDek::with_fixed_nonces(d.tenant, d.dek_id, key_material(&seed(d.seed_of)), nonces)
        .unwrap()
}

fn module_index(i: &IndexIn) -> IndexKey {
    IndexKey::fixed_for_tests(i.tenant, i.ix, key_material(&seed(i.seed_of))).unwrap()
}

fn row_parts(row: &[Value]) -> Vec<KeyPart<'_>> {
    row.iter()
        .map(|k| match k {
            Value::String(s) => KeyPart::Text(s),
            n => KeyPart::Int(n.as_i64().unwrap()),
        })
        .collect()
}

/// Build the whole vector file, checking the module against the definitions on the way.
fn build() -> Value {
    let mut deks = Vec::new();
    for d in &DEKS {
        let m = material(&seed(d.seed_of));
        let info_aead = canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id]));
        let info_commit = canonical(&json!(["attenuo-dek-commit-v1", d.tenant, d.dek_id]));
        let okm_aead = spec_hkdf(&m, &info_aead);
        let okm_commit = spec_hkdf(&m, &info_commit);
        let commitment = hex::encode(spec_hmac(&okm_commit, &info_commit));
        assert_eq!(
            module_dek(d, vec![]).commitment().to_string(),
            commitment,
            "{}",
            d.name
        );
        deks.push(json!({
            "name": d.name,
            "tenant": d.tenant,
            "dek_id": d.dek_id,
            "seed": seed(d.seed_of),
            "hkdf_info_aead": info_aead,
            "okm_aead": hex::encode(okm_aead),
            "hkdf_info_commit": info_commit,
            "okm_commit": hex::encode(okm_commit),
            "commitment": commitment,
        }));
    }

    let mut indexes = Vec::new();
    for i in &INDEXES {
        let m = material(&seed(i.seed_of));
        let info_tag = canonical(&json!(["attenuo-index-tag-v1", i.tenant, i.ix]));
        let info_commit = canonical(&json!(["attenuo-index-commit-v1", i.tenant, i.ix]));
        let okm_tag = spec_tag_key(&m, i.tenant, i.ix);
        let okm_commit = spec_hkdf(&m, &info_commit);
        let commitment = hex::encode(spec_hmac(&okm_commit, &info_commit));
        let module = module_index(i);
        assert_eq!(module.commitment().to_string(), commitment, "{}", i.name);
        let mut tags = Vec::new();
        for (field, f, value) in [
            ("subject", TagField::Subject, "user:alice"),
            ("agents", TagField::Agents, "spiffe://example.test/planner"),
            ("server", TagField::Server, "github"),
            ("tool", TagField::Tool, "r\u{e9}sum\u{e9}.read"),
            ("tool", TagField::Tool, ""),
            (
                "call_hash",
                TagField::CallHash,
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            ),
            ("call_hash", TagField::CallHash, ""),
            // The user of a stored connection: the canonical JSON array of issuer and user key.
            (
                "user_tag",
                TagField::User,
                r#"["https://idp.example.test","alice"]"#,
            ),
            // The same letters, with the place where the issuer ends one further on.
            ("user_tag", TagField::User, r#"["a","bc"]"#),
            ("user_tag", TagField::User, r#"["ab","c"]"#),
        ] {
            let tag = spec_tag(&okm_tag, field, value);
            assert_eq!(module.tag(f, value), tag);
            tags.push(json!({"field": field, "value": value, "tag": tag}));
        }
        indexes.push(json!({
            "name": i.name,
            "tenant": i.tenant,
            "ix": i.ix,
            "seed": seed(i.seed_of),
            "hkdf_info_tag": info_tag,
            "okm_tag": hex::encode(okm_tag),
            "hkdf_info_commit": info_commit,
            "okm_commit": hex::encode(okm_commit),
            "commitment": commitment,
            "tags": tags,
        }));
    }

    let mut out_records = Vec::new();
    for (n, (dek_name, index_name, record_json)) in records().into_iter().enumerate() {
        let d = dek_in(dek_name);
        let i = index_in(index_name);
        let nonce_seed = format!("attenuo seal vector record {n}");
        let nonce = nonce(&nonce_seed);
        let record: DecisionRecord = serde_json::from_value(record_json.clone()).unwrap();
        let plaintext = canonical(&serde_json::to_value(&record).unwrap());

        // The header, from the ADR's table, and the envelope around it.
        let header = spec_header(d, i, &record_json);
        let aad = spec_record_aad(&header);
        let envelope = spec_record_envelope(d, &header, nonce, plaintext.as_bytes());

        // The module agrees.
        let module = module_dek(d, vec![nonce]);
        let index = module_index(i);
        let sealed = module.seal_record(&index, &record).unwrap();
        assert_eq!(
            String::from_utf8(sealed.header().associated_data()).unwrap(),
            aad
        );
        assert_eq!(sealed.to_json(), envelope, "record {n}");

        let seq = 7 + n as u64;
        let prev_hash = hex::encode(sha256(format!("attenuo seal vector prev {n}").as_bytes()));
        let framed = format!(
            "[\"attenuo-audit-entry-v3\",{seq},{},{envelope}]",
            canonical(&json!(prev_hash))
        );
        let entry_hash = hex::encode(sha256(framed.as_bytes()));
        assert_eq!(entry_hash_sealed(seq, &prev_hash, &sealed), entry_hash);

        out_records.push(json!({
            "dek": dek_name,
            "index": index_name,
            "nonce_seed": nonce_seed,
            "nonce": hex::encode(nonce),
            "record": serde_json::to_value(&record).unwrap(),
            "plaintext": plaintext,
            "aad": aad,
            "envelope": envelope,
            "seq": seq,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }));
    }

    let mut out_values = Vec::new();
    for (n, v) in values().into_iter().enumerate() {
        let d = dek_in(v.dek);
        let nonce_seed = format!("attenuo seal vector value {n}");
        let nonce = nonce(&nonce_seed);
        let mut parts = vec![
            json!("attenuo-seal-value-v1"),
            json!(d.tenant),
            json!(v.table),
            json!(v.column),
        ];
        parts.extend(v.row_key.iter().cloned());
        parts.push(json!(d.dek_id));
        let aad = canonical(&Value::Array(parts));
        let okm_aead = spec_hkdf(
            &material(&seed(d.seed_of)),
            &canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id])),
        );
        let ct = spec_seal(&okm_aead, nonce, &aad, v.plaintext.as_bytes());
        let envelope = canonical(&json!({
            "ct": URL_SAFE_NO_PAD.encode(&ct),
            "dek": d.dek_id,
            "nonce": URL_SAFE_NO_PAD.encode(nonce),
            "sealed": "attenuo-sealed-value-v1",
        }));

        let row = row_parts(&v.row_key);
        let cell = Cell {
            tenant: d.tenant,
            table: v.table,
            column: v.column,
            row_key: &row,
        };
        assert_eq!(
            String::from_utf8(cell.associated_data(d.dek_id)).unwrap(),
            aad
        );
        let module = module_dek(d, vec![nonce]);
        let sealed = module.seal_value(&cell, v.plaintext.as_bytes()).unwrap();
        assert_eq!(sealed.to_json(), envelope, "value {n}");

        out_values.push(json!({
            "dek": v.dek,
            "nonce_seed": nonce_seed,
            "nonce": hex::encode(nonce),
            "tenant": d.tenant,
            "table": v.table,
            "column": v.column,
            "row_key": v.row_key,
            "plaintext": v.plaintext,
            "aad": aad,
            "envelope": envelope,
        }));
    }

    let record_default = out_records[0]["envelope"].as_str().unwrap().to_owned();
    let record_acme = out_records[1]["envelope"].as_str().unwrap().to_owned();
    let value_acme = out_values[0]["envelope"].as_str().unwrap().to_owned();
    let value_empty = out_values[2]["envelope"].as_str().unwrap().to_owned();
    let must_not_parse = must_not_parse(&record_acme, &record_default, &value_acme, &value_empty);
    let must_not_open = must_not_open(
        &record_acme,
        &record_default,
        &out_records[1]["record"],
        &value_acme,
        &deks,
    );

    json!({
        "format": "attenuo-seal-vectors-v1",
        "about": [
            "Test vectors for sealed records and values (ADR-0040). Made by crates/attenuo-audit/tests/seal_vectors.rs; do not edit by hand. scripts/check-seal-vectors.py checks them with another implementation.",
            "Key bytes are SHA-256 of the UTF-8 seed. A nonce is the first 12 bytes of SHA-256 of the UTF-8 nonce seed.",
            "Every JSON text below (infos, aad, plaintext, envelope) is RFC 8785 canonical JSON. Binary values are lowercase hex here and base64url without padding inside envelopes.",
            "okm_aead, okm_commit and okm_tag are HKDF-SHA256 outputs (empty salt, 32 bytes) of the key bytes with the given info.",
            "A commitment is HMAC-SHA256 under okm_commit of hkdf_info_commit. A tag is t1: and the first 16 bytes, in hex, of HMAC-SHA256 under okm_tag of [\"attenuo-tag-v1\", field, value].",
            "ct is AES-256-GCM under okm_aead with the nonce and aad, ciphertext then 16-byte tag. entry_hash is SHA-256 of [\"attenuo-audit-entry-v3\", seq, prev_hash, envelope].",
            "must_not_parse: texts a strict parser refuses, with the error. must_not_open: envelopes that parse but must not open with the named keys (and, when given, that commitment) for the given cell, with the error."
        ],
        "deks": deks,
        "indexes": indexes,
        "records": out_records,
        "values": out_values,
        "must_not_parse": must_not_parse,
        "must_not_open": must_not_open,
    })
}

/// `envelope` with `edit` applied to its members, written canonically again.
fn edited(envelope: &str, edit: impl FnOnce(&mut Map<String, Value>)) -> String {
    let mut v: Value = serde_json::from_str(envelope).unwrap();
    edit(v.as_object_mut().unwrap());
    canonical(&v)
}

fn b64_edit(text: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
    f(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn member(envelope: &str, name: &str) -> String {
    let v: Value = serde_json::from_str(envelope).unwrap();
    v[name].as_str().unwrap().to_owned()
}

fn set(name: &'static str, value: Value) -> impl FnOnce(&mut Map<String, Value>) {
    move |m| {
        m.insert(name.into(), value);
    }
}

/// The same members, the first moved to the end: valid JSON, not canonical.
fn reordered(envelope: &str) -> String {
    let v: Map<String, Value> = serde_json::from_str(envelope).unwrap();
    let mut members: Vec<String> = v
        .iter()
        .map(|(k, val)| format!("{}:{}", canonical(&json!(k)), canonical(val)))
        .collect();
    members.sort();
    members.rotate_left(1);
    format!("{{{}}}", members.join(","))
}

fn parse_error(kind: &str, text: &str) -> String {
    let got = if kind == "record" {
        RecordEnvelope::parse(text).map(|_| ())
    } else {
        ValueEnvelope::parse(text).map(|_| ())
    };
    error_name(&got.expect_err("a must_not_parse text parsed"))
}

fn must_not_parse(record: &str, record_default: &str, value: &str, value_empty: &str) -> Value {
    let ct = member(record, "ct");
    let nonce = member(record, "nonce");
    let ct_bytes = URL_SAFE_NO_PAD.decode(&ct).unwrap();
    // The 16-byte ciphertext of the empty value: its last base64 character has 4 unused bits.
    let empty_ct = member(value_empty, "ct");
    assert_eq!(URL_SAFE_NO_PAD.decode(&empty_ct).unwrap().len(), 16);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = *empty_ct.as_bytes().last().unwrap();
    let pos = alphabet.iter().position(|&c| c == last).unwrap();
    let noisy_ct = format!(
        "{}{}",
        &empty_ct[..empty_ct.len() - 1],
        alphabet[pos ^ 1] as char
    );
    let std_ct = STANDARD.encode(&ct_bytes).trim_end_matches('=').to_owned();
    assert_ne!(
        std_ct, ct,
        "the record ciphertext has a - or _ in base64url"
    );
    let subject = member(record, "subject");

    let cases: Vec<(&str, &str, String, &str)> = vec![
        ("not JSON", "record", "{".into(), "Malformed"),
        ("an array", "record", "[]".into(), "Malformed"),
        (
            "a member repeated",
            "record",
            record.replacen("{\"agents\"", "{\"reason\":\"policy_deny\",\"agents\"", 1),
            "NotCanonical",
        ),
        (
            "whitespace",
            "record",
            serde_json::to_string_pretty(&serde_json::from_str::<Value>(record).unwrap()).unwrap(),
            "NotCanonical",
        ),
        (
            "a trailing space",
            "record",
            format!("{record} "),
            "NotCanonical",
        ),
        (
            "members out of order",
            "record",
            reordered(record),
            "NotCanonical",
        ),
        (
            "an extra member",
            "record",
            edited(record, set("extra", json!(1))),
            "Malformed",
        ),
        (
            "a member missing",
            "record",
            edited(record, |m| {
                m.remove("reason");
            }),
            "Malformed",
        ),
        (
            "no sealed member",
            "record",
            edited(record, |m| {
                m.remove("sealed");
            }),
            "Malformed",
        ),
        (
            "another version",
            "record",
            edited(record, set("sealed", json!("attenuo-sealed-record-v2"))),
            "UnknownFormat",
        ),
        (
            "a value envelope",
            "record",
            value.to_owned(),
            "UnknownFormat",
        ),
        (
            "a record envelope",
            "value",
            record.to_owned(),
            "UnknownFormat",
        ),
        (
            "a number for a string",
            "record",
            edited(record, set("reason", json!(1))),
            "Malformed",
        ),
        (
            "chain_id null",
            "record",
            edited(record_default, set("chain_id", Value::Null)),
            "NotCanonical",
        ),
        (
            "tenant default",
            "record",
            edited(record, set("tenant", json!("default"))),
            "Malformed",
        ),
        (
            "tenant not a name",
            "record",
            edited(record, set("tenant", json!("Acme"))),
            "Malformed",
        ),
        (
            "uppercase tag hex",
            "record",
            edited(
                record,
                set(
                    "subject",
                    json!(format!("t1:{}", subject[3..].to_uppercase())),
                ),
            ),
            "Malformed",
        ),
        (
            "a short tag",
            "record",
            edited(record, set("tool", json!("t1:00"))),
            "Malformed",
        ),
        (
            "a tag without prefix",
            "record",
            edited(record, set("server", json!(subject[3..].to_owned()))),
            "Malformed",
        ),
        (
            "a bad key id",
            "record",
            edited(record, set("dek", json!("a:b"))),
            "Malformed",
        ),
        (
            "ct with padding",
            "record",
            edited(record, set("ct", json!(format!("{ct}=")))),
            "Malformed",
        ),
        (
            "ct in standard base64",
            "record",
            edited(record, set("ct", json!(std_ct))),
            "Malformed",
        ),
        (
            "ct with unused bits set",
            "value",
            edited(value_empty, set("ct", json!(noisy_ct))),
            "Malformed",
        ),
        (
            "nonce of 11 bytes",
            "record",
            edited(
                record,
                set(
                    "nonce",
                    json!(b64_edit(&nonce, |b| {
                        b.pop();
                    })),
                ),
            ),
            "Malformed",
        ),
        (
            "nonce of 13 bytes",
            "record",
            edited(record, set("nonce", json!(b64_edit(&nonce, |b| b.push(0))))),
            "Malformed",
        ),
        (
            "ct shorter than a tag",
            "record",
            edited(record, set("ct", json!(b64_edit(&ct, |b| b.truncate(15))))),
            "Malformed",
        ),
        (
            "an escaped lone surrogate",
            "record",
            record.replacen("\"policy_allow\"", "\"\\ud800\"", 1),
            "Malformed",
        ),
        (
            "a byte order mark",
            "record",
            format!("\u{feff}{record}"),
            "Malformed",
        ),
        (
            "trailing bytes",
            "record",
            format!("{record}{{}}"),
            "Malformed",
        ),
        (
            "tenant with the reserved prefix",
            "record",
            edited(record, set("tenant", json!("attenuo-acme"))),
            "Malformed",
        ),
        (
            "tenant of 41 characters",
            "record",
            edited(record, set("tenant", json!("a".repeat(41)))),
            "Malformed",
        ),
        (
            "tenant starting with a digit",
            "record",
            edited(record, set("tenant", json!("1acme"))),
            "Malformed",
        ),
        (
            "a key id of 65 characters",
            "record",
            edited(record, set("dek", json!("a".repeat(65)))),
            "Malformed",
        ),
        (
            "an agent that is not a string",
            "record",
            edited(record, set("agents", json!([1]))),
            "Malformed",
        ),
        (
            "a lease that is not a string",
            "record",
            edited(record, set("leases", json!([1]))),
            "Malformed",
        ),
        (
            "value: an extra member",
            "value",
            edited(value, set("x", json!(1))),
            "Malformed",
        ),
        (
            "value: dek missing",
            "value",
            edited(value, |m| {
                m.remove("dek");
            }),
            "Malformed",
        ),
        (
            "value: whitespace",
            "value",
            format!(" {value}"),
            "NotCanonical",
        ),
        (
            "value: another version",
            "value",
            edited(value, set("sealed", json!("attenuo-sealed-value-v2"))),
            "UnknownFormat",
        ),
    ];
    let mut out = Vec::new();
    for (name, kind, text, want) in cases {
        let got = parse_error(kind, &text);
        assert_eq!(got, want, "{name}");
        out.push(json!({"name": name, "kind": kind, "text": text, "error": want}));
    }
    Value::Array(out)
}

fn must_not_open(
    record: &str,
    record_default: &str,
    record_json: &Value,
    value: &str,
    deks: &[Value],
) -> Value {
    let commitment_of = |name: &str| {
        deks.iter().find(|d| d["name"] == name).unwrap()["commitment"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let ct = member(record, "ct");
    let nonce = member(record, "nonce");
    let acme_ix2 = index_in("ix-acme-2").ix;
    let dek2 = dek_in("dek-acme-2").dek_id;
    let other_tag = spec_tag(&[0u8; 32], "tool", "other");

    struct Case {
        name: &'static str,
        envelope: String,
        dek: &'static str,
        index: &'static str,
        commitment: Option<String>,
        want: &'static str,
    }
    let rec = |name, envelope, dek, index, want| Case {
        name,
        envelope,
        dek,
        index,
        commitment: None,
        want,
    };
    let mut cases = vec![
        rec(
            "id changed",
            edited(
                record,
                set("id", json!("5e4d3c2b-1a09-4f8e-9d7c-6b5a49382717")),
            ),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "at changed",
            edited(record, set("at", json!("2026-12-09T10:00:02Z"))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "kind changed",
            edited(record, set("kind", json!("admin"))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "decision changed",
            edited(record, set("decision", json!("deny"))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "reason changed",
            edited(record, set("reason", json!("policy_deny"))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "chain_id added",
            edited(
                record,
                set("chain_id", json!("7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e")),
            ),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "chain_id removed",
            edited(record_default, |m| {
                m.remove("chain_id");
            }),
            "dek-default",
            "ix-default",
            "OpenFailed",
        ),
        rec(
            "leases changed",
            edited(
                record,
                set("leases", json!(["7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e"])),
            ),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "subject changed",
            edited(record, set("subject", json!(other_tag))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "agents changed",
            edited(record, set("agents", json!([]))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "server changed",
            edited(record, set("server", json!(other_tag))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "tool changed",
            edited(record, set("tool", json!(other_tag))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "tenant changed",
            edited(record, set("tenant", json!("beta"))),
            "dek-acme",
            "ix-acme",
            "WrongTenant",
        ),
        rec(
            "tenant removed",
            edited(record, |m| {
                m.remove("tenant");
            }),
            "dek-acme",
            "ix-acme",
            "WrongTenant",
        ),
        rec(
            "dek changed, opened with that id on the same bytes",
            edited(record, set("dek", json!(dek2))),
            "dek-acme-2",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "dek changed, opened with the original key",
            edited(record, set("dek", json!(dek2))),
            "dek-acme",
            "ix-acme",
            "WrongDek",
        ),
        rec(
            "ix changed, opened with that id on the same bytes",
            edited(record, set("ix", json!(acme_ix2))),
            "dek-acme",
            "ix-acme-2",
            "OpenFailed",
        ),
        rec(
            "ix changed, opened with the original index key",
            edited(record, set("ix", json!(acme_ix2))),
            "dek-acme",
            "ix-acme",
            "WrongIndexKey",
        ),
        rec(
            "nonce changed",
            edited(record, set("nonce", json!(b64_edit(&nonce, |b| b[0] ^= 1)))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "ct changed",
            edited(record, set("ct", json!(b64_edit(&ct, |b| b[0] ^= 1)))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "tag changed",
            edited(
                record,
                set("ct", json!(b64_edit(&ct, |b| *b.last_mut().unwrap() ^= 1))),
            ),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "ct truncated",
            edited(
                record,
                set(
                    "ct",
                    json!(b64_edit(&ct, |b| {
                        b.pop();
                    })),
                ),
            ),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "ct extended",
            edited(record, set("ct", json!(b64_edit(&ct, |b| b.push(0))))),
            "dek-acme",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "another key with the same id",
            record.to_owned(),
            "dek-acme-other",
            "ix-acme",
            "OpenFailed",
        ),
        rec(
            "another index key with the same id",
            record.to_owned(),
            "dek-acme",
            "ix-acme-other",
            "HeaderMismatch",
        ),
        rec(
            "keys of another tenant",
            record.to_owned(),
            "dek-beta",
            "ix-beta",
            "WrongTenant",
        ),
        rec(
            "index key of another tenant",
            record.to_owned(),
            "dek-acme",
            "ix-beta",
            "WrongTenant",
        ),
    ];
    cases.push(Case {
        name: "another key's commitment",
        envelope: record.to_owned(),
        dek: "dek-acme",
        index: "ix-acme",
        commitment: Some(commitment_of("dek-acme-other")),
        want: "CommitmentMismatch",
    });
    for (name, commitment) in [
        ("a commitment not in hex", "z".repeat(64)),
        (
            "a commitment in uppercase hex",
            commitment_of("dek-acme").to_uppercase(),
        ),
    ] {
        cases.push(Case {
            name,
            envelope: record.to_owned(),
            dek: "dek-acme",
            index: "ix-acme",
            commitment: Some(commitment),
            want: "Invalid",
        });
    }

    // Ciphertexts made with the right keys whose header or plaintext lies: only a broken or
    // hostile writer makes them, and opening must find it after AES-GCM succeeds.
    let liar_d = dek_in("dek-acme");
    let liar_i = index_in("ix-acme");
    let honest = spec_header(liar_d, liar_i, record_json);
    let plaintext = canonical(record_json);
    let liar = |name: &str, header: &Map<String, Value>, plaintext: &[u8]| {
        spec_record_envelope(
            liar_d,
            header,
            self::nonce(&format!("attenuo seal vector liar {name}")),
            plaintext,
        )
    };
    let lying_headers: Vec<(&'static str, &'static str, Value)> = vec![
        (
            "header lies: id",
            "id",
            json!("5e4d3c2b-1a09-4f8e-9d7c-6b5a49382717"),
        ),
        ("header lies: at", "at", json!("2026-12-09T10:00:02Z")),
        ("header lies: kind", "kind", json!("admin")),
        ("header lies: decision", "decision", json!("deny")),
        ("header lies: reason", "reason", json!("policy_deny")),
        (
            "header lies: chain_id",
            "chain_id",
            json!("7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e"),
        ),
        (
            "header lies: leases",
            "leases",
            json!(["7a0c9e1d-3b2f-4a5c-8d6e-1f2a3b4c5d6e"]),
        ),
    ];
    for (name, member, value) in lying_headers {
        let mut header = honest.clone();
        assert_ne!(header.get(member), Some(&value), "{name}");
        header.insert(member.into(), value);
        cases.push(rec(
            name,
            liar(name, &header, plaintext.as_bytes()),
            "dek-acme",
            "ix-acme",
            "HeaderMismatch",
        ));
    }
    let with = |edit: &dyn Fn(&mut Map<String, Value>)| {
        let mut r = record_json.as_object().unwrap().clone();
        edit(&mut r);
        canonical(&Value::Object(r)).into_bytes()
    };
    let not_utf8 = {
        let text = plaintext.replacen("\"files\"", "\"fi\u{ff}les\"", 1);
        assert_ne!(text, plaintext);
        let mut bytes = text.into_bytes();
        let at = bytes.windows(2).position(|w| w == [0xc3, 0xbf]).unwrap();
        bytes.splice(at..at + 2, [0xff]);
        bytes
    };
    let bad_plaintexts: Vec<(&'static str, Vec<u8>)> = vec![
        ("plaintext not UTF-8", not_utf8),
        ("plaintext not JSON", b"not json".to_vec()),
        ("plaintext not an object", b"[]".to_vec()),
        (
            "plaintext lacking originating_subject",
            with(&|r| {
                r.remove("originating_subject");
            }),
        ),
        (
            "plaintext with a member unknown to a record",
            with(&|r| {
                r.insert("extra".into(), json!(1));
            }),
        ),
        ("plaintext not canonical", {
            let mut b = plaintext.clone().into_bytes();
            b.insert(1, b' ');
            b
        }),
        (
            "plaintext with a member repeated",
            plaintext.replacen("{", "{\"agents\":[],", 1).into_bytes(),
        ),
        (
            "plaintext with an escaped lone surrogate",
            plaintext
                .replacen("\"policy_allow\"", "\"\\ud800\"", 1)
                .into_bytes(),
        ),
    ];
    for (name, bytes) in bad_plaintexts {
        assert_ne!(bytes, plaintext.as_bytes(), "{name}");
        cases.push(rec(
            name,
            liar(name, &honest, &bytes),
            "dek-acme",
            "ix-acme",
            "BadPlaintext",
        ));
    }

    let mut out = Vec::new();
    for c in cases {
        let got = open_record_case(&c.envelope, c.dek, c.index, c.commitment.as_deref());
        assert_eq!(got, c.want, "{}", c.name);
        let mut entry = json!({
            "name": c.name,
            "kind": "record",
            "envelope": c.envelope,
            "dek": c.dek,
            "index": c.index,
            "error": c.want,
        });
        if let Some(commitment) = c.commitment {
            entry["commitment"] = json!(commitment);
        }
        out.push(entry);
    }

    let cell = |tenant: &str, table: &str, column: &str, row: Value| json!({"tenant": tenant, "table": table, "column": column, "row_key": row});
    let base_row = json!(["3c2b1a09-8f7e-4d6c-9b5a-493827161504"]);
    let value_cases: Vec<(&str, String, &str, Value, &str)> = vec![
        (
            "value: tenant changed",
            value.to_owned(),
            "dek-acme",
            cell("beta", "approvals", "arguments", base_row.clone()),
            "WrongTenant",
        ),
        (
            "value: the same bytes and id under another tenant",
            value.to_owned(),
            "dek-beta",
            cell("beta", "approvals", "arguments", base_row.clone()),
            "OpenFailed",
        ),
        (
            "value: table changed",
            value.to_owned(),
            "dek-acme",
            cell("acme", "notice_outbox", "arguments", base_row.clone()),
            "OpenFailed",
        ),
        (
            "value: column changed",
            value.to_owned(),
            "dek-acme",
            cell("acme", "approvals", "untrusted_args", base_row.clone()),
            "OpenFailed",
        ),
        (
            "value: row key changed",
            value.to_owned(),
            "dek-acme",
            cell(
                "acme",
                "approvals",
                "arguments",
                json!(["3c2b1a09-8f7e-4d6c-9b5a-493827161505"]),
            ),
            "OpenFailed",
        ),
        (
            "value: a row key part added",
            value.to_owned(),
            "dek-acme",
            cell(
                "acme",
                "approvals",
                "arguments",
                json!(["3c2b1a09-8f7e-4d6c-9b5a-493827161504", 0]),
            ),
            "OpenFailed",
        ),
        (
            "value: dek changed, opened with that id on the same bytes",
            edited(value, set("dek", json!(dek2))),
            "dek-acme-2",
            cell("acme", "approvals", "arguments", base_row.clone()),
            "OpenFailed",
        ),
        (
            "value: another key with the same id",
            value.to_owned(),
            "dek-acme-other",
            cell("acme", "approvals", "arguments", base_row.clone()),
            "OpenFailed",
        ),
        (
            "value: an integer row key over 2^53",
            value.to_owned(),
            "dek-acme",
            cell(
                "acme",
                "approvals",
                "arguments",
                json!([9_007_199_254_740_993_i64]),
            ),
            "Invalid",
        ),
        (
            "value: an integer row key under -2^53",
            value.to_owned(),
            "dek-acme",
            cell(
                "acme",
                "approvals",
                "arguments",
                json!([-9_007_199_254_740_993_i64]),
            ),
            "Invalid",
        ),
        (
            "value: a bad table name",
            value.to_owned(),
            "dek-acme",
            cell("acme", "Approvals", "arguments", base_row.clone()),
            "Invalid",
        ),
        (
            "value: a bad column name",
            value.to_owned(),
            "dek-acme",
            cell("acme", "approvals", "arguments-x", base_row.clone()),
            "Invalid",
        ),
        (
            "value: no row key",
            value.to_owned(),
            "dek-acme",
            cell("acme", "approvals", "arguments", json!([])),
            "Invalid",
        ),
    ];
    for (name, envelope, dek, cell, want) in value_cases {
        let got = open_value_case(&envelope, dek, &cell);
        assert_eq!(got, want, "{name}");
        out.push(json!({
            "name": name,
            "kind": "value",
            "envelope": envelope,
            "dek": dek,
            "cell": cell,
            "error": want,
        }));
    }
    Value::Array(out)
}

fn open_only(dek: &str, commitment: Option<&str>) -> Result<OpenOnlyDek, SealError> {
    let d = dek_in(dek);
    let own = module_dek(d, vec![]).commitment();
    let commitment = match commitment {
        Some(c) => Commitment::parse(c)?,
        None => own,
    };
    OpenOnlyDek::new(
        d.tenant,
        d.dek_id,
        key_material(&seed(d.seed_of)),
        &commitment,
    )
}

fn open_record_case(envelope: &str, dek: &str, index: &str, commitment: Option<&str>) -> String {
    let result = open_only(dek, commitment).and_then(|key| {
        let envelope = RecordEnvelope::parse(envelope).expect("a must_not_open envelope parses");
        key.open_record(&module_index(index_in(index)), &envelope)
            .map(|_| ())
    });
    error_name(&result.expect_err("a must_not_open envelope opened"))
}

fn open_value_case(envelope: &str, dek: &str, cell: &Value) -> String {
    let row = row_parts(cell["row_key"].as_array().unwrap());
    let c = Cell {
        tenant: cell["tenant"].as_str().unwrap(),
        table: cell["table"].as_str().unwrap(),
        column: cell["column"].as_str().unwrap(),
        row_key: &row,
    };
    let result = open_only(dek, None).and_then(|key| {
        let envelope = ValueEnvelope::parse(envelope).expect("a must_not_open envelope parses");
        key.open_value(&c, &envelope).map(|_| ())
    });
    error_name(&result.expect_err("a must_not_open envelope opened"))
}

#[test]
fn the_vector_file_is_what_the_seeds_give() {
    // Members in canonical (sorted) order whether or not `serde_json` keeps insertion order
    // in this build.
    let sorted: Value = serde_json::from_str(&canonical(&build())).unwrap();
    let text = serde_json::to_string_pretty(&sorted).unwrap() + "\n";
    let path = vectors_path();
    if std::env::var_os("ATTENUO_WRITE_SEAL_VECTORS").is_some() {
        assert!(
            std::env::var_os("CI").is_none(),
            "the vector file is never written in CI"
        );
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let stored = std::fs::read_to_string(&path).expect("tests/vectors/sealed-v1.json");
    assert!(
        stored == text,
        "tests/vectors/sealed-v1.json differs from what the seeds give; rerun with \
         ATTENUO_WRITE_SEAL_VECTORS=1 only after a deliberate format change"
    );
}

/// The stored vectors, read as a reader with only the file would: the good ones open with
/// keys rebuilt from their own entries and checked against their commitments, and the bad
/// ones fail with the error the file names.
#[test]
fn the_stored_vectors_open_or_fail_as_written() {
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    let entry = |list: &str, name: &str| -> Value {
        file[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .unwrap()
            .clone()
    };
    let dek = |name: &str| -> OpenOnlyDek {
        let d = entry("deks", name);
        let s = |k: &str| d[k].as_str().unwrap().to_owned();
        OpenOnlyDek::new(
            &s("tenant"),
            &s("dek_id"),
            key_material(&s("seed")),
            &Commitment::parse(&s("commitment")).unwrap(),
        )
        .unwrap()
    };
    let index = |name: &str| -> IndexKey {
        let i = entry("indexes", name);
        let s = |k: &str| i[k].as_str().unwrap().to_owned();
        IndexKey::new(
            &s("tenant"),
            &s("ix"),
            key_material(&s("seed")),
            &Commitment::parse(&s("commitment")).unwrap(),
        )
        .unwrap()
    };
    for r in file["records"].as_array().unwrap() {
        let envelope = RecordEnvelope::parse(r["envelope"].as_str().unwrap()).unwrap();
        let record = dek(r["dek"].as_str().unwrap())
            .open_record(&index(r["index"].as_str().unwrap()), &envelope)
            .unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), r["record"]);
        assert_eq!(
            entry_hash_sealed(
                r["seq"].as_u64().unwrap(),
                r["prev_hash"].as_str().unwrap(),
                &envelope
            ),
            r["entry_hash"].as_str().unwrap()
        );
    }
    for v in file["values"].as_array().unwrap() {
        let envelope = ValueEnvelope::parse(v["envelope"].as_str().unwrap()).unwrap();
        let row = row_parts(v["row_key"].as_array().unwrap());
        let cell = Cell {
            tenant: v["tenant"].as_str().unwrap(),
            table: v["table"].as_str().unwrap(),
            column: v["column"].as_str().unwrap(),
            row_key: &row,
        };
        let plaintext = dek(v["dek"].as_str().unwrap())
            .open_value(&cell, &envelope)
            .unwrap();
        assert_eq!(&plaintext[..], v["plaintext"].as_str().unwrap().as_bytes());
    }
    let bad_parse = file["must_not_parse"].as_array().unwrap();
    assert!(bad_parse.len() >= 39);
    for c in bad_parse {
        let got = parse_error(c["kind"].as_str().unwrap(), c["text"].as_str().unwrap());
        assert_eq!(got, c["error"].as_str().unwrap(), "{}", c["name"]);
    }
    let bad_open = file["must_not_open"].as_array().unwrap();
    assert!(bad_open.len() >= 58);
    for c in bad_open {
        let s = |k: &str| c[k].as_str().unwrap();
        let got = if s("kind") == "record" {
            open_record_case(
                s("envelope"),
                s("dek"),
                s("index"),
                c.get("commitment").and_then(Value::as_str),
            )
        } else {
            open_value_case(s("envelope"), s("dek"), &c["cell"])
        };
        assert_eq!(got, s("error"), "{}", s("name"));
    }
}
