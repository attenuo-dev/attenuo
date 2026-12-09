//! The published sealing vectors, `tests/vectors/sealed-v1.json` (ADR-0040, "Confirmation").
//!
//! The file is made here from fixed seeds, never by hand. Each value is computed twice: once
//! by `attenuo_audit::seal`, once by the code in this file straight from the ADR's
//! definitions (`ring` and RFC 8785 JSON, none of the module's code), and the two must agree
//! before the file is compared byte for byte. `scripts/check-seal-vectors.py` recomputes the
//! file a third way, with another AES-GCM and HKDF implementation.
//!
//! To write the file again after a deliberate format change:
//! `ATTENUO_WRITE_SEAL_VECTORS=1 cargo test -p attenuo-audit --test seal_vectors`.

use std::path::PathBuf;

use attenuo_audit::seal::{
    entry_hash_sealed, Cell, IndexKey, KeyPart, OpenOnlyDek, RecordEnvelope, SealingDek, TagField,
    ValueEnvelope,
};
use attenuo_core::{jcs, DecisionRecord};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::{aead, hkdf, hmac};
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

/// A nonce from a seed: the first 12 bytes of SHA-256 of its UTF-8.
fn nonce(seed: &str) -> [u8; 12] {
    sha256(seed.as_bytes())[..12].try_into().unwrap()
}

fn canonical(v: &Value) -> String {
    jcs::to_string(v).unwrap()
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

fn spec_tag(index: &[u8], field: &str, value: &str) -> String {
    let mac = spec_hmac(index, &canonical(&json!(["attenuo-tag-v1", field, value])));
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

// --- Inputs. --------------------------------------------------------------------------------

struct DekIn {
    name: &'static str,
    tenant: &'static str,
    dek_id: &'static str,
}

const DEKS: [DekIn; 2] = [
    DekIn {
        name: "dek-default",
        tenant: "default",
        dek_id: "0b7e3c2a-5f61-4d0e-8a43-9c1d2e3f4a5b",
    },
    DekIn {
        name: "dek-acme",
        tenant: "acme",
        dek_id: "6c1f0e9d-2b3a-4c5d-8e7f-a0b1c2d3e4f5",
    },
];

struct IndexIn {
    name: &'static str,
    tenant: &'static str,
    ix: &'static str,
}

const INDEXES: [IndexIn; 2] = [
    IndexIn {
        name: "ix-default",
        tenant: "default",
        ix: "ix-2026-12",
    },
    IndexIn {
        name: "ix-acme",
        tenant: "acme",
        ix: "ix-2026-12",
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
    ]
}

fn dek_in(name: &str) -> &'static DekIn {
    DEKS.iter().find(|d| d.name == name).unwrap()
}

fn index_in(name: &str) -> &'static IndexIn {
    INDEXES.iter().find(|i| i.name == name).unwrap()
}

fn dek_seed(d: &DekIn) -> String {
    format!("attenuo seal vector {}", d.name)
}

fn index_seed(i: &IndexIn) -> String {
    format!("attenuo seal vector {}", i.name)
}

/// The module's key for `d`, taking `nonces` in order.
fn module_dek(d: &DekIn, nonces: Vec<[u8; 12]>) -> SealingDek {
    SealingDek::with_fixed_nonces(
        d.tenant,
        d.dek_id,
        Zeroizing::new(material(&dek_seed(d))),
        nonces,
    )
    .unwrap()
}

fn module_index(i: &IndexIn) -> IndexKey {
    IndexKey::fixed_for_tests(i.tenant, i.ix, Zeroizing::new(material(&index_seed(i)))).unwrap()
}

/// Build the whole vector file, checking the module against the definitions on the way.
fn build() -> Value {
    let mut deks = Vec::new();
    for d in &DEKS {
        let m = material(&dek_seed(d));
        let info_aead = canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id]));
        let info_commit = canonical(&json!(["attenuo-dek-commit-v1", d.tenant, d.dek_id]));
        let okm_aead = spec_hkdf(&m, &info_aead);
        let okm_commit = spec_hkdf(&m, &info_commit);
        let commitment = hex::encode(spec_hmac(&okm_commit, &info_commit));
        assert_eq!(module_dek(d, vec![]).commitment(), commitment, "{}", d.name);
        deks.push(json!({
            "name": d.name,
            "tenant": d.tenant,
            "dek_id": d.dek_id,
            "seed": dek_seed(d),
            "hkdf_info_aead": info_aead,
            "okm_aead": hex::encode(okm_aead),
            "hkdf_info_commit": info_commit,
            "okm_commit": hex::encode(okm_commit),
            "commitment": commitment,
        }));
    }

    let mut indexes = Vec::new();
    for i in &INDEXES {
        let m = material(&index_seed(i));
        let info_commit = canonical(&json!(["attenuo-index-commit-v1", i.tenant, i.ix]));
        let okm_commit = spec_hkdf(&m, &info_commit);
        let commitment = hex::encode(spec_hmac(&okm_commit, &info_commit));
        let module = module_index(i);
        assert_eq!(module.commitment(), commitment, "{}", i.name);
        let mut tags = Vec::new();
        for (field, f, value) in [
            ("subject", TagField::Subject, "user:alice"),
            ("agents", TagField::Agents, "spiffe://example.test/planner"),
            ("server", TagField::Server, "github"),
            ("tool", TagField::Tool, "r\u{e9}sum\u{e9}.read"),
            ("tool", TagField::Tool, ""),
        ] {
            let tag = spec_tag(&m, field, value);
            assert_eq!(module.tag(f, value), tag);
            tags.push(json!({"field": field, "value": value, "tag": tag}));
        }
        indexes.push(json!({
            "name": i.name,
            "tenant": i.tenant,
            "ix": i.ix,
            "seed": index_seed(i),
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

        // The header, from the ADR's table.
        let im = material(&index_seed(i));
        let r = &record_json;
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
            json!(spec_tag(&im, "subject", &s("originating_subject"))),
        );
        header.insert(
            "server".into(),
            json!(spec_tag(&im, "server", &s("server"))),
        );
        header.insert("tool".into(), json!(spec_tag(&im, "tool", &s("tool"))));
        let agents: Vec<String> = r["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| spec_tag(&im, "agents", a.as_str().unwrap()))
            .collect();
        header.insert("agents".into(), json!(agents));
        let aad = canonical(&json!([
            "attenuo-seal-record-v1",
            Value::Object(header.clone())
        ]));
        let okm_aead = spec_hkdf(
            &material(&dek_seed(d)),
            &canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id])),
        );
        let ct = spec_seal(&okm_aead, nonce, &aad, plaintext.as_bytes());
        let mut envelope = header.clone();
        envelope.insert("nonce".into(), json!(URL_SAFE_NO_PAD.encode(nonce)));
        envelope.insert("ct".into(), json!(URL_SAFE_NO_PAD.encode(&ct)));
        let envelope = canonical(&Value::Object(envelope));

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
            &material(&dek_seed(d)),
            &canonical(&json!(["attenuo-dek-aead-v1", d.tenant, d.dek_id])),
        );
        let ct = spec_seal(&okm_aead, nonce, &aad, v.plaintext.as_bytes());
        let envelope = canonical(&json!({
            "ct": URL_SAFE_NO_PAD.encode(&ct),
            "dek": d.dek_id,
            "nonce": URL_SAFE_NO_PAD.encode(nonce),
            "sealed": "attenuo-sealed-value-v1",
        }));

        let row: Vec<KeyPart<'_>> = v
            .row_key
            .iter()
            .map(|k| match k {
                Value::String(s) => KeyPart::Text(s),
                Value::Number(n) => KeyPart::Int(n.as_i64().unwrap()),
                _ => unreachable!(),
            })
            .collect();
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

    json!({
        "format": "attenuo-seal-vectors-v1",
        "about": [
            "Test vectors for sealed records and values (ADR-0040). Made by crates/attenuo-audit/tests/seal_vectors.rs; do not edit by hand.",
            "Key bytes are SHA-256 of the UTF-8 seed. A nonce is the first 12 bytes of SHA-256 of the UTF-8 nonce seed.",
            "Every JSON text below (infos, aad, plaintext, envelope) is RFC 8785 canonical JSON. Binary values are lowercase hex here and base64url without padding inside envelopes.",
            "okm_aead and okm_commit are HKDF-SHA256 outputs (empty salt, 32 bytes) of the key bytes with the given info.",
            "A commitment is HMAC-SHA256 under okm_commit of hkdf_info_commit. A tag is t1: and the first 16 bytes, in hex, of HMAC-SHA256 under the index key bytes of [\"attenuo-tag-v1\", field, value].",
            "ct is AES-256-GCM under okm_aead with the nonce and aad, ciphertext then 16-byte tag. entry_hash is SHA-256 of [\"attenuo-audit-entry-v3\", seq, prev_hash, envelope]."
        ],
        "deks": deks,
        "indexes": indexes,
        "records": out_records,
        "values": out_values,
    })
}

#[test]
fn the_vector_file_is_what_the_seeds_give() {
    // Members in canonical (sorted) order whether or not `serde_json` keeps insertion order
    // in this build.
    let sorted: Value = serde_json::from_str(&canonical(&build())).unwrap();
    let text = serde_json::to_string_pretty(&sorted).unwrap() + "\n";
    let path = vectors_path();
    if std::env::var_os("ATTENUO_WRITE_SEAL_VECTORS").is_some() {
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

/// The stored vectors open with keys rebuilt from their own entries, checked against their
/// commitments, as a reader that has only the file would.
#[test]
fn the_stored_vectors_open() {
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    let dek = |name: &str| -> OpenOnlyDek {
        let d = file["deks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .unwrap();
        let s = |k: &str| d[k].as_str().unwrap();
        OpenOnlyDek::new(
            s("tenant"),
            s("dek_id"),
            Zeroizing::new(material(s("seed"))),
            s("commitment"),
        )
        .unwrap()
    };
    let index = |name: &str| -> IndexKey {
        let i = file["indexes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == name)
            .unwrap();
        let s = |k: &str| i[k].as_str().unwrap();
        IndexKey::new(
            s("tenant"),
            s("ix"),
            Zeroizing::new(material(s("seed"))),
            s("commitment"),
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
        let row: Vec<KeyPart<'_>> = v["row_key"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| match k {
                Value::String(s) => KeyPart::Text(s),
                n => KeyPart::Int(n.as_i64().unwrap()),
            })
            .collect();
        let cell = Cell {
            tenant: v["tenant"].as_str().unwrap(),
            table: v["table"].as_str().unwrap(),
            column: v["column"].as_str().unwrap(),
            row_key: &row,
        };
        let plaintext = dek(v["dek"].as_str().unwrap())
            .open_value(&cell, &envelope)
            .unwrap();
        assert_eq!(plaintext, v["plaintext"].as_str().unwrap().as_bytes());
    }
}
