//! The sealing primitives (`attenuo_audit::seal`, ADR-0040): round trips, and every way a
//! sealed record or value must fail to open.

use attenuo_audit::seal::{
    Cell, Commitment, IndexKey, KeyMaterial, KeyPart, OpenOnlyDek, RecordEnvelope, SealError,
    SealingDek, TagField, ValueEnvelope, MAX_ROW_KEY_INT, MAX_SEALS_PER_DEK,
};
use attenuo_core::{jcs, DecisionRecord};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use proptest::prelude::*;
use serde_json::{json, Value};
use zeroize::Zeroizing;

mod proptest_seed;
use proptest_seed::proptest_config;

fn record(tenant: Option<&str>) -> DecisionRecord {
    let mut v = json!({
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
        "session_id": "s1",
        "policy_ids": ["p1"]
    });
    if let Some(t) = tenant {
        v["tenant"] = json!(t);
    }
    serde_json::from_value(v).unwrap()
}

struct Keys {
    dek: SealingDek,
    material: KeyMaterial,
    ix: IndexKey,
    ix_material: KeyMaterial,
}

fn keys(tenant: &str) -> Keys {
    let (dek, material) = SealingDek::generate(tenant, "dek-1").unwrap();
    let (ix, ix_material) = IndexKey::generate(tenant, "ix-1").unwrap();
    Keys {
        dek,
        material,
        ix,
        ix_material,
    }
}

/// Another handle on the same key bytes (a test needs them twice; the type has no `Clone`).
fn copy(m: &KeyMaterial) -> KeyMaterial {
    KeyMaterial::from_bytes(Zeroizing::new(*m.expose()))
}

fn open_only(k: &Keys) -> OpenOnlyDek {
    OpenOnlyDek::new(
        k.dek.tenant(),
        k.dek.id(),
        copy(&k.material),
        &k.dek.commitment(),
    )
    .unwrap()
}

/// The envelope's JSON with `edit` applied, written canonically again.
fn edited(envelope: &str, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let mut v: Value = serde_json::from_str(envelope).unwrap();
    edit(v.as_object_mut().unwrap());
    jcs::to_string(&v).unwrap()
}

fn open_text(k: &Keys, text: &str) -> Result<DecisionRecord, SealError> {
    let envelope = RecordEnvelope::parse(text)?;
    open_only(k).open_record(&k.ix, &envelope)
}

fn b64_edit(text: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
    f(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn str_member(m: &serde_json::Map<String, Value>, name: &str) -> String {
    m[name].as_str().unwrap().to_owned()
}

#[test]
fn a_record_round_trips_in_both_kinds_of_chain() {
    for tenant in [None, Some("acme")] {
        let k = keys(tenant.unwrap_or("default"));
        let rec = record(tenant);
        let envelope = k.dek.seal_record(&k.ix, &rec).unwrap();
        let text = envelope.to_json();
        let parsed = RecordEnvelope::parse(&text).unwrap();
        assert_eq!(parsed, envelope);
        assert_eq!(k.dek.open_record(&k.ix, &parsed).unwrap(), rec);
        assert_eq!(open_only(&k).open_record(&k.ix, &parsed).unwrap(), rec);

        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["sealed"], "attenuo-sealed-record-v1");
        assert_eq!(v.get("tenant").and_then(Value::as_str), tenant);
        assert_eq!(v["subject"], k.ix.tag(TagField::Subject, "user:alice"));
        assert_eq!(v["agents"][1], k.ix.tag(TagField::Agents, "agent:coder"));
        // Nothing sealed shows in the clear members (the random base64 of `nonce` and `ct` is
        // left out: it can hold any short string by chance).
        let mut clear = v.as_object().unwrap().clone();
        clear.remove("nonce");
        clear.remove("ct");
        let clear = Value::Object(clear).to_string();
        for secret in [
            "user:alice",
            "agent:planner",
            "github",
            "create_issue",
            "s1",
            "p1",
        ] {
            assert!(!clear.contains(secret), "{secret} in {clear}");
        }
    }
}

#[test]
fn a_record_without_a_chain_id_has_no_chain_id_member() {
    let k = keys("default");
    let mut rec = record(None);
    rec.chain_id = None;
    let text = k.dek.seal_record(&k.ix, &rec).unwrap().to_json();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(v.get("chain_id").is_none());
    assert_eq!(open_text(&k, &text).unwrap(), rec);
}

#[test]
fn a_change_to_any_header_member_stops_the_record_opening() {
    let k = keys("acme");
    let text = k
        .dek
        .seal_record(&k.ix, &record(Some("acme")))
        .unwrap()
        .to_json();
    let other_tag = k.ix.tag(TagField::Tool, "another");
    type Edit = Box<dyn Fn(&mut serde_json::Map<String, Value>)>;
    let cases: Vec<(&str, Edit, SealError)> = vec![
        (
            "id",
            Box::new(|m| {
                m.insert("id".into(), json!("4f5c1f53-3b0f-4d55-9f43-1c2a8e6b7d11"));
            }),
            SealError::OpenFailed,
        ),
        (
            "at",
            Box::new(|m| {
                m.insert("at".into(), json!("2026-12-09T10:00:01Z"));
            }),
            SealError::OpenFailed,
        ),
        (
            "kind",
            Box::new(|m| {
                m.insert("kind".into(), json!("admin"));
            }),
            SealError::OpenFailed,
        ),
        (
            "decision",
            Box::new(|m| {
                m.insert("decision".into(), json!("allow"));
            }),
            SealError::OpenFailed,
        ),
        (
            "reason",
            Box::new(|m| {
                m.insert("reason".into(), json!("policy_allow"));
            }),
            SealError::OpenFailed,
        ),
        (
            "chain_id changed",
            Box::new(|m| {
                m.insert("chain_id".into(), json!("lease-other"));
            }),
            SealError::OpenFailed,
        ),
        (
            "chain_id removed",
            Box::new(|m| {
                m.remove("chain_id");
            }),
            SealError::OpenFailed,
        ),
        (
            "leases",
            Box::new(|m| {
                m.insert("leases".into(), json!(["lease-root"]));
            }),
            SealError::OpenFailed,
        ),
        (
            "subject",
            {
                let t = other_tag.clone();
                Box::new(move |m| {
                    m.insert("subject".into(), json!(t));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "agents",
            Box::new(|m| {
                m["agents"].as_array_mut().unwrap().reverse();
            }),
            SealError::OpenFailed,
        ),
        (
            "server",
            {
                let t = other_tag.clone();
                Box::new(move |m| {
                    m.insert("server".into(), json!(t));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "tool",
            {
                let t = other_tag.clone();
                Box::new(move |m| {
                    m.insert("tool".into(), json!(t));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "tenant changed",
            Box::new(|m| {
                m.insert("tenant".into(), json!("beta"));
            }),
            SealError::WrongTenant,
        ),
        (
            "tenant removed",
            Box::new(|m| {
                m.remove("tenant");
            }),
            SealError::WrongTenant,
        ),
        (
            "dek",
            Box::new(|m| {
                m.insert("dek".into(), json!("dek-2"));
            }),
            SealError::WrongDek,
        ),
        (
            "ix",
            Box::new(|m| {
                m.insert("ix".into(), json!("ix-2"));
            }),
            SealError::WrongIndexKey,
        ),
        (
            "sealed",
            Box::new(|m| {
                m.insert("sealed".into(), json!("attenuo-sealed-record-v2"));
            }),
            SealError::UnknownFormat,
        ),
        (
            "nonce",
            Box::new(|m| {
                let n = b64_edit(&str_member(m, "nonce"), |b| b[0] ^= 1);
                m.insert("nonce".into(), json!(n));
            }),
            SealError::OpenFailed,
        ),
        (
            "ct first byte",
            Box::new(|m| {
                let c = b64_edit(&str_member(m, "ct"), |b| b[0] ^= 1);
                m.insert("ct".into(), json!(c));
            }),
            SealError::OpenFailed,
        ),
        (
            "ct tag byte",
            Box::new(|m| {
                let c = b64_edit(&str_member(m, "ct"), |b| *b.last_mut().unwrap() ^= 0x80);
                m.insert("ct".into(), json!(c));
            }),
            SealError::OpenFailed,
        ),
        (
            "ct truncated",
            Box::new(|m| {
                let c = b64_edit(&str_member(m, "ct"), |b| {
                    b.pop();
                });
                m.insert("ct".into(), json!(c));
            }),
            SealError::OpenFailed,
        ),
        (
            "ct extended",
            Box::new(|m| {
                let c = b64_edit(&str_member(m, "ct"), |b| b.push(0));
                m.insert("ct".into(), json!(c));
            }),
            SealError::OpenFailed,
        ),
        (
            "ct shorter than a tag",
            Box::new(|m| {
                let c = b64_edit(&str_member(m, "ct"), |b| b.truncate(15));
                m.insert("ct".into(), json!(c));
            }),
            SealError::Malformed("ciphertext"),
        ),
        (
            "nonce short",
            Box::new(|m| {
                let n = b64_edit(&str_member(m, "nonce"), |b| {
                    b.pop();
                });
                m.insert("nonce".into(), json!(n));
            }),
            SealError::Malformed("nonce"),
        ),
        (
            "nonce long",
            Box::new(|m| {
                let n = b64_edit(&str_member(m, "nonce"), |b| b.push(0));
                m.insert("nonce".into(), json!(n));
            }),
            SealError::Malformed("nonce"),
        ),
        (
            "a member added",
            Box::new(|m| {
                m.insert("extra".into(), json!(1));
            }),
            SealError::Malformed("members"),
        ),
        (
            "a member removed",
            Box::new(|m| {
                m.remove("reason");
            }),
            SealError::Malformed("members"),
        ),
        (
            "sealed removed",
            Box::new(|m| {
                m.remove("sealed");
            }),
            SealError::Malformed("no `sealed` member"),
        ),
        (
            "tag shape",
            Box::new(|m| {
                m.insert("tool".into(), json!("t1:ZZ"));
            }),
            SealError::Malformed("tag"),
        ),
        (
            "chain_id null",
            Box::new(|m| {
                m.insert("chain_id".into(), Value::Null);
            }),
            SealError::NotCanonical,
        ),
    ];
    assert_eq!(open_text(&k, &text).unwrap(), record(Some("acme")));
    for (what, edit, want) in cases {
        let changed = edited(&text, edit);
        assert_ne!(changed, text, "{what}");
        assert_eq!(open_text(&k, &changed), Err(want), "{what}");
    }
}

#[test]
fn an_envelope_that_is_not_canonical_is_refused() {
    let k = keys("acme");
    let text = k
        .dek
        .seal_record(&k.ix, &record(Some("acme")))
        .unwrap()
        .to_json();
    let v: Value = serde_json::from_str(&text).unwrap();
    let pretty = serde_json::to_string_pretty(&v).unwrap();
    assert_eq!(RecordEnvelope::parse(&pretty), Err(SealError::NotCanonical));
    // A member repeated: JSON parsers keep one of the two, the bytes differ.
    let doubled = text.replacen("{\"agents\"", "{\"reason\":\"policy_allow\",\"agents\"", 1);
    assert_ne!(doubled, text);
    assert_eq!(
        RecordEnvelope::parse(&doubled),
        Err(SealError::NotCanonical)
    );
    // A trailing space.
    assert_eq!(
        RecordEnvelope::parse(&format!("{text} ")),
        Err(SealError::NotCanonical)
    );
    // base64url with padding, standard base64, and unused trailing bits are all refused.
    let m: serde_json::Map<String, Value> = serde_json::from_str(&text).unwrap();
    let ct_text = str_member(&m, "ct");
    let ct = URL_SAFE_NO_PAD.decode(&ct_text).unwrap();
    for value in [
        format!("{ct_text}="),
        URL_SAFE.encode(&ct),
        STANDARD.encode(&ct).replace('=', ""),
    ] {
        let changed = edited(&text, |m| {
            m.insert("ct".into(), json!(value));
        });
        if changed != text {
            assert_eq!(
                RecordEnvelope::parse(&changed),
                Err(SealError::Malformed("ciphertext")),
                "{value}"
            );
        }
    }
    // A one-byte value has a 17-byte ciphertext, whose last base64 character has unused low
    // bits: setting one gives another text for the same bytes.
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    let one = k.dek.seal_value(&cell, b"1").unwrap().to_json();
    let one_ct = str_member(&serde_json::from_str(&one).unwrap(), "ct");
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = *one_ct.as_bytes().last().unwrap();
    let pos = alphabet.iter().position(|&c| c == last).unwrap();
    let noisy = format!(
        "{}{}",
        &one_ct[..one_ct.len() - 1],
        alphabet[pos ^ 1] as char
    );
    assert_eq!(URL_SAFE_NO_PAD.decode(&one_ct).unwrap().len(), 17);
    let changed = edited(&one, |m| {
        m.insert("ct".into(), json!(noisy));
    });
    assert_eq!(
        ValueEnvelope::parse(&changed),
        Err(SealError::Malformed("ciphertext"))
    );
    assert!(matches!(
        RecordEnvelope::parse("[]"),
        Err(SealError::Malformed(_))
    ));
    assert!(matches!(
        RecordEnvelope::parse("not json"),
        Err(SealError::Malformed(_))
    ));
    // A value envelope is not a record envelope, and the other way round.
    let value = k.dek.seal_value(&cell, b"{}").unwrap().to_json();
    assert_eq!(RecordEnvelope::parse(&value), Err(SealError::UnknownFormat));
    assert_eq!(ValueEnvelope::parse(&text), Err(SealError::UnknownFormat));
}

#[test]
fn another_key_with_the_same_id_does_not_open() {
    let k = keys("acme");
    let envelope = k.dek.seal_record(&k.ix, &record(Some("acme"))).unwrap();
    let other = keys("acme");
    assert_eq!(other.dek.id(), k.dek.id());
    assert_eq!(
        other.dek.open_record(&k.ix, &envelope),
        Err(SealError::OpenFailed)
    );
    // Another index key with the same id: the ciphertext opens, the tags do not recompute.
    assert_eq!(
        k.dek.open_record(&other.ix, &envelope),
        Err(SealError::HeaderMismatch)
    );
    // Keys of another tenant.
    let beta = keys("beta");
    assert_eq!(
        beta.dek.open_record(&beta.ix, &envelope),
        Err(SealError::WrongTenant)
    );
    assert_eq!(
        k.dek.open_record(&beta.ix, &envelope),
        Err(SealError::WrongTenant)
    );
}

#[test]
fn the_same_bytes_under_another_tenant_or_id_are_another_key() {
    let k = keys("acme");
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    let sealed = k.dek.seal_value(&cell, b"limits").unwrap();
    // The bytes of acme's DEK loaded as beta's, with the commitment they would have there.
    let as_beta =
        SealingDek::with_fixed_nonces("beta", "dek-1", copy(&k.material), vec![]).unwrap();
    let beta = OpenOnlyDek::new("beta", "dek-1", copy(&k.material), &as_beta.commitment()).unwrap();
    let beta_cell = Cell {
        tenant: "beta",
        ..cell
    };
    assert_eq!(
        beta.open_value(&beta_cell, &sealed),
        Err(SealError::OpenFailed)
    );
    assert_ne!(as_beta.commitment(), k.dek.commitment());
}

#[test]
fn a_record_must_belong_to_the_key_tenant() {
    let acme = keys("acme");
    let default = keys("default");
    for (k, rec) in [
        (&acme, record(Some("beta"))),
        (&acme, record(None)),
        (&default, record(Some("acme"))),
        (&default, record(Some("default"))),
    ] {
        assert_eq!(k.dek.seal_record(&k.ix, &rec), Err(SealError::WrongTenant));
    }
    assert_eq!(
        acme.dek.seal_record(&default.ix, &record(Some("acme"))),
        Err(SealError::WrongTenant)
    );
}

#[test]
fn a_value_round_trips_and_does_not_open_in_another_cell() {
    let k = keys("acme");
    let row = [KeyPart::Text("5d0c6a8e-1111-4c1b-9a0e-6f1d2c3b4a59")];
    let cell = Cell {
        tenant: "acme",
        table: "approvals",
        column: "arguments",
        row_key: &row,
    };
    let plaintext = br#"{"repo":"acme/x"}"#;
    let envelope = k.dek.seal_value(&cell, plaintext).unwrap();
    let text = envelope.to_json();
    assert!(!text.contains("acme/x"));
    let parsed = ValueEnvelope::parse(&text).unwrap();
    assert_eq!(parsed, envelope);
    assert_eq!(parsed.dek(), "dek-1");
    assert_eq!(&k.dek.open_value(&cell, &parsed).unwrap()[..], plaintext);
    assert_eq!(
        &open_only(&k).open_value(&cell, &parsed).unwrap()[..],
        plaintext
    );

    let other_row = [KeyPart::Text("5d0c6a8e-1111-4c1b-9a0e-6f1d2c3b4a5a")];
    let two_parts = [row[0], KeyPart::Int(0)];
    let int_row = [KeyPart::Int(1)];
    let text_row = [KeyPart::Text("1")];
    for other in [
        Cell {
            table: "notice_outbox",
            ..cell
        },
        Cell {
            column: "untrusted_args",
            ..cell
        },
        Cell {
            row_key: &other_row,
            ..cell
        },
        Cell {
            row_key: &two_parts,
            ..cell
        },
    ] {
        assert_eq!(
            k.dek.open_value(&other, &parsed),
            Err(SealError::OpenFailed)
        );
    }
    // An integer key and the same digits as text are different cells.
    let as_int = k
        .dek
        .seal_value(
            &Cell {
                row_key: &int_row,
                ..cell
            },
            b"x",
        )
        .unwrap();
    assert_eq!(
        k.dek.open_value(
            &Cell {
                row_key: &text_row,
                ..cell
            },
            &as_int
        ),
        Err(SealError::OpenFailed)
    );
    assert_eq!(
        k.dek.open_value(
            &Cell {
                tenant: "beta",
                ..cell
            },
            &parsed
        ),
        Err(SealError::WrongTenant)
    );
    assert_eq!(
        k.dek.seal_value(
            &Cell {
                tenant: "beta",
                ..cell
            },
            b"x"
        ),
        Err(SealError::WrongTenant)
    );

    // Every field of the value envelope.
    let m: serde_json::Map<String, Value> = serde_json::from_str(&text).unwrap();
    type Edit = Box<dyn Fn(&mut serde_json::Map<String, Value>)>;
    let nonce = str_member(&m, "nonce");
    let ct = str_member(&m, "ct");
    let cases: Vec<(&str, Edit, SealError)> = vec![
        (
            "dek",
            Box::new(|m| {
                m.insert("dek".into(), json!("dek-2"));
            }),
            SealError::WrongDek,
        ),
        (
            "sealed",
            Box::new(|m| {
                m.insert("sealed".into(), json!("attenuo-sealed-value-v2"));
            }),
            SealError::UnknownFormat,
        ),
        (
            "nonce",
            {
                let n = b64_edit(&nonce, |b| b[11] ^= 1);
                Box::new(move |m| {
                    m.insert("nonce".into(), json!(n));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "ct",
            {
                let c = b64_edit(&ct, |b| b[0] ^= 1);
                Box::new(move |m| {
                    m.insert("ct".into(), json!(c));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "tag",
            {
                let c = b64_edit(&ct, |b| *b.last_mut().unwrap() ^= 1);
                Box::new(move |m| {
                    m.insert("ct".into(), json!(c));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "truncated",
            {
                let c = b64_edit(&ct, |b| {
                    b.pop();
                });
                Box::new(move |m| {
                    m.insert("ct".into(), json!(c));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "extended",
            {
                let c = b64_edit(&ct, |b| b.push(7));
                Box::new(move |m| {
                    m.insert("ct".into(), json!(c));
                })
            },
            SealError::OpenFailed,
        ),
        (
            "extra member",
            Box::new(|m| {
                m.insert("x".into(), json!(1));
            }),
            SealError::Malformed("members"),
        ),
        (
            "no dek",
            Box::new(|m| {
                m.remove("dek");
            }),
            SealError::Malformed("members"),
        ),
    ];
    for (what, edit, want) in cases {
        let changed = edited(&text, edit);
        let got = ValueEnvelope::parse(&changed).and_then(|e| k.dek.open_value(&cell, &e));
        assert_eq!(got, Err(want), "{what}");
    }
    assert_eq!(
        ValueEnvelope::parse(&format!(" {text}")),
        Err(SealError::NotCanonical)
    );
}

#[test]
fn bad_cells_ids_and_tenants_are_refused() {
    let k = keys("acme");
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    for bad in [
        Cell { table: "", ..cell },
        Cell {
            table: "Hop",
            ..cell
        },
        Cell {
            column: "lim its",
            ..cell
        },
        Cell {
            row_key: &[],
            ..cell
        },
        Cell {
            tenant: "Acme",
            ..cell
        },
    ] {
        assert!(matches!(
            k.dek.seal_value(&bad, b"x"),
            Err(SealError::Invalid(_))
        ));
    }
    let long = "d".repeat(65);
    for id in ["", "a b", "a:b", long.as_str()] {
        assert!(
            matches!(SealingDek::generate("acme", id), Err(SealError::Invalid(_))),
            "{id:?}"
        );
        assert!(
            matches!(IndexKey::generate("acme", id), Err(SealError::Invalid(_))),
            "{id:?}"
        );
    }
    for tenant in ["", "Acme", "attenuo-x", "-a"] {
        assert!(
            matches!(
                SealingDek::generate(tenant, "d"),
                Err(SealError::Invalid(_))
            ),
            "{tenant:?}"
        );
    }
    for tenant in ["default", "platform", "acme"] {
        SealingDek::generate(tenant, &"d".repeat(64)).unwrap();
    }
}

#[test]
fn a_key_is_checked_against_its_commitment() {
    let k = keys("acme");
    let c = k.dek.commitment();
    assert_eq!(c.to_string().len(), 64);
    assert!(c
        .to_string()
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let other = keys("acme");
    // Another key's bytes, the same bytes under another id or tenant, and another key's
    // commitment all fail.
    let mismatch = [
        OpenOnlyDek::new("acme", "dek-1", copy(&other.material), &c),
        OpenOnlyDek::new("acme", "dek-2", copy(&k.material), &c),
        OpenOnlyDek::new("beta", "dek-1", copy(&k.material), &c),
        OpenOnlyDek::new("acme", "dek-1", copy(&k.material), &other.dek.commitment()),
    ];
    for got in mismatch {
        assert_eq!(got.map(|_| ()), Err(SealError::CommitmentMismatch));
    }
    let text = c.to_string();
    assert_eq!(Commitment::parse(&text).unwrap(), c);
    for bad in [
        text.to_uppercase(),
        text[..62].to_owned(),
        format!("{text}00"),
        String::new(),
    ] {
        assert_eq!(
            Commitment::parse(&bad).map(|_| ()),
            Err(SealError::Invalid("commitment"))
        );
    }
    OpenOnlyDek::new("acme", "dek-1", copy(&k.material), &c).unwrap();

    let ic = k.ix.commitment();
    IndexKey::new("acme", "ix-1", copy(&k.ix_material), &ic).unwrap();
    for got in [
        IndexKey::new("acme", "ix-1", copy(&other.ix_material), &ic),
        IndexKey::new("acme", "ix-2", copy(&k.ix_material), &ic),
        IndexKey::new("beta", "ix-1", copy(&k.ix_material), &ic),
    ] {
        assert_eq!(got.map(|_| ()), Err(SealError::CommitmentMismatch));
    }
    // A DEK's commitment and an index key's over the same bytes, tenant and id differ.
    let as_index = IndexKey::fixed_for_tests("acme", "dek-1", copy(&k.material)).unwrap();
    assert_ne!(as_index.commitment(), c);
}

#[test]
fn the_use_limit_refuses_the_encryption_after_the_last() {
    let k = keys("acme");
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    k.dek.seal_value(&cell, b"x").unwrap();
    assert_eq!(k.dek.seals_used(), 1);
    k.dek.set_seals_used_for_tests(MAX_SEALS_PER_DEK - 1);
    let last = k.dek.seal_value(&cell, b"x").unwrap();
    assert_eq!(k.dek.seals_used(), MAX_SEALS_PER_DEK);
    assert_eq!(
        k.dek.seal_value(&cell, b"x"),
        Err(SealError::UseLimitReached)
    );
    assert_eq!(
        k.dek.seal_record(&k.ix, &record(Some("acme"))),
        Err(SealError::UseLimitReached)
    );
    assert_eq!(k.dek.seals_used(), MAX_SEALS_PER_DEK);
    // It still opens what it sealed.
    assert_eq!(&k.dek.open_value(&cell, &last).unwrap()[..], b"x");
}

#[test]
fn every_seal_takes_a_fresh_nonce() {
    let k = keys("acme");
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    let mut nonces = std::collections::HashSet::new();
    let mut cts = std::collections::HashSet::new();
    for _ in 0..64 {
        let text = k.dek.seal_value(&cell, b"same").unwrap().to_json();
        let m: serde_json::Map<String, Value> = serde_json::from_str(&text).unwrap();
        assert!(nonces.insert(str_member(&m, "nonce")));
        assert!(cts.insert(str_member(&m, "ct")));
    }
    let a = k.dek.seal_record(&k.ix, &record(Some("acme"))).unwrap();
    let b = k.dek.seal_record(&k.ix, &record(Some("acme"))).unwrap();
    assert_ne!(a.to_json(), b.to_json());
}

#[test]
fn the_fixed_nonce_hook_never_hands_out_a_nonce_twice() {
    let material = || KeyMaterial::from_bytes(Zeroizing::new([7u8; 32]));
    assert_eq!(
        SealingDek::with_fixed_nonces("acme", "d", material(), vec![[1; 12], [2; 12], [1; 12]])
            .map(|_| ()),
        Err(SealError::NonceUnavailable)
    );
    let dek = SealingDek::with_fixed_nonces("acme", "d", material(), vec![[1; 12]]).unwrap();
    let row = [KeyPart::Int(1)];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row,
    };
    dek.seal_value(&cell, b"x").unwrap();
    assert_eq!(
        dek.seal_value(&cell, b"x"),
        Err(SealError::NonceUnavailable)
    );
}

#[test]
fn keys_never_print_their_bytes() {
    let k = keys("acme");
    let only = open_only(&k);
    let mut forms = Vec::new();
    for m in [k.material.expose(), k.ix_material.expose()] {
        forms.push(hex::encode(&m[..]));
        forms.push(hex::encode_upper(&m[..]));
        forms.push(URL_SAFE_NO_PAD.encode(&m[..]));
        forms.push(STANDARD.encode(&m[..]));
        forms.push(format!("{:?}", &m[..]));
        forms.push(format!("{:?}", &m[..4]).trim_end_matches(']').to_owned());
    }
    // What `generate` returns, printed whole, as a careless log line would.
    let (fresh_dek, fresh_bytes) = SealingDek::generate("acme", "dek-9").unwrap();
    let (fresh_ix, fresh_ix_bytes) = IndexKey::generate("acme", "ix-9").unwrap();
    for m in [fresh_bytes.expose(), fresh_ix_bytes.expose()] {
        forms.push(hex::encode(&m[..]));
        forms.push(URL_SAFE_NO_PAD.encode(&m[..]));
        forms.push(format!("{:?}", &m[..]));
        forms.push(format!("{:?}", &m[..4]).trim_end_matches(']').to_owned());
    }
    let printed = [
        format!("{:?}", (&fresh_dek, &fresh_bytes)),
        format!("{:#?}", (&fresh_ix, &fresh_ix_bytes)),
        format!("{:?}", k.material),
        format!("{:#?}", k.ix_material),
        format!("{:?}", k.dek),
        format!("{:#?}", k.dek),
        format!("{only:?}"),
        format!("{only:#?}"),
        format!("{:?}", k.ix),
        format!("{:#?}", k.ix),
    ];
    for p in &printed {
        assert!(p.contains("[redacted]"), "{p}");
        for f in &forms {
            assert!(!p.contains(f.as_str()), "{p} shows {f}");
        }
    }

    // Errors carry no key or content either.
    let errors = [
        SealError::Malformed("nonce"),
        SealError::NotCanonical,
        SealError::UnknownFormat,
        SealError::WrongDek,
        SealError::WrongIndexKey,
        SealError::WrongTenant,
        SealError::OpenFailed,
        SealError::BadPlaintext,
        SealError::HeaderMismatch,
        SealError::CommitmentMismatch,
        SealError::UseLimitReached,
        SealError::Invalid("commitment"),
        SealError::Random,
        SealError::NonceUnavailable,
    ];
    for e in errors {
        for p in [e.to_string(), format!("{e:?}")] {
            for f in &forms {
                assert!(!p.contains(f.as_str()));
            }
        }
    }
}

#[test]
fn the_same_index_bytes_under_another_tenant_or_id_give_other_tags() {
    let bytes = || KeyMaterial::from_bytes(Zeroizing::new([9u8; 32]));
    let tag_of = |tenant: &str, ix: &str| {
        IndexKey::fixed_for_tests(tenant, ix, bytes())
            .unwrap()
            .tag(TagField::Subject, "user:alice")
    };
    let tag = tag_of("acme", "ix-1");
    assert_eq!(tag_of("acme", "ix-1"), tag);
    assert_ne!(tag_of("acme", "ix-2"), tag);
    assert_ne!(tag_of("beta", "ix-1"), tag);
    let commitment_of = |tenant: &str, ix: &str| {
        IndexKey::fixed_for_tests(tenant, ix, bytes())
            .unwrap()
            .commitment()
    };
    assert_ne!(commitment_of("acme", "ix-2"), commitment_of("acme", "ix-1"));
    assert_ne!(commitment_of("beta", "ix-1"), commitment_of("acme", "ix-1"));
}

/// `ix` is bound by the associated data itself, not only by the tags: the envelope relabelled
/// `ix-2` and opened with the same bytes as index key `ix-2` fails in AES-GCM.
#[test]
fn the_index_key_id_is_in_the_associated_data() {
    let k = keys("acme");
    let bytes = || KeyMaterial::from_bytes(Zeroizing::new([5u8; 32]));
    let ix1 = IndexKey::fixed_for_tests("acme", "ix-1", bytes()).unwrap();
    let ix2 = IndexKey::fixed_for_tests("acme", "ix-2", bytes()).unwrap();
    let text = k
        .dek
        .seal_record(&ix1, &record(Some("acme")))
        .unwrap()
        .to_json();
    let relabelled = edited(&text, |m| {
        m.insert("ix".into(), json!("ix-2"));
    });
    let envelope = RecordEnvelope::parse(&relabelled).unwrap();
    assert_eq!(
        k.dek.open_record(&ix2, &envelope),
        Err(SealError::OpenFailed)
    );
}

#[test]
fn a_stored_tenant_member_never_names_default() {
    let k = keys("acme");
    let text = k
        .dek
        .seal_record(&k.ix, &record(Some("acme")))
        .unwrap()
        .to_json();
    for bad in ["default", "Acme", "attenuo-x", ""] {
        let changed = edited(&text, |m| {
            m.insert("tenant".into(), json!(bad));
        });
        assert_eq!(
            RecordEnvelope::parse(&changed),
            Err(SealError::Malformed("tenant")),
            "{bad:?}"
        );
    }
}

#[test]
fn integer_row_keys_stay_within_two_to_the_53() {
    let k = keys("acme");
    let max = i64::try_from(MAX_ROW_KEY_INT).unwrap();
    for n in [max, -max, 0] {
        let row = [KeyPart::Int(n)];
        let cell = Cell {
            tenant: "acme",
            table: "notice_outbox",
            column: "body",
            row_key: &row,
        };
        let sealed = k.dek.seal_value(&cell, b"x").unwrap();
        assert_eq!(&k.dek.open_value(&cell, &sealed).unwrap()[..], b"x");
    }
    for n in [max + 1, -max - 1, i64::MAX, i64::MIN] {
        let row = [KeyPart::Text("a"), KeyPart::Int(n)];
        let cell = Cell {
            tenant: "acme",
            table: "notice_outbox",
            column: "body",
            row_key: &row,
        };
        assert_eq!(
            k.dek.seal_value(&cell, b"x"),
            Err(SealError::Invalid("row key")),
            "{n}"
        );
        assert_eq!(
            k.dek.open_value(
                &cell,
                &k.dek
                    .seal_value(
                        &Cell {
                            row_key: &row[..1],
                            ..cell
                        },
                        b"x"
                    )
                    .unwrap()
            ),
            Err(SealError::Invalid("row key"))
        );
    }
}

fn sealed_record_fixture() -> (Keys, String) {
    let k = keys("acme");
    let text = k
        .dek
        .seal_record(&k.ix, &record(Some("acme")))
        .unwrap()
        .to_json();
    (k, text)
}

proptest! {
    #![proptest_config(proptest_config(256))]

    /// Any one-byte change to a stored envelope (that is still text) stops it opening.
    #[test]
    fn no_one_byte_change_opens(pos in any::<prop::sample::Index>(), xor in 1u8..=255) {
        thread_local!(static CASE: (Keys, String) = sealed_record_fixture());
        CASE.with(|(k, text)| {
            let mut bytes = text.clone().into_bytes();
            let i = pos.index(bytes.len());
            bytes[i] ^= xor;
            if let Ok(changed) = String::from_utf8(bytes) {
                prop_assert!(open_text(k, &changed).is_err(), "byte {} ^ {}", i, xor);
            }
            Ok(())
        })?;
    }
}
