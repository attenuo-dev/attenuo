//! The marker and the records of an import: a marker reads back only in the form the import
//! writes it, and each record binds the values of the marker.

use super::*;

fn jwks(n: usize) -> serde_json::Value {
    use base64::Engine as _;
    let keys: Vec<serde_json::Value> = (0..n)
        .map(|_| {
            let i = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
                issuer: "https://attenuo.test".into(),
                audience: "attenuo".into(),
                max_depth: 4,
                default_ttl: time::Duration::minutes(5),
            });
            let pem = i.public_key_pem();
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": i.key_id(),
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[12..]),
            })
        })
        .collect();
    let mut keys = keys;
    keys.sort_by(|a, b| a["kid"].as_str().cmp(&b["kid"].as_str()));
    serde_json::json!({ "keys": keys })
}

fn marker() -> TenantImportMarker {
    let jwks = jwks(2);
    let kids = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    TenantImportMarker {
        state: IMPORT_MARKER_DONE.into(),
        source_head_seq: 12,
        source_head_hash: "ab".repeat(32),
        source_digest: "cd".repeat(32),
        source_kids: kids,
        source_jwks: jwks,
        operator: "ops".into(),
        at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        tenant_record_id: Uuid::new_v4(),
        platform_record_id: Uuid::new_v4(),
    }
}

#[track_caller]
fn mismatch_of(text: &str, why: &str) {
    match TenantImportMarker::parse(text) {
        Err(AuditError::Tenancy { code, detail }) => {
            assert_eq!(code, TENANT_IMPORT_MISMATCH, "{detail}");
            assert!(detail.contains(why), "{detail}");
        }
        other => panic!("expected a mismatch ({why}), got {other:?}"),
    }
}

#[track_caller]
fn refused_marker(m: &TenantImportMarker, why: &str) {
    mismatch_of(&m.to_text(), why);
}

#[test]
fn a_marker_reads_back_as_written() {
    let m = marker();
    let text = m.to_text();
    assert_eq!(TenantImportMarker::parse(&text).unwrap(), m);
    let keys = m.source_keys().unwrap();
    assert_eq!(
        keys.kids().collect::<Vec<_>>(),
        m.source_kids.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert_eq!(m.subject(), "urn:attenuo:cli:ops");
    assert_eq!(
        marker_key(&TenantId::parse("acme").unwrap()),
        "tenant_import:acme"
    );
}

/// A marker in any form but the canonical one, with a member more, or of another state, is not
/// the import's.
#[test]
fn a_marker_in_another_form_is_refused() {
    let m = marker();
    let text = m.to_text();
    let pretty = serde_json::to_string_pretty(&m).unwrap();
    mismatch_of(&pretty, "form");
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["extra"] = serde_json::json!(1);
    mismatch_of(&attenuo_core::jcs::to_string(&v).unwrap(), "readable");
    mismatch_of("not json", "readable");
    mismatch_of(&" ".repeat(IMPORT_MARKER_MAX + 1), "larger");
    refused_marker(
        &TenantImportMarker {
            state: "pending".into(),
            ..m.clone()
        },
        "state",
    );
}

#[test]
fn a_marker_holds_its_values_to_their_rules() {
    let m = marker();
    refused_marker(
        &TenantImportMarker {
            operator: "Bad Name".into(),
            ..m.clone()
        },
        "operator",
    );
    refused_marker(
        &TenantImportMarker {
            platform_record_id: m.tenant_record_id,
            ..m.clone()
        },
        "one id",
    );
    refused_marker(
        &TenantImportMarker {
            source_head_hash: "AB".repeat(32),
            ..m.clone()
        },
        "hex",
    );
    refused_marker(
        &TenantImportMarker {
            source_digest: "cd".repeat(31),
            ..m.clone()
        },
        "hex",
    );
}

/// The marker's keys are public, and exactly the kids it lists: a kid more, a kid less, a key
/// with its private part, or no key, is refused.
#[test]
fn a_marker_names_exactly_its_public_keys() {
    let m = marker();
    let mut fewer = m.clone();
    fewer.source_kids.pop();
    refused_marker(&fewer, "exactly");
    let mut more = m.clone();
    more.source_kids.push("zz-other".into());
    refused_marker(&more, "exactly");
    let mut none = m.clone();
    none.source_kids.clear();
    none.source_jwks = serde_json::json!({ "keys": [] });
    refused_marker(&none, "no Ed25519 key");
    let mut private = m.clone();
    private.source_jwks["keys"][0]["d"] = serde_json::json!("AAAA");
    refused_marker(&private, "private");
    let mut swapped = m.clone();
    swapped.source_kids.reverse();
    refused_marker(&swapped, "exactly");
}

/// Each record is the import's admin record, with the id the marker minted for it, and an
/// arguments digest that changes with every value of the marker it binds.
#[test]
fn the_records_bind_the_marker() {
    let m = marker();
    let acme = TenantId::parse("acme").unwrap();
    let at = m.at;
    let t = import_record(&m, &acme, ImportRecord::Tenant, at);
    let p = import_record(&m, &acme, ImportRecord::Platform, at);
    assert_eq!(t.id, m.tenant_record_id);
    assert_eq!(p.id, m.platform_record_id);
    assert_eq!(t.tool, IMPORT_TOOL);
    assert_eq!(t.kind, RecordKind::Admin);
    assert_eq!(t.decision, Decision::Allow);
    assert_eq!(t.originating_subject, m.subject());
    assert_ne!(t.arguments_digest, p.arguments_digest);
    let digest = |m: &TenantImportMarker, tenant: &TenantId| {
        import_record(m, tenant, ImportRecord::Tenant, at).arguments_digest
    };
    let base = digest(&m, &acme);
    assert_ne!(base, digest(&m, &TenantId::parse("beta").unwrap()));
    for changed in [
        TenantImportMarker {
            source_head_seq: 13,
            ..m.clone()
        },
        TenantImportMarker {
            source_head_hash: "ef".repeat(32),
            ..m.clone()
        },
        TenantImportMarker {
            source_digest: "ef".repeat(32),
            ..m.clone()
        },
        TenantImportMarker {
            source_kids: vec!["other".into()],
            ..m.clone()
        },
        TenantImportMarker {
            tenant_record_id: Uuid::new_v4(),
            ..m.clone()
        },
        TenantImportMarker {
            platform_record_id: Uuid::new_v4(),
            ..m.clone()
        },
    ] {
        assert_ne!(base, digest(&changed, &acme), "{changed:?}");
    }
}

/// A record found is the marker's only when it is the one the server writes, stamped for the
/// chain it was read from; its time is free.
#[test]
fn a_record_found_is_held_to_the_marker() {
    let m = marker();
    let acme = TenantId::parse("acme").unwrap();
    let platform = TenantId::platform();
    let later = m.at + time::Duration::hours(1);
    let mut found = import_record(&m, &acme, ImportRecord::Tenant, later);
    found.tenant = Some("acme".into());
    assert!(is_the_record(
        &found,
        &m,
        &acme,
        ImportRecord::Tenant,
        &acme
    ));
    assert!(!is_the_record(
        &found,
        &m,
        &acme,
        ImportRecord::Platform,
        &acme
    ));
    assert!(!is_the_record(
        &found,
        &m,
        &acme,
        ImportRecord::Tenant,
        &platform
    ));
    let mut other = found.clone();
    other.reason = "other".into();
    assert!(!is_the_record(
        &other,
        &m,
        &acme,
        ImportRecord::Tenant,
        &acme
    ));
    let mut other = found.clone();
    other.originating_subject = "urn:attenuo:cli:else".into();
    assert!(!is_the_record(
        &other,
        &m,
        &acme,
        ImportRecord::Tenant,
        &acme
    ));
    let mut p = import_record(&m, &acme, ImportRecord::Platform, later);
    p.tenant = Some(platform.as_str().to_owned());
    assert!(is_the_record(
        &p,
        &m,
        &acme,
        ImportRecord::Platform,
        &platform
    ));
}

#[test]
fn the_marker_of_a_tenant_is_found_by_its_key() {
    let acme = TenantId::parse("acme").unwrap();
    let markers = vec![
        ("tenant_import:acm".to_owned(), "a".to_owned()),
        ("tenant_import:acme".to_owned(), "b".to_owned()),
        ("tenant_import:acme2".to_owned(), "c".to_owned()),
    ];
    assert_eq!(marker_in(&markers, &acme), Some("b"));
    assert_eq!(marker_in(&markers, &TenantId::parse("beta").unwrap()), None);
}

/// No text of a refusal or an error acts on a terminal, hides or reorders what it says, or goes
/// on without end, whatever the source, the target or the database put in it; the error kept
/// inside is as it was.
#[test]
fn no_text_of_a_refusal_or_an_error_is_shown_as_it_is() {
    use command::TenantImportError as E;
    // At the cut: 2-byte characters, so a cut at a byte would be inside one.
    let hostile = format!(
        "kid\n\u{1b}[31mred\r \u{202e}desrever\u{2066} \u{2028}\u{200b}{}",
        "\u{e9}".repeat(20_000)
    );
    let bounded = |shown: &str| {
        let hidden = |c: char| c.is_control() || attenuo_core::display_text::is_invisible(c);
        assert!(!shown.chars().any(hidden), "{shown:?}");
        assert!(
            shown.contains(
                "kid\\n\\u{1b}[31mred\\r \\u{202e}desrever\\u{2066} \\u{2028}\\u{200b}\u{e9}"
            ),
            "{shown:?}"
        );
        assert!(
            shown.chars().count() < crate::enable::DETAIL_MAX + 64,
            "{}",
            shown.len()
        );
        assert!(shown.ends_with("\u{e9} [cut]"));
    };
    let store = || AuditError::Storage(hostile.clone());
    // A refusal of the source's reader is bounded the same way.
    let read = crate::store_copy::ImportError::Refused {
        code: "bad_value",
        detail: hostile.clone(),
    };
    for e in [
        E::refused(command::codes::KEYS_MISSING, hostile.clone()),
        E::from(read),
        E::Failed(store()),
        E::NotConfirmed(hostile.clone()),
        E::Error(store()),
    ] {
        bounded(&e.to_string());
        if let E::Failed(inner) | E::Error(inner) = &e {
            assert!(inner.to_string().contains(&hostile), "the error is kept");
        }
    }
    use crate::EnableCommandError as C;
    for e in [
        C::refused(crate::enable::REFUSED_IN_USE, hostile.clone()),
        C::Refused {
            code: crate::enable::REFUSED_IN_USE,
            detail: hostile.clone(),
        },
        C::from(AuditError::Tenancy {
            code: crate::enable::REFUSED_TENANT_ROWS,
            detail: hostile.clone(),
        }),
        C::NotConfirmed(hostile.clone()),
        C::Failed(store()),
    ] {
        bounded(&e.to_string());
        if let C::Failed(inner) = &e {
            assert!(inner.to_string().contains(&hostile), "the error is kept");
        }
    }
}

/// A refusal's detail carries the source's text escaped and cut: no control character (a
/// line break, an escape sequence) reaches a terminal or a log, and no detail is longer than
/// its bound, whatever the source holds.
#[test]
fn a_refusal_detail_is_escaped_and_bounded() {
    let hostile = format!("kid\n\u{1b}[31mred\r{}", "x".repeat(20_000));
    let e = command::TenantImportError::refused(command::codes::KEYS_MISSING, hostile.clone());
    let shown = e.to_string();
    assert!(!shown.chars().any(char::is_control), "{shown:?}");
    assert!(shown.contains("kid\\n\\u{1b}[31mred\\r"), "{shown:?}");
    assert!(
        shown.chars().count() < command::DETAIL_MAX + 64,
        "{}",
        shown.len()
    );
    assert!(shown.ends_with("[cut]"));
    // A refusal of the source's reader is bounded the same way.
    let e = command::TenantImportError::from(crate::store_copy::ImportError::Refused {
        code: "bad_value",
        detail: hostile,
    });
    assert!(!e.to_string().chars().any(char::is_control));
    // So are the errors that are no refusal: a database's error may quote a value of the
    // source.
    let hostile = || format!("value\n\u{1b}[2K{}", "y".repeat(20_000));
    let stored = || crate::error::AuditError::Storage(hostile());
    for (e, exit) in [
        (command::TenantImportError::Failed(stored()), 3),
        (command::TenantImportError::NotConfirmed(hostile()), 4),
        (command::TenantImportError::Error(stored()), 1),
    ] {
        let shown = e.to_string();
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.contains("value\\n\\u{1b}[2K"), "{shown:?}");
        assert!(shown.chars().count() < command::DETAIL_MAX + 128);
        assert_eq!(e.exit_code(), exit);
        assert_eq!(e.code(), None);
    }
}

/// The digest a config pins covers every member of the marker: a change of any of them is
/// another digest.
#[test]
fn a_markers_digest_covers_every_member() {
    let m = marker();
    let digest = m.digest();
    assert_eq!(
        digest,
        attenuo_core::digest::sha256_bytes(m.to_text().as_bytes())
    );
    let members: Vec<String> = serde_json::to_value(&m)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let other = serde_json::to_value(marker()).unwrap();
    for member in &members {
        let mut v = serde_json::to_value(&m).unwrap();
        v[member] = match member.as_str() {
            "state" => "undone".into(),
            "source_head_seq" => 11.into(),
            "source_head_hash" | "source_digest" => "ef".repeat(32).into(),
            "operator" => "someone-else".into(),
            "at" => "2020-01-01T00:00:00Z".into(),
            // Keys and ids: those of another marker.
            _ => other[member].clone(),
        };
        let changed: TenantImportMarker = serde_json::from_value(v).unwrap();
        assert_ne!(changed.digest(), digest, "{member}");
    }
    assert_eq!(members.len(), 10, "{members:?}");
}

/// A pin is `sha256:` and 64 lower-case hex digits, nothing else, and stands for one marker.
#[test]
fn a_pin_is_a_digest_of_the_marker_as_stored() {
    let acme = TenantId::parse("acme").unwrap();
    let text = marker().to_text();
    let hex = attenuo_core::digest::sha256_bytes(text.as_bytes());
    for bad in [
        "".to_owned(),
        hex.clone(),
        format!("sha256:{}", &hex[1..]),
        format!("sha256:{hex}0"),
        format!("sha256:{}", "AB".repeat(32)),
        format!("sha512:{hex}"),
        format!(" sha256:{hex}"),
    ] {
        let mut pins = ImportPins::none();
        assert!(pins.pin(acme.clone(), &bad).is_err(), "{bad:?}");
        assert_eq!(pins, ImportPins::none(), "{bad:?}");
    }
    let mut pins = ImportPins::none();
    pins.pin(acme.clone(), &format!("sha256:{hex}")).unwrap();
    assert_eq!(pins.matches(&acme, &text), Some(true));
    assert_eq!(pins.matches(&acme, &marker().to_text()), Some(false));
    let beta = TenantId::parse("beta").unwrap();
    assert_eq!(pins.matches(&beta, &text), None);
}
