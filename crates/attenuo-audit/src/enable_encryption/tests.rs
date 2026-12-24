//! The state a store is in, from every combination of facts, and the record of the step.

use time::macros::datetime;

use super::*;

fn facts() -> impl Iterator<Item = EncryptionFacts> {
    let forms = [
        HmacFacts::Clear,
        HmacFacts::Sealed { held: false },
        HmacFacts::Sealed { held: true },
    ];
    let readers = [None, Some(1), Some(2), Some(3), Some(4)];
    (0u8..32).flat_map(move |bits| {
        forms.into_iter().flat_map(move |hmac_keys| {
            readers.into_iter().map(move |reader| EncryptionFacts {
                reader,
                record: (bits & 1 != 0).then_some(4),
                pruned: bits & 2 != 0,
                key_rows: bits & 4 != 0,
                index_key: bits & 8 != 0,
                hmac_keys,
                sealed_entry: bits & 16 != 0,
            })
        })
    })
}

/// Written the other way round from the code: what each state must have, and no more.
#[test]
fn a_state_is_what_the_steps_writes_leave_and_anything_else_is_refused() {
    let mut seen = [0u32; 4];
    for f in facts() {
        let sealed = f.hmac_keys != HmacFacts::Clear;
        let began = f.record.is_some() || f.key_rows || sealed;
        let gate = matches!(f.reader, Some(3 | 4));
        // A prune, and a sealed entry, are a server's, which needs the keys sealed first.
        let recorded = match sealed {
            true => f.record.is_some() || f.pruned,
            false => f.record.is_some() && !f.sealed_entry,
        };
        let held = f.hmac_keys != HmacFacts::Sealed { held: false };
        let (want, i) = match (began, gate && recorded && held) {
            (false, _) => (Some(EncryptionState::NotEnabled), 0),
            (true, false) => (None, 3),
            (true, true) if sealed && f.index_key => (Some(EncryptionState::Enabled), 2),
            (true, true) => (Some(EncryptionState::Unfinished), 1),
        };
        seen[i] += 1;
        match (judge(&f), want) {
            (Ok(state), Some(want)) => assert_eq!(state, want, "{f:?}"),
            (Err(AuditError::Storage(why)), None) => {
                assert!(why.contains("changed outside attenuo"), "{why}");
            }
            (got, want) => panic!("{f:?}: {got:?}, not {want:?}"),
        }
    }
    assert!(seen.iter().all(|n| *n > 0), "{seen:?}");
}

#[test]
fn the_record_is_known_by_every_member_but_its_digest() {
    let at = datetime!(2026-12-23 10:00 UTC);
    let id = Uuid::from_u128(7);
    let r = enable_encryption_record("ops.1", "file", "file:/etc/attenuo/kek", id, at).unwrap();
    assert_eq!(r.originating_subject, "urn:attenuo:admin:ops.1");
    assert_eq!(
        r.arguments_digest,
        sha256_json(&serde_json::json!({"backend": "file", "key_ref": "file:/etc/attenuo/kek"}))
    );
    assert_eq!(r.format_version(), 1, "any build may write it");
    assert!(is_enable_record(&r));
    // The last clear full record: nothing takes it after a sealed one.
    assert!(!crate::sealed_log::clear_after_sealed(&r));
    let changes: [fn(&mut DecisionRecord); 7] = [
        |r| r.tool = "encryption.enabled".into(),
        |r| r.server = "github".into(),
        |r| r.kind = RecordKind::Decision,
        |r| r.decision = Decision::Deny,
        |r| r.originating_subject = "urn:attenuo:admin:a b".into(),
        |r| r.originating_subject = "ops.1".into(),
        |r| r.tenant = Some("acme".into()),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let mut other = r.clone();
        change(&mut other);
        assert!(!is_enable_record(&other), "change {i}");
    }
    let refused = enable_encryption_record("Ops", "file", "k", id, at);
    assert!(matches!(refused, Err(AuditError::Tenancy { code, .. }) if code == "operator_invalid"));
}
