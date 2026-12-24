//! The record of the step.

use time::macros::datetime;

use super::*;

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
