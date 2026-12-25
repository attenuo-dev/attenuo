//! A decision whose audit record is stored sealed (ADR-0040): the store gives back what is in
//! the clear, and the caller is told what the decision was, not what the entry shows of it.

use std::sync::Arc;

use attenuo_audit::record_seal::testing::TestRecordSealing;
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{AuditSink, LeaseRegistry, MemoryLeaseStore, SqliteAudit, SqliteLeaseStore};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, TenantId,
    ToolCall,
};
use attenuo_policy::{Guard, PolicyEngineBuilder, ToolAttrs, ToolCatalog};
use attenuo_proxy::CallContext;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use super::{Pipeline, SharedPolicy};

#[test]
fn a_decision_with_a_sealed_record_names_its_policies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let audit = Arc::new(SqliteAudit::open(&path).unwrap());
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let of: Arc<dyn ChainKeyRecords> = audit.clone();
    let sealing = TestRecordSealing::new(&[TenantId::default_tenant()], &rows, Arc::downgrade(&of));

    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(MemoryLeaseStore::new());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let guard = Guard::parse(
        r#"@id("no-wipe") forbid(principal, action == Action::"bank/wipe", resource);"#,
    )
    .unwrap();
    let engine = PolicyEngineBuilder::new()
        .with_catalog(
            ToolCatalog::new()
                .with("bank", "send", ToolAttrs::new())
                .with("bank", "wipe", ToolAttrs::new()),
        )
        .with_platform_guard(Arc::new(guard))
        .with_policies_str(r#"@id("open") permit(principal, action, resource);"#)
        .build()
        .unwrap();
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        audit.clone(),
    );
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter(["send", "wipe"].map(|tool| Capability::new("bank", tool))),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let ctx = CallContext {
        token_presented: true,
        ..CallContext::default()
    };
    let decide =
        |tool: &str| p.decide_with(&chain, &ToolCall::new("bank", tool, json!({})), &ctx, now);

    let calls = ["send", "wipe", "burn"];
    let clear = calls.map(decide);
    let allowed = clear.each_ref().map(|d| d.is_allow());
    assert_eq!(allowed, [true, false, false], "{clear:#?}");
    assert!(!clear[0].policy_ids.is_empty() && clear[1].policy_source.is_some());
    audit.set_record_sealing(sealing).unwrap();
    for (clear, sealed) in clear.into_iter().zip(calls.map(decide)) {
        let entry = audit.range(sealed.audit_seq.unwrap(), 1).unwrap().remove(0);
        assert!(entry.is_sealed() && entry.record.policy_ids.is_empty());
        assert_eq!(sealed.decision, clear.decision);
        assert_eq!(sealed.reason, clear.reason);
        assert_eq!(sealed.policy_ids, clear.policy_ids);
        assert_eq!(sealed.policy_source, clear.policy_source);
    }
}

/// A caller that is given diagnostics reads neither the key nor why it cannot be used. Every other
/// error of the store is told as it was.
#[test]
fn a_diagnostic_does_not_say_why_a_key_cannot_be_used() {
    use attenuo_audit::{AuditError, SealingFault};
    let sealing = |kind| AuditError::Sealing {
        kind,
        detail: "key `dek-1`: the key was withdrawn".into(),
    };
    for kind in [
        SealingFault::Unavailable,
        SealingFault::Withdrawn,
        SealingFault::KeyRefused,
    ] {
        let text = super::pipeline::told(&sealing(kind));
        assert_eq!(
            text, "a key that stored values are sealed with cannot be used",
            "{kind:?}"
        );
    }
    for e in [
        sealing(SealingFault::Refused),
        AuditError::Storage("the disk is full".into()),
    ] {
        assert_eq!(super::pipeline::told(&e), e.to_string());
    }
}
