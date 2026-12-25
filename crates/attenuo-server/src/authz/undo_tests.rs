//! A gated call whose `approval_request` record cannot be written, and whose pending
//! approval then cannot be removed either: the approval is held in memory (see
//! `authz::quarantine`), so no call joins it or uses it.

use std::sync::Arc;

use attenuo_audit::{
    ApprovalMethod, ApprovalStore, Approver, AuditEntry, AuditError, AuditSink, LeaseRegistry,
    MemoryAudit, SqliteLeaseStore, VerifyReport,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DecisionRecord, DelegationChain, LeaseId, OriginatingUser,
    RecordKind, ToolCall,
};
use attenuo_policy::{PolicyEngineBuilder, ToolAttrs, ToolCatalog};
use attenuo_proxy::CallContext;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use super::{Pipeline, SharedPolicy};

/// A memory log that refuses every `approval_request` record.
#[derive(Default)]
struct NoRequests(MemoryAudit);

impl AuditSink for NoRequests {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        if record.kind == RecordKind::ApprovalRequest {
            return Err(AuditError::Storage("disk full".into()));
        }
        self.0.append(record)
    }
    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        self.0.head()
    }
    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        self.0.range(from_seq, limit)
    }
    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        self.0.verify_chain()
    }
}

#[test]
fn a_pending_approval_that_cannot_be_removed_is_not_offered_or_used() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    // Every removal of an approval fails.
    leases
        .with_connection(|c| {
            c.execute_batch(
                "CREATE TRIGGER undo_fault BEFORE DELETE ON approvals \
                 BEGIN SELECT RAISE(ABORT, 'injected undo fault'); END;",
            )
            .map_err(|e| AuditError::Storage(e.to_string()))
        })
        .unwrap();
    let engine = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("bank", "send", ToolAttrs::new()))
        .with_policies_str(
            r#"permit(principal, action, resource);
@id("ask")
@obligation("approval")
forbid (principal, action == Action::"bank/send", resource)
when { !context.approval.present };"#,
        )
        .build()
        .unwrap();
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        Arc::new(NoRequests::default()),
    );
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("bank", "send")]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let ctx = CallContext {
        token_presented: true,
        ..CallContext::default()
    };

    let d = p.decide_with(&chain, &call, &ctx, now);
    assert!(!d.is_allow(), "{d:#?}");
    assert!(d.approval.is_none(), "{d:#?}");
    let pending = leases.pending_approvals(10).unwrap();
    assert_eq!(pending.len(), 1, "the removal was meant to fail");
    let id = pending[0].id.clone();
    let metrics = p.metrics().render();
    assert!(
        metrics.contains("attenuo_undo_failed_total{kind=\"approval_request\"} 1\n"),
        "{metrics}"
    );
    assert!(p.quarantine().undo_failed(now));

    // The identical retry would join the stored approval: it is not offered.
    let d = p.decide_with(&chain, &call, &ctx, now);
    assert!(d.approval.is_none(), "{d:#?}");
    assert!(
        d.diagnostics.iter().any(|m| m.contains("was not recorded")),
        "{d:#?}"
    );
    // Granted anyway (another node, or a route that did not look): no call can use it.
    let operator = Approver {
        subject: "urn:attenuo:admin".into(),
        method: ApprovalMethod::AdminToken,
    };
    leases.decide_approval(&id, true, &operator, now).unwrap();
    let d = p.decide_with(&chain, &call, &ctx, now);
    assert!(!d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:#?}");
    // Once the approval has expired the hold is gone, and so is the approval.
    assert!(!p.quarantine().undo_failed(pending[0].expires_at));
}

/// A call that takes an approval whose grant is still being recorded, and whose wait for
/// that record runs out, is refused, and the approval stays spent.
#[test]
fn a_wait_for_a_grant_that_runs_out_refuses_the_call() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let engine = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("bank", "send", ToolAttrs::new()))
        .with_policies_str(
            r#"permit(principal, action, resource);
@id("ask")
@obligation("approval")
forbid (principal, action == Action::"bank/send", resource)
when { !context.approval.present };"#,
        )
        .build()
        .unwrap();
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        Arc::new(MemoryAudit::default()),
    )
    .with_decide_wait(std::time::Duration::ZERO);
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("bank", "send")]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let ctx = CallContext {
        token_presented: true,
        ..CallContext::default()
    };
    let id = p
        .decide_with(&chain, &call, &ctx, now)
        .approval
        .expect("an approval is opened")
        .approval_id
        .to_string();
    let operator = Approver {
        subject: "urn:attenuo:admin".into(),
        method: ApprovalMethod::AdminToken,
    };
    // The grant is in the store, its record is still being written.
    let deciding = p.quarantine().begin_decide(&id, p.metrics());
    leases.decide_approval(&id, true, &operator, now).unwrap();
    let d = p.decide_with(&chain, &call, &ctx, now);
    assert!(!d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:#?}");
    assert!(
        d.diagnostics
            .iter()
            .any(|m| m.contains("not recorded in time")),
        "{d:#?}"
    );
    drop(deciding);
    assert_eq!(
        leases.approval(&id).unwrap().unwrap().state,
        attenuo_audit::ApprovalState::Consumed
    );
}

/// A pending approval whose request record failed is held before its removal is tried, so
/// that an operator listing pending approvals cannot decide it, and no call take it, while
/// the removal runs. The hold stays once the approval is removed.
#[test]
fn a_pending_approval_is_held_before_its_removal_is_tried() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let engine = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("bank", "send", ToolAttrs::new()))
        .with_policies_str(
            r#"permit(principal, action, resource);
@id("ask")
@obligation("approval")
forbid (principal, action == Action::"bank/send", resource)
when { !context.approval.present };"#,
        )
        .build()
        .unwrap();
    let p = Arc::new(Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        Arc::new(NoRequests::default()),
    ));
    let seen: Arc<std::sync::Mutex<Option<(String, bool)>>> = Arc::default();
    {
        let (weak, leases, seen) = (Arc::downgrade(&p), leases.clone(), seen.clone());
        p.quarantine().set_hook(move |at| {
            if at != super::quarantine::HookPoint::BeforeRequestUndo {
                return;
            }
            let p = weak.upgrade().expect("the pipeline is alive");
            let pending = leases.pending_approvals(10).unwrap();
            let id = pending[0].id.clone();
            let held = p.quarantine().approval_held(&id, now);
            *seen.lock().unwrap() = Some((id, held));
        });
    }
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("bank", "send")]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let ctx = CallContext {
        token_presented: true,
        ..CallContext::default()
    };
    let d = p.decide_with(&chain, &call, &ctx, now);
    assert!(!d.is_allow(), "{d:#?}");
    let (id, held) = seen.lock().unwrap().take().expect("the hook ran");
    assert!(
        held,
        "the approval was decidable while its removal was tried"
    );
    // Removed, and still held; no undo failed.
    assert!(leases.approval(&id).unwrap().is_none());
    assert!(p.quarantine().approval_held(&id, now));
    assert!(!p.quarantine().undo_failed(now));
}
