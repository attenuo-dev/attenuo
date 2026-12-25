//! A decision whose audit append fails with its outcome open (ADR-0037 section 10): the
//! store looked the record up, and only a record confirmed absent gives its run-limit charge
//! and its approval back. The caller is denied (`audit_error`) whatever the outcome. The
//! failures are injected at the audit log's `COMMIT` (`SqliteAudit::fail_next_commit`).

use std::sync::Arc;

use attenuo_audit::{
    ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditError, AuditLog, CommitFault,
    LeaseRegistry, MemoryLeaseStore, RunLimits, SqliteAudit,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, Limits, OriginatingUser, ToolCall,
};
use attenuo_policy::{PolicyEngineBuilder, ToolAttrs, ToolCatalog};
use attenuo_proxy::CallContext;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use super::{Pipeline, SharedPolicy, REASON_AUDIT_ERROR, REASON_LEASE_REVOKED};

/// What the run looks like after the decision whose append failed.
#[derive(Debug, PartialEq, Eq)]
struct After {
    /// The approval the decision took, as it is now.
    approval: ApprovalState,
    /// The decision's charge is still there (an operator refund would find it).
    charged: bool,
    /// The decision's record is in the audit log.
    in_log: bool,
}

/// A gated `bank/send` with a run limit: ask, grant, then the call that takes the approval
/// and is charged, with its audit commit failing as `fault` says.
fn run(fault: CommitFault, lookup_answers: bool) -> (After, String) {
    let (after, metrics, _) = run_on(
        Arc::new(SqliteAudit::open_in_memory().unwrap()),
        |audit, _, _| {
            audit.fail_next_commit(fault, lookup_answers);
        },
    );
    (after, metrics)
}

/// As [`run`], on `audit`, with `before_call` run just before the call whose append fails;
/// also the decision's diagnostics.
fn run_on(
    audit: Arc<SqliteAudit>,
    before_call: impl FnOnce(&SqliteAudit, &DelegationChain, &ToolCall),
) -> (After, String, Vec<String>) {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(MemoryLeaseStore::new());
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
        CapabilitySet::from_iter([
            Capability::new("bank", "send").with_limits(Limits::default().with_calls(5))
        ]),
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
    let asked = p.decide_with(&chain, &call, &ctx, now);
    let approval = asked.approval.expect("an approval is opened").approval_id;
    let operator = Approver {
        subject: "urn:attenuo:admin".into(),
        method: ApprovalMethod::AdminToken,
    };
    leases
        .decide_approval(&approval.to_string(), true, &operator, now)
        .unwrap();

    before_call(&audit, &chain, &call);
    let d = p.decide_with(&chain, &call, &ctx, now);
    // Denied whatever the outcome (ADR-0037 section 10, rule 4).
    assert!(!d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, REASON_AUDIT_ERROR, "{d:#?}");
    assert_eq!(d.audit_seq, None);

    let id = d.decision_id.to_string();
    let charged = match leases.refund(&id, now) {
        Ok(_) => true,
        Err(AuditError::ChargeRefunded(_)) => false,
        Err(e) => panic!("{e}"),
    };
    let after = After {
        approval: leases
            .approval(&approval.to_string())
            .unwrap()
            .unwrap()
            .state,
        charged,
        in_log: audit.entry_by_record_id(&id).unwrap().is_some(),
    };
    (after, p.metrics().render(), d.diagnostics)
}

/// An I/O error at the commit with the record in the log: no refund, no give-back, denied.
#[test]
fn a_record_found_after_a_failed_commit_keeps_its_charge_and_its_approval() {
    let (after, metrics) = run(CommitFault::ErrorAfterCommit, true);
    assert_eq!(
        after,
        After {
            approval: ApprovalState::Consumed,
            charged: true,
            in_log: true,
        }
    );
    assert!(metrics.contains("attenuo_audit_append_outcome_unknown_total 1\n"));
    assert!(metrics.contains("attenuo_budget_refunds_total{source=\"audit_error\"} 0\n"));
}

/// The record confirmed absent (the commit was left open by `SQLITE_BUSY` and rolled back):
/// both the refund and the give-back happen, as before.
#[test]
fn a_record_confirmed_absent_is_refunded_and_its_approval_given_back() {
    let (after, metrics) = run(CommitFault::BusyLeftOpen, true);
    assert_eq!(
        after,
        After {
            approval: ApprovalState::Granted,
            charged: false,
            in_log: false,
        }
    );
    assert!(metrics.contains("attenuo_audit_append_outcome_unknown_total 0\n"));
    assert!(metrics.contains("attenuo_budget_refunds_total{source=\"audit_error\"} 1\n"));
}

/// ADR-0038: another process appended to the log, so the store's single-writer latch refuses
/// the append before it writes anything. The record is certainly absent: the charge is
/// refunded and the approval given back, and the caller sees the fixed text, with no seq.
#[test]
fn a_record_refused_by_the_single_writer_latch_is_refunded_and_its_approval_given_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    let audit = Arc::new(
        SqliteAudit::open(&path)
            .unwrap()
            .with_single_writer()
            .unwrap(),
    );
    let (after, metrics, diagnostics) = run_on(audit, |_, chain, call| {
        let other = SqliteAudit::open(&path).unwrap();
        let now = OffsetDateTime::now_utc();
        let r = attenuo_core::DecisionRecord::new(
            now,
            attenuo_core::Decision::Deny,
            "another_writer",
            chain,
            call,
            vec![],
        );
        attenuo_audit::AuditSink::append(&other, r).unwrap();
    });
    assert_eq!(
        after,
        After {
            approval: ApprovalState::Granted,
            charged: false,
            in_log: false,
        }
    );
    assert!(metrics.contains("attenuo_audit_append_outcome_unknown_total 0\n"));
    assert!(metrics.contains("attenuo_budget_refunds_total{source=\"audit_error\"} 1\n"));
    assert_eq!(
        diagnostics,
        [format!(
            "audit append failed: {}",
            crate::error::AUDIT_SINGLE_WRITER_LATCHED_DETAIL
        )]
    );
}

/// A disk fault at the commit that SQLite rolled back itself: the lookup finds no row, but
/// the batch may still come back at the next WAL recovery. Nothing is refunded or given back.
#[test]
fn a_disk_fault_at_the_commit_keeps_the_charge_and_the_approval_with_no_row() {
    let (after, metrics) = run(CommitFault::AutoRolledBack, true);
    assert_eq!(
        after,
        After {
            approval: ApprovalState::Consumed,
            charged: true,
            in_log: false,
        }
    );
    assert!(metrics.contains("attenuo_audit_append_outcome_unknown_total 1\n"));
    assert!(metrics.contains("attenuo_budget_refunds_total{source=\"audit_error\"} 0\n"));
}

/// No answer from the lookup: nothing is refunded or given back, whether the record is in
/// the log or not.
#[test]
fn no_answer_from_the_lookup_refunds_nothing() {
    for (fault, in_log) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::AutoRolledBack, false),
        (CommitFault::BusyLeftOpen, false),
    ] {
        let (after, metrics) = run(fault, false);
        assert_eq!(
            after,
            After {
                approval: ApprovalState::Consumed,
                charged: true,
                in_log,
            },
            "{fault:?}"
        );
        assert!(metrics.contains("attenuo_audit_append_outcome_unknown_total 1\n"));
        assert!(metrics.contains("attenuo_budget_refunds_total{source=\"audit_error\"} 0\n"));
    }
}

/// The lease re-check after the append (ADR-0037 section 11) stops an allowed call, and the
/// follow-up `deny` record's own append answers `OutcomeUnknown` (found, or no row after a
/// disk fault): the call is still refused, `lease_recheck_unrecorded_total` counts it, and
/// the caller gets no audit seq for the follow-up.
#[test]
fn a_follow_up_deny_whose_outcome_is_unknown_still_refuses_the_call() {
    for (fault, follow_up_in_log) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::AutoRolledBack, false),
    ] {
        let now = OffsetDateTime::now_utc();
        let leases = Arc::new(MemoryLeaseStore::new());
        leases
            .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
            .unwrap();
        let audit = Arc::new(SqliteAudit::open_in_memory().unwrap());
        let engine = PolicyEngineBuilder::new()
            .with_catalog(ToolCatalog::new().with("bank", "balance", ToolAttrs::new()))
            .with_policies_str("permit(principal, action, resource);")
            .build()
            .unwrap();
        let p = Pipeline::new(
            Arc::new(SharedPolicy::new(engine)),
            leases.clone(),
            audit.clone(),
        );
        // After the allow is written: revoke its lease, and make the next commit (the
        // follow-up's) fail.
        let (l, a) = (leases.clone(), audit.clone());
        let done = std::sync::atomic::AtomicBool::new(false);
        p.set_after_append_hook(move |d| {
            if d.is_allow() && !done.swap(true, std::sync::atomic::Ordering::SeqCst) {
                l.revoke(&LeaseId::new("l1"), "test", now).unwrap();
                a.fail_next_commit(fault, true);
            }
        });
        let chain = DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("bank", "balance")]),
            now,
            Duration::hours(1),
            LeaseId::new("l1"),
        )
        .unwrap();
        let chain = super::bind_hops(&*leases, chain);
        let d = p.decide(&chain, &ToolCall::new("bank", "balance", json!({})), now);
        assert!(!d.is_allow(), "{fault:?}: {d:#?}");
        assert_eq!(d.reason, REASON_LEASE_REVOKED, "{fault:?}");
        assert_eq!(d.audit_seq, None, "{fault:?}");
        assert_eq!(
            audit.len().unwrap(),
            if follow_up_in_log { 2 } else { 1 },
            "{fault:?}"
        );
        let metrics = p.metrics().render();
        assert!(
            metrics.contains("attenuo_lease_recheck_unrecorded_total 1\n"),
            "{fault:?}"
        );
        assert!(
            metrics.contains("attenuo_audit_append_outcome_unknown_total 1\n"),
            "{fault:?}"
        );
    }
}
