//! The lease re-check after the append (ADR-0037 section 11, PR 4c).
//!
//! Every test lands a revocation (or an expiry) at a fixed point with
//! [`Pipeline::set_after_append_hook`], which runs once a decision's records are written and
//! before the re-check, or, for a request whose body is still on its way, at the server's
//! `100 Continue` (sent when the handler starts to read the body): no sleeps, no timing. The
//! first part drives the pipeline over memory
//! stores; the second drives the whole server over HTTP in front of a fake MCP server, once
//! per forward path, and counts what reached the upstream.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_audit::{
    ApprovalStore, AuditEntry, AuditError, AuditSink, LeaseRegistry, MemoryAudit, MemoryLeaseStore,
    RunLimits, VerifyReport,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Clock, Decision, DecisionRecord, DelegationChain, LeaseId,
    Limits, ManualClock, OriginatingUser, RecordKind, ToolCall,
};
use attenuo_policy::{ArgType, PolicyEngineBuilder, ToolAttrs};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::{CallContext, ExtAuthzRoute, UpstreamConfig};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::*;
use crate::state::AppState;

// ---------------------------------------------------------------------------------------------
// The pipeline, over memory stores.
// ---------------------------------------------------------------------------------------------

/// A memory log whose appends of follow-up records (a `decision` record that names another
/// decision) fail while `fail` is set.
#[derive(Default)]
struct NoFollowUp {
    inner: MemoryAudit,
    fail: AtomicBool,
}

impl AuditSink for NoFollowUp {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        if self.fail.load(Ordering::SeqCst)
            && record.kind == RecordKind::Decision
            && record.decision_id.is_some()
        {
            return Err(AuditError::Storage("disk full".into()));
        }
        self.inner.append(record)
    }
    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        self.inner.head()
    }
    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        self.inner.range(from_seq, limit)
    }
    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        self.inner.verify_chain()
    }
}

const POLICY: &str = r#"
permit(principal, action, resource);

@id("ask")
@obligation("approval")
forbid(principal, action == Action::"bank/send", resource)
unless { context.approval.present };

@id("never")
forbid(principal, action == Action::"bank/close", resource);
"#;

fn user(now: OffsetDateTime) -> OriginatingUser {
    OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    }
}

/// A one-hop chain on lease `l1` that may call `bank:*`, with a `calls` limit of 5.
fn root(now: OffsetDateTime) -> DelegationChain {
    DelegationChain::root(
        user(now),
        AgentId::new("planner"),
        CapabilitySet::from_iter([
            Capability::new("bank", "*").with_limits(Limits::default().with_calls(5))
        ]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

/// The pipeline over `leases` and `audit`, with `l1` registered.
fn pipeline(
    leases: Arc<MemoryLeaseStore>,
    audit: Arc<dyn AuditSink>,
    now: OffsetDateTime,
) -> Pipeline {
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    super::bind_hops(&*leases, root(now));
    pipeline_over(leases, audit)
}

/// The pipeline over any lease store, which must hold `l1` already.
fn pipeline_over(
    leases: Arc<dyn attenuo_audit::TenantLeaseStore>,
    audit: Arc<dyn AuditSink>,
) -> Pipeline {
    let catalog = ["send", "close", "balance", "history"]
        .into_iter()
        .fold(attenuo_policy::ToolCatalog::new(), |c, t| {
            c.with("bank", t, ToolAttrs::new())
        });
    let engine = PolicyEngineBuilder::new()
        .with_catalog(catalog)
        .with_policies_str(POLICY)
        .with_unknown_tools(attenuo_policy::UnknownTools::Allow)
        .build()
        .unwrap();
    Pipeline::new(Arc::new(SharedPolicy::new(engine)), leases, audit)
}

/// The request presented the hop's token (so a gated call may open an approval).
fn presented() -> CallContext {
    CallContext {
        token_presented: true,
        ..CallContext::default()
    }
}

/// Revoke `lease` in the hook, after the first allowed decision is written.
fn revoke_after_first_allow(
    p: &Pipeline,
    leases: &Arc<MemoryLeaseStore>,
    lease: &str,
    now: OffsetDateTime,
) {
    let (leases, lease) = (leases.clone(), LeaseId::new(lease));
    let done = AtomicBool::new(false);
    p.set_after_append_hook(move |d| {
        if d.is_allow() && !done.swap(true, Ordering::SeqCst) {
            leases.revoke(&lease, "test", now).unwrap();
        }
    });
}

fn metric(p: &Pipeline, line: &str) -> bool {
    p.metrics().render().contains(line)
}

/// A lease revoked between the first check and the re-check stops the allowed call: the
/// caller gets `lease_revoked`, the log holds the allow and then a `deny` that names it, the
/// chain verifies, and both records are counted.
#[test]
fn a_revocation_after_the_check_stops_the_allowed_call_with_a_follow_up() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    revoke_after_first_allow(&p, &leases, "l1", now);
    let call = ToolCall::new("bank", "balance", json!({}));
    let d = p.decide(&root(now), &call, now);
    assert_eq!(d.decision, Decision::Deny, "{d:#?}");
    assert_eq!(d.reason, REASON_LEASE_REVOKED);
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 2);
    let (allow, stop) = (&entries[0].record, &entries[1].record);
    assert_eq!(allow.decision, Decision::Allow);
    assert_eq!(allow.decision_id, None);
    assert_eq!(stop.kind, RecordKind::Decision);
    assert_eq!(stop.decision, Decision::Deny);
    assert_eq!(stop.reason, REASON_LEASE_REVOKED);
    assert_eq!(stop.decision_id, Some(allow.id));
    assert_eq!(
        (stop.server.as_str(), stop.tool.as_str()),
        ("bank", "balance")
    );
    assert!(stop.policy_ids.is_empty());
    assert_eq!(d.decision_id, stop.id);
    assert_eq!(d.audit_seq, Some(entries[1].seq));
    assert!(d.policy_ids.is_empty() && d.consumed_approval.is_none() && d.charged.is_none());
    assert!(audit.verify_chain().unwrap().ok);
    assert!(metric(
        &p,
        "attenuo_decisions_total{decision=\"allow\",reason=\"policy_allow\"} 1\n"
    ));
    assert!(metric(
        &p,
        "attenuo_decisions_total{decision=\"deny\",reason=\"lease_revoked\"} 1\n"
    ));
    assert!(metric(&p, "attenuo_lease_recheck_unrecorded_total 0\n"));
}

/// The whole chain is re-checked: a revoked ancestor stops the call although the calling
/// hop's own lease is still live (registered here without its parent, so the revocation does
/// not reach it).
#[test]
fn a_revoked_ancestor_stops_the_allowed_call() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    leases
        .register(&LeaseId::new("l2"), None, now + Duration::hours(1))
        .unwrap();
    let child = root(now)
        .extend(
            AgentId::new("coder"),
            CapabilitySet::from_iter([Capability::new("bank", "balance")]),
            now,
            Duration::minutes(30),
            LeaseId::new("l2"),
            8,
        )
        .unwrap();
    let child = super::bind_hops(&*leases, child);
    revoke_after_first_allow(&p, &leases, "l1", now);
    let d = p.decide(&child, &ToolCall::new("bank", "balance", json!({})), now);
    assert_eq!(d.reason, REASON_LEASE_REVOKED, "{d:#?}");
    assert!(
        leases
            .check_all(&[&LeaseId::new("l2")], now)
            .unwrap()
            .active
    );
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].record.decision_id, Some(entries[0].record.id));
    assert!(audit.verify_chain().unwrap().ok);
}

/// The re-check uses the first check's rules, at the time it runs: a lease that expired
/// while the call was decided stops it with `lease_expired`.
#[test]
fn a_lease_that_expired_meanwhile_stops_the_allowed_call() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    // Live at `now`, expired a nanosecond later; the decision takes longer than that.
    leases
        .renew(&LeaseId::new("l1"), now + Duration::nanoseconds(1), now)
        .unwrap();
    let d = p.decide(
        &root(now),
        &ToolCall::new("bank", "balance", json!({})),
        now,
    );
    assert_eq!(d.reason, REASON_LEASE_EXPIRED, "{d:#?}");
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].record.decision, Decision::Allow);
    assert_eq!(entries[1].record.reason, REASON_LEASE_EXPIRED);
    assert_eq!(entries[1].record.decision_id, Some(entries[0].record.id));
}

/// A live chain is not stopped, and a denial is not re-checked: no follow-up either way.
#[test]
fn a_live_chain_or_a_denial_writes_no_follow_up() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    let chain = root(now);
    let d = p.decide(&chain, &ToolCall::new("bank", "balance", json!({})), now);
    assert!(d.is_allow(), "{d:#?}");
    // Revoked after a denial was written: the denial stands as it is.
    let leases2 = leases.clone();
    p.set_after_append_hook(move |d| {
        if !d.is_allow() {
            leases2.revoke(&LeaseId::new("l1"), "test", now).unwrap();
        }
    });
    let d = p.decide(&chain, &ToolCall::new("bank", "close", json!({})), now);
    assert_eq!(d.reason, attenuo_policy::REASON_POLICY_DENY);
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.record.decision_id.is_none()));
}

/// A follow-up that cannot be written is counted, and the call is still refused.
#[test]
fn a_failed_follow_up_is_counted_and_the_call_is_still_denied() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(MemoryLeaseStore::new());
    let audit = Arc::new(NoFollowUp::default());
    audit.fail.store(true, Ordering::SeqCst);
    let p = pipeline(leases.clone(), audit.clone(), now);
    revoke_after_first_allow(&p, &leases, "l1", now);
    let d = p.decide(
        &root(now),
        &ToolCall::new("bank", "balance", json!({})),
        now,
    );
    assert_eq!(d.decision, Decision::Deny);
    assert_eq!(d.reason, REASON_LEASE_REVOKED);
    assert_eq!(d.audit_seq, None);
    let entries = audit.inner.snapshot().unwrap();
    assert_eq!(entries.len(), 1, "only the allow is in the log");
    assert_ne!(d.decision_id, entries[0].record.id);
    assert!(metric(&p, "attenuo_lease_recheck_unrecorded_total 1\n"));
    assert!(metric(&p, "attenuo_audit_append_errors_total 1\n"));
}

/// A stopped call keeps its charge and its approval: the allow is in the log.
#[test]
fn a_stopped_call_is_not_refunded_and_its_approval_not_given_back() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    let chain = root(now);
    let call = ToolCall::new("bank", "send", json!({"to": "bob"}));
    let asked = p.decide_with(&chain, &call, &presented(), now);
    assert_eq!(
        asked.reason,
        attenuo_policy::REASON_APPROVAL_REQUIRED,
        "{asked:#?}"
    );
    let approval = asked.approval.unwrap().approval_id.to_string();
    let operator = attenuo_audit::Approver {
        subject: "urn:attenuo:admin".into(),
        method: attenuo_audit::ApprovalMethod::AdminToken,
    };
    leases
        .decide_approval(&approval, true, &operator, now)
        .unwrap();
    revoke_after_first_allow(&p, &leases, "l1", now);
    let d = p.decide_with(&chain, &call, &presented(), now);
    assert_eq!(d.reason, REASON_LEASE_REVOKED, "{d:#?}");
    let allow = audit
        .snapshot()
        .unwrap()
        .into_iter()
        .find(|e| e.record.decision == Decision::Allow)
        .unwrap()
        .record;
    assert!(allow.budget.is_some(), "the allow charged the calls limit");
    // Not given back: still consumed by the allow.
    let a = leases.approval(&approval).unwrap().unwrap();
    assert_eq!(a.state, attenuo_audit::ApprovalState::Consumed);
    assert_eq!(
        a.consumed_by.as_deref(),
        Some(allow.id.to_string().as_str())
    );
    // Not refunded: the charge is still there to refund, once.
    assert!(metric(
        &p,
        "attenuo_budget_refunds_total{source=\"audit_error\"} 0\n"
    ));
    leases.refund(&allow.id.to_string(), now).unwrap();
}

/// A lease store that cannot be read from the hook onward (`lease_error`): the re-check
/// fails closed, so the allowed call is stopped with a follow-up whose reason is `lease_error`.
#[test]
fn a_store_error_at_the_recheck_stops_the_allowed_call() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(super::run_lock_tests::Rendezvous::plain());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    super::bind_hops(&*leases, root(now));
    let audit = Arc::new(MemoryAudit::new());
    let p = pipeline_over(leases.clone(), audit.clone());
    let broken = leases.clone();
    p.set_after_append_hook(move |d| {
        if d.is_allow() {
            broken.no_check.store(true, Ordering::SeqCst);
        }
    });
    let d = p.decide(
        &root(now),
        &ToolCall::new("bank", "balance", json!({})),
        now,
    );
    assert_eq!(d.decision, Decision::Deny, "{d:#?}");
    assert_eq!(d.reason, REASON_LEASE_ERROR);
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].record.decision, Decision::Allow);
    assert_eq!(entries[1].record.reason, REASON_LEASE_ERROR);
    assert_eq!(entries[1].record.decision_id, Some(entries[0].record.id));
    assert_eq!(d.decision_id, entries[1].record.id);
}

/// The same through `Pipeline::recheck_allowed`: an unreadable store stops every call.
#[test]
fn recheck_allowed_fails_closed_on_a_store_error() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(super::run_lock_tests::Rendezvous::plain());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    super::bind_hops(&*leases, root(now));
    let audit = Arc::new(MemoryAudit::new());
    let p = pipeline_over(leases.clone(), audit.clone());
    let allow = Uuid::new_v4();
    let calls = [(ToolCall::new("bank", "balance", json!({})), allow)];
    assert!(p.recheck_allowed(&root(now), &calls, now).is_ok());
    leases.no_check.store(true, Ordering::SeqCst);
    let stops = p.recheck_allowed(&root(now), &calls, now).unwrap_err();
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].decision, Decision::Deny);
    assert_eq!(stops[0].reason, REASON_LEASE_ERROR);
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].record.reason, REASON_LEASE_ERROR);
    assert_eq!(entries[0].record.decision_id, Some(allow));
    assert_eq!(stops[0].decision_id, entries[0].record.id);
}

/// A follow-up that cannot be written through `Pipeline::recheck_allowed` is counted, and
/// the call is still stopped, with no record behind its id.
#[test]
fn recheck_allowed_counts_a_failed_follow_up() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(MemoryLeaseStore::new());
    let audit = Arc::new(NoFollowUp::default());
    audit.fail.store(true, Ordering::SeqCst);
    let p = pipeline(leases.clone(), audit.clone(), now);
    leases.revoke(&LeaseId::new("l1"), "test", now).unwrap();
    let calls = [(ToolCall::new("bank", "balance", json!({})), Uuid::new_v4())];
    let stops = p.recheck_allowed(&root(now), &calls, now).unwrap_err();
    assert_eq!(stops[0].decision, Decision::Deny);
    assert_eq!(stops[0].reason, REASON_LEASE_REVOKED);
    assert_eq!(stops[0].audit_seq, None);
    assert_eq!(audit.inner.len().unwrap(), 0);
    assert!(metric(&p, "attenuo_lease_recheck_unrecorded_total 1\n"));
}

/// `Pipeline::recheck_allowed`, the re-check of calls decided earlier: nothing on a live
/// chain, and one follow-up per call, in order, on a dead one.
#[test]
fn recheck_allowed_stops_each_call_of_a_dead_chain() {
    let now = OffsetDateTime::now_utc();
    let (leases, audit) = (
        Arc::new(MemoryLeaseStore::new()),
        Arc::new(MemoryAudit::new()),
    );
    let p = pipeline(leases.clone(), audit.clone(), now);
    let chain = root(now);
    let a = ToolCall::new("bank", "balance", json!({}));
    let b = ToolCall::new("bank", "history", json!({}));
    let (ia, ib) = (Uuid::new_v4(), Uuid::new_v4());
    let calls = [(a, ia), (b, ib)];
    assert!(p.recheck_allowed(&chain, &calls, now).is_ok());
    assert_eq!(audit.len().unwrap(), 0);
    leases.revoke(&LeaseId::new("l1"), "test", now).unwrap();
    let stops = p.recheck_allowed(&chain, &calls, now).unwrap_err();
    assert_eq!(stops.len(), 2);
    let entries = audit.snapshot().unwrap();
    for ((stop, entry), allow) in stops.iter().zip(&entries).zip([ia, ib]) {
        assert_eq!(stop.reason, REASON_LEASE_REVOKED);
        assert_eq!(stop.decision_id, entry.record.id);
        assert_eq!(entry.record.decision_id, Some(allow));
    }
}

// ---------------------------------------------------------------------------------------------
// The whole server, once per forward path.
// ---------------------------------------------------------------------------------------------

const ADMIN: &str = "recheck-test-admin";
const GATEWAY_SECRET: &str = "recheck-gateway-secret";

const SERVER_POLICY: &str = r#"
@id("reads")
permit(principal, action == Action::"github/read_file", resource);

@id("issues")
permit(principal, action == Action::"github/create_issue", resource);
"#;

struct Server {
    upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Spawned,
    state: Arc<AppState>,
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(upstream: FakeMcpServer) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policies.cedar");
        std::fs::write(&policy_path, SERVER_POLICY).unwrap();
        let upstream_task = upstream.spawn().await.unwrap();
        let mut cfg = crate::Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
        cfg.policy.policies_path = Some(policy_path);
        let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_file".to_string(), repo().readonly(true)),
                ("create_issue".to_string(), repo()),
                ("delete_repo".to_string(), repo().destructive(true)),
            ]),
        )]);
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream_task.url("/mcp"))];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.ext_authz = vec![ExtAuthzRoute {
            server: "github".into(),
            secret_sha256: attenuo_core::digest::sha256_bytes(GATEWAY_SECRET.as_bytes()),
            dpop_url: None,
        }];
        let clock = ManualClock::new();
        let (router, state) = crate::build_with_clock(&cfg, clock.clone()).unwrap();
        let server = spawn_router(router).await.unwrap();
        Self {
            upstream,
            _upstream_task: upstream_task,
            server,
            state,
            clock,
            client: reqwest::Client::new(),
            _dir: dir,
        }
    }

    /// A root token for `alice` and its lease.
    async fn mint(&self) -> (String, String) {
        let v: Value = self
            .client
            .post(self.server.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({
                "subject": "alice",
                "issuer": "https://idp.example",
                "agent": "coder",
                "capabilities": ["github:read_file", "github:create_issue", "github:delete_repo"],
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (
            v["access_token"].as_str().unwrap().into(),
            v["lease"].as_str().unwrap().into(),
        )
    }

    /// Revoke `lease` once the `n`th decision (counting from 1) is written.
    fn revoke_at_decision(&self, n: usize, lease: &str) {
        let (leases, lease) = (
            self.state.tenants().default_tenant().stores.leases.clone(),
            LeaseId::new(lease),
        );
        let seen = AtomicUsize::new(0);
        self.state
            .tenants()
            .default_tenant()
            .pipeline
            .set_after_append_hook(move |_| {
                if seen.fetch_add(1, Ordering::SeqCst) + 1 == n {
                    leases
                        .revoke(&lease, "test", OffsetDateTime::now_utc())
                        .unwrap();
                }
            });
    }

    /// Move the server's clock forward by `by` once the `n`th decision (counting from 1) is
    /// written.
    fn advance_at_decision(&self, n: usize, by: std::time::Duration) {
        let clock = self.clock.clone();
        let seen = AtomicUsize::new(0);
        self.state
            .tenants()
            .default_tenant()
            .pipeline
            .set_after_append_hook(move |_| {
                if seen.fetch_add(1, Ordering::SeqCst) + 1 == n {
                    clock.advance(by);
                }
            });
    }

    /// `POST /mcp/github`: the status, the decision ids header and the JSON body (or the
    /// first `data:` line of an SSE answer).
    async fn post(&self, token: &str, body: Value) -> (u16, Option<String>, Value) {
        let resp = self
            .client
            .post(self.server.url("/mcp/github"))
            .bearer_auth(token)
            .header("accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let ids = resp
            .headers()
            .get("x-attenuo-decision-id")
            .map(|v| v.to_str().unwrap().to_string());
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text)
            .ok()
            .or_else(|| {
                text.lines()
                    .find_map(|l| l.strip_prefix("data:"))
                    .and_then(|d| serde_json::from_str(d.trim()).ok())
            })
            .unwrap_or(Value::Null);
        (status, ids, body)
    }

    async fn evaluate(&self, path: &str, token: &str, body: Value) -> Value {
        let resp = self
            .client
            .post(self.server.url(path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.json().await.unwrap()
    }

    /// Send `method path` with `Expect: 100-continue` and wait for the server's `100 Continue`,
    /// which it sends when the handler starts to read the body: every check made before the
    /// body read has run by then. Then run `pending` (the body is still on its way), send
    /// the body, and return the status and the text of the answer.
    async fn paced(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
        pending: impl FnOnce(),
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut conn = tokio::net::TcpStream::connect(self.server.addr)
            .await
            .unwrap();
        // An empty body goes chunked, as its one empty chunk: the server still reads a body,
        // and asks for it with `100 Continue`, but nothing of it is there to decide on.
        let length = if body.is_empty() {
            "transfer-encoding: chunked".to_string()
        } else {
            format!("content-length: {}", body.len())
        };
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\n\
             accept: application/json, text/event-stream\r\n{length}\r\n\
             expect: 100-continue\r\nconnection: close\r\n",
            self.server.addr,
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        conn.write_all(head.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            assert_eq!(conn.read(&mut byte).await.unwrap(), 1, "closed: {got:?}");
            got.push(byte[0]);
        }
        let interim = String::from_utf8(got).unwrap();
        assert!(interim.starts_with("HTTP/1.1 100"), "{interim}");
        pending();
        let body = if body.is_empty() { "0\r\n\r\n" } else { body };
        conn.write_all(body.as_bytes()).await.unwrap();
        let mut answer = String::new();
        conn.read_to_string(&mut answer).await.unwrap();
        let status = answer
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("{answer}"));
        (status, answer)
    }

    /// Set `lease` to expire a minute from the server's clock.
    fn expire_in_a_minute(&self, lease: &str) {
        let now = self.clock.now_utc();
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .renew(&LeaseId::new(lease), now + Duration::minutes(1), now)
            .unwrap();
    }

    /// Every decision record of `github`, in log order.
    fn decisions(&self) -> Vec<DecisionRecord> {
        self.state
            .unscoped_audit()
            .range(1, 1000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .filter(|r| r.kind == RecordKind::Decision && r.server == "github")
            .collect()
    }

    /// The upstream saw no message at all.
    fn upstream_saw_nothing(&self) {
        assert!(
            self.upstream.recorded_methods().is_empty(),
            "forwarded: {:?}",
            self.upstream.recorded_methods()
        );
        assert_eq!(self.upstream.recorded_calls().len(), 0);
    }
}

fn call(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"repo": "alice/x"}}})
}

/// Each stopped allow is followed by its `deny`; returns the follow-ups.
fn stopped(records: &[DecisionRecord]) -> Vec<&DecisionRecord> {
    let follow: Vec<&DecisionRecord> = records.iter().filter(|r| r.decision_id.is_some()).collect();
    for f in &follow {
        assert_eq!(f.decision, Decision::Deny);
        assert_eq!(f.reason, REASON_LEASE_REVOKED);
        let allow = records
            .iter()
            .position(|r| Some(r.id) == f.decision_id)
            .expect("the follow-up names a record in the log");
        assert_eq!(records[allow].decision, Decision::Allow);
        // The stop names the call as its allow does, also when the call was kept without its
        // arguments.
        assert_eq!(
            (&f.server, &f.tool, &f.arguments_digest, &f.session_id),
            (
                &records[allow].server,
                &records[allow].tool,
                &records[allow].arguments_digest,
                &records[allow].session_id
            )
        );
        assert_eq!(f.leases, records[allow].leases);
        let at = records.iter().position(|r| r.id == f.id).unwrap();
        assert!(at > allow);
    }
    follow
}

fn assert_lease_denial(msg: &Value, decision_id: Uuid) {
    assert_eq!(
        msg["error"]["code"],
        json!(attenuo_proxy::jsonrpc::CODE_DENIED),
        "{msg}"
    );
    assert_eq!(msg["error"]["data"]["reason"], REASON_LEASE_REVOKED);
    assert_eq!(msg["error"]["data"]["decision_id"], json!(decision_id));
}

/// A single proxied `tools/call`: the answer is the lease denial, naming the follow-up, and
/// nothing reaches the upstream.
#[tokio::test]
async fn a_single_proxied_call_is_stopped_before_the_upstream() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(1, &lease);
    let (status, ids, body) = s.post(&token, call(1, "read_file")).await;
    assert_eq!(status, 200);
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!((records.len(), follow.len()), (2, 1));
    assert_lease_denial(&body, follow[0].id);
    assert_eq!(ids.as_deref(), Some(follow[0].id.to_string().as_str()));
    s.upstream_saw_nothing();
    assert!(s.state.unscoped_audit().verify_chain().unwrap().ok);
}

/// The same with an upstream that answers with an SSE stream: the stream is never opened.
#[tokio::test]
async fn a_call_to_a_streaming_upstream_is_stopped_before_the_upstream() {
    let s = Server::start(FakeMcpServer::new(&["read_file"]).with_sse(true)).await;
    let (token, lease) = s.mint().await;
    // Live chain: the call goes through, as an SSE answer.
    let (status, _, body) = s.post(&token, call(1, "read_file")).await;
    assert_eq!(status, 200);
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(s.upstream.recorded_calls().len(), 1);
    s.revoke_at_decision(1, &lease);
    let (_, _, body) = s.post(&token, call(2, "read_file")).await;
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!(follow.len(), 1);
    assert_lease_denial(&body, follow[0].id);
    assert_eq!(
        s.upstream.recorded_calls().len(),
        1,
        "the second call was not forwarded"
    );
}

/// A batch of two allowed calls: the revocation lands after the first one's re-check (at
/// the second decision). The second is stopped by its own re-check, the first by the
/// re-check before the forward, and nothing of the batch reaches the upstream.
#[tokio::test]
async fn a_batch_is_rechecked_just_before_the_forward() {
    let s = Server::start(FakeMcpServer::new(&["read_file", "create_issue"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(2, &lease);
    let (status, ids, body) = s
        .post(
            &token,
            json!([call(1, "read_file"), call(2, "create_issue")]),
        )
        .await;
    assert_eq!(status, 200);
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!((records.len(), follow.len()), (4, 2), "{records:#?}");
    let replies = body.as_array().unwrap();
    assert_eq!(replies.len(), 2);
    for id in [1, 2] {
        let reply = replies.iter().find(|r| r["id"] == json!(id)).unwrap();
        let tool = if id == 1 { "read_file" } else { "create_issue" };
        let f = follow.iter().find(|f| f.tool == tool).unwrap();
        assert_lease_denial(reply, f.id);
    }
    // The header names the follow-ups, not the allows.
    let header = ids.unwrap();
    for f in &follow {
        assert!(header.contains(&f.id.to_string()), "{header}");
    }
    s.upstream_saw_nothing();
    assert!(s.state.unscoped_audit().verify_chain().unwrap().ok);
}

/// A batch whose allowed call comes before a `ping` and a call the policy denies: the
/// revocation lands with the denial, after the allowed call's own re-check passed. The
/// re-check before the forward stops the allowed call, the `ping` gets the lease refusal,
/// the denial stays as it is, and nothing reaches the upstream.
#[tokio::test]
async fn a_batch_with_undecided_messages_is_not_forwarded_once_the_chain_is_dead() {
    let s = Server::start(FakeMcpServer::new(&["read_file", "delete_repo"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(2, &lease);
    let batch = json!([
        call(1, "read_file"),
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}},
        call(3, "delete_repo"),
    ]);
    let (_, _, body) = s.post(&token, batch).await;
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!(follow.len(), 1, "{records:#?}");
    assert_eq!(follow[0].tool, "read_file");
    let replies = body.as_array().unwrap();
    assert_eq!(replies.len(), 3, "{body}");
    let by_id = |id: u64| replies.iter().find(|r| r["id"] == json!(id)).unwrap();
    assert_lease_denial(by_id(1), follow[0].id);
    assert_eq!(by_id(2)["error"]["code"], json!(-32001), "{body}");
    assert_eq!(by_id(2)["error"]["data"]["reason"], REASON_LEASE_REVOKED);
    // The `ping` names its own lease refusal record, not the follow-up of the allowed call.
    assert_lease_refusal(&records, by_id(2), "ping");
    assert_eq!(
        by_id(3)["error"]["data"]["reason"],
        attenuo_policy::REASON_POLICY_DENY
    );
    s.upstream_saw_nothing();
}

/// The `-32001` of an undecided message names the lease refusal record written for it: a
/// `deny` with the lease reason under the message's method, which names no allow.
fn assert_lease_refusal(records: &[DecisionRecord], reply: &Value, tool: &str) {
    let id = reply["error"]["data"]["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no decision id: {reply}"));
    let record = records
        .iter()
        .find(|r| r.id.to_string() == id)
        .unwrap_or_else(|| panic!("{id} is not a record of the log: {records:#?}"));
    assert_eq!(record.decision, Decision::Deny);
    assert_eq!(record.reason, REASON_LEASE_REVOKED);
    assert_eq!(record.tool, tool);
    assert_eq!(record.decision_id, None);
}

/// A batch with no allowed call: a `ping` (its lease check cached as live) and a call the
/// policy denies, with the revocation landing at that denial. The cached check is no longer
/// the last one before the forward, so the chain is checked again: the `ping` gets the lease
/// refusal (its own record) and nothing reaches the upstream.
#[tokio::test]
async fn a_batch_without_allowed_calls_is_checked_again_after_its_decisions() {
    let s = Server::start(FakeMcpServer::new(&["delete_repo"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(1, &lease);
    let batch = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        call(2, "delete_repo"),
    ]);
    let (_, _, body) = s.post(&token, batch).await;
    let replies = body.as_array().unwrap_or_else(|| panic!("{body}"));
    assert_eq!(replies.len(), 2, "{body}");
    let by_id = |id: u64| replies.iter().find(|r| r["id"] == json!(id)).unwrap();
    assert_eq!(by_id(1)["error"]["code"], json!(-32001), "{body}");
    let records = s.decisions();
    assert_lease_refusal(&records, by_id(1), "ping");
    assert_eq!(
        by_id(2)["error"]["data"]["reason"],
        attenuo_policy::REASON_POLICY_DENY
    );
    assert!(stopped(&records).is_empty());
    s.upstream_saw_nothing();
}

/// `GET /mcp/github` whose (empty, chunked) body the client paces: the lease is revoked after
/// the first check, while the body is on its way. A `GET` with a non-empty body is refused
/// with `400` before this check. The check just before the send refuses it, and the
/// upstream sees no request. With a live lease the same request is forwarded.
#[tokio::test]
async fn a_get_whose_lease_is_revoked_during_its_body_is_not_forwarded() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    let bearer = format!("Bearer {token}");
    let auth = [("authorization", bearer.as_str())];
    let gets = || {
        s.upstream
            .recorded_requests()
            .iter()
            .filter(|r| r.method == "GET")
            .count()
    };
    let _ = s.paced("GET", "/mcp/github", &auth, "", || {}).await;
    assert_eq!(gets(), 1, "the live request was forwarded");

    let (status, answer) = s
        .paced("GET", "/mcp/github", &auth, "", || {
            s.state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .revoke(&LeaseId::new(&lease), "test", OffsetDateTime::now_utc())
                .unwrap();
        })
        .await;
    assert_eq!(status, 401, "{answer}");
    assert!(answer.contains(REASON_LEASE_REVOKED), "{answer}");
    assert_eq!(gets(), 1, "the refused request reached the upstream");
    let records = s.decisions();
    assert_eq!(records.last().map(|r| r.tool.as_str()), Some("http.GET"));
}

/// `GET /mcp/github` whose lease expires while the client sends its (empty, chunked) body: the check just
/// before the send is made at the time of the send, and refuses it.
#[tokio::test]
async fn a_get_whose_lease_expires_during_its_body_is_not_forwarded() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.expire_in_a_minute(&lease);
    let bearer = format!("Bearer {token}");
    let (status, answer) = s
        .paced(
            "GET",
            "/mcp/github",
            &[("authorization", bearer.as_str())],
            "",
            || s.clock.advance(std::time::Duration::from_secs(120)),
        )
        .await;
    assert_eq!(status, 401, "{answer}");
    assert!(answer.contains("lease_expired"), "{answer}");
    assert!(
        !s.upstream
            .recorded_requests()
            .iter()
            .any(|r| r.method == "GET"),
        "the refused request reached the upstream"
    );
}

/// A batch whose lease expires while an earlier message is decided: each message is screened
/// at its own time, so the `ping` after the decision is refused for the expired lease, and
/// nothing reaches the upstream.
#[tokio::test]
async fn a_message_after_a_decision_is_checked_at_its_own_time() {
    let s = Server::start(FakeMcpServer::new(&["delete_repo"])).await;
    let (token, lease) = s.mint().await;
    s.expire_in_a_minute(&lease);
    s.advance_at_decision(1, std::time::Duration::from_secs(120));
    let batch = json!([
        call(1, "delete_repo"),
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
    ]);
    let (_, _, body) = s.post(&token, batch).await;
    let replies = body.as_array().unwrap_or_else(|| panic!("{body}"));
    let by_id = |id: u64| replies.iter().find(|r| r["id"] == json!(id)).unwrap();
    assert_eq!(
        by_id(1)["error"]["data"]["reason"],
        attenuo_policy::REASON_POLICY_DENY
    );
    assert_eq!(by_id(2)["error"]["code"], json!(-32001), "{body}");
    assert_eq!(
        by_id(2)["error"]["data"]["reason"],
        "lease_expired",
        "{body}"
    );
    s.upstream_saw_nothing();
}

/// A call whose lease expires while the client sends the body is decided at the time the
/// body arrived: refused, and nothing reaches the upstream.
#[tokio::test]
async fn a_call_whose_lease_expires_during_its_body_is_refused() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.expire_in_a_minute(&lease);
    let bearer = format!("Bearer {token}");
    let (_, answer) = s
        .paced(
            "POST",
            "/mcp/github",
            &[("authorization", bearer.as_str())],
            &call(1, "read_file").to_string(),
            || s.clock.advance(std::time::Duration::from_secs(120)),
        )
        .await;
    assert!(answer.contains("lease_expired"), "{answer}");
    s.upstream_saw_nothing();
    let records = s.decisions();
    assert_eq!(records.len(), 1, "{records:#?}");
    assert_eq!(records[0].reason, "lease_expired");
}

/// The same through the gateway route: no `200` for a lease that expired during the body.
#[tokio::test]
async fn the_gateway_route_decides_at_the_time_the_body_arrived() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.expire_in_a_minute(&lease);
    let bearer = format!("Bearer {token}");
    let (status, answer) = s
        .paced(
            "POST",
            "/ext-authz/v1/mcp/github",
            &[
                ("authorization", bearer.as_str()),
                ("x-attenuo-gateway-secret", GATEWAY_SECRET),
                ("x-envoy-auth-partial-body", "false"),
            ],
            &call(1, "read_file").to_string(),
            || s.clock.advance(std::time::Duration::from_secs(120)),
        )
        .await;
    assert_ne!(status, 200, "{answer}");
    assert!(answer.contains("lease_expired"), "{answer}");
    let records = s.decisions();
    assert_eq!(records.len(), 1, "{records:#?}");
    assert_eq!(records[0].reason, "lease_expired");
}

/// A batch whose chain stays live is forwarded whole.
#[tokio::test]
async fn a_live_batch_is_forwarded() {
    let s = Server::start(FakeMcpServer::new(&["read_file", "create_issue"])).await;
    let (token, _) = s.mint().await;
    let (_, _, body) = s
        .post(
            &token,
            json!([call(1, "read_file"), call(2, "create_issue")]),
        )
        .await;
    assert_eq!(body.as_array().unwrap().len(), 2, "{body}");
    assert_eq!(s.upstream.recorded_calls().len(), 2);
    assert!(stopped(&s.decisions()).is_empty());
}

/// `budget refund` with the follow-up's id refunds the allow it names: the operator has the
/// id the agent was answered with, and the follow-up itself charged nothing.
#[tokio::test]
async fn a_refund_by_the_follow_up_id_refunds_the_allow() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let v: Value = s
        .client
        .post(s.server.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .json(&json!({
            "subject": "alice",
            "issuer": "https://idp.example",
            "agent": "coder",
            "capabilities": [{"server": "github", "tool": "read_file", "limits": {"calls": 10}}],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (token, lease) = (
        v["access_token"].as_str().unwrap(),
        v["lease"].as_str().unwrap(),
    );
    let refund = |id: Uuid| {
        let s = &s;
        async move {
            let resp = s
                .client
                .post(s.server.url("/admin/budgets/refund"))
                .bearer_auth(ADMIN)
                .json(&json!({"decision_id": id}))
                .send()
                .await
                .unwrap();
            (resp.status().as_u16(), resp.json::<Value>().await.unwrap())
        }
    };
    // A forwarded call: its `tool_result` record names its allow in `decision_id` too, but
    // is no follow-up. A refund by its id refunds nothing, and the allow keeps its charge.
    let (_, _, body) = s.post(token, call(1, "read_file")).await;
    assert!(body.get("result").is_some(), "{body}");
    let result = s
        .state
        .unscoped_audit()
        .range(1, 1000)
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .find(|r| r.kind == RecordKind::ToolResult)
        .expect("a tool_result record");
    let (status, v) = refund(result.id).await;
    assert_eq!(status, 404, "{v}");
    let (status, v) = refund(result.decision_id.unwrap()).await;
    assert_eq!((status, &v["refunded"]), (200, &json!(1)), "{v}");

    s.revoke_at_decision(1, lease);
    let (_, _, body) = s.post(token, call(2, "read_file")).await;
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!(follow.len(), 1);
    assert_lease_denial(&body, follow[0].id);
    let allow = follow[0].decision_id.unwrap();
    let (status, v) = refund(follow[0].id).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["decision_id"], json!(allow), "{v}");
    assert_eq!(v["refunded"], 1, "{v}");
    // The admin record names the allow, as a refund by the allow's id does.
    let audit_id = v["audit_id"].as_str().unwrap();
    let record = s
        .state
        .unscoped_audit()
        .entry_by_record_id(audit_id)
        .unwrap()
        .unwrap()
        .record;
    assert_eq!(record.tool, "admin.budget.refund");
    let named = ToolCall::new(
        "attenuo",
        "admin.budget.refund",
        json!({"decision_id": allow.to_string(), "reason": v["reason"], "refunded": 1}),
    );
    assert_eq!(record.arguments_digest, named.arguments_digest());
    // Once: the follow-up's id and the allow's own id are now refused as refunded.
    let (status, v) = refund(follow[0].id).await;
    assert_eq!(status, 409, "{v}");
    let (status, v) = refund(allow).await;
    assert_eq!(status, 409, "{v}");
}

/// The gateway route: the re-check runs before the `200` the gateway would forward on.
#[tokio::test]
async fn the_gateway_route_is_refused_after_a_late_revocation() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(1, &lease);
    let resp = s
        .client
        .post(s.server.url("/ext-authz/v1/mcp/github"))
        .bearer_auth(&token)
        .header("x-attenuo-gateway-secret", GATEWAY_SECRET)
        .header("x-envoy-auth-partial-body", "false")
        .body(call(1, "read_file").to_string())
        .send()
        .await
        .unwrap();
    assert!(!resp.status().is_success(), "{}", resp.status());
    let body: Value = resp.json().await.unwrap();
    let follow_id = {
        let records = s.decisions();
        let follow = stopped(&records);
        assert_eq!(follow.len(), 1);
        follow[0].id
    };
    assert_lease_denial(&body, follow_id);
}

fn evaluation(tool: &str) -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": tool},
        "resource": {"type": "tool", "id": format!("github/{tool}"),
                     "properties": {"server": "github"}},
        "context": {"input": {"repo": "alice/x"}},
    })
}

/// AuthZEN: the re-check runs before the allow is answered.
#[tokio::test]
async fn an_authzen_evaluation_answers_the_lease_denial() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(1, &lease);
    let v = s
        .evaluate("/access/v1/evaluation", &token, evaluation("read_file"))
        .await;
    assert_eq!(v["decision"], false, "{v}");
    assert_eq!(v["context"]["reason"], REASON_LEASE_REVOKED);
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!(follow.len(), 1);
    assert_eq!(v["context"]["decision_id"], json!(follow[0].id));
}

/// An AuthZEN batch: the revocation lands at the second entry's decision, after the first
/// entry's own re-check passed. The re-check before the answer turns the first entry's allow
/// into the lease denial too.
#[tokio::test]
async fn an_authzen_batch_is_rechecked_before_the_answer() {
    let s = Server::start(FakeMcpServer::new(&["read_file"])).await;
    let (token, lease) = s.mint().await;
    s.revoke_at_decision(2, &lease);
    let v = s
        .evaluate(
            "/access/v1/evaluations",
            &token,
            json!({"evaluations": [evaluation("read_file"), evaluation("create_issue")]}),
        )
        .await;
    let answers = v["evaluations"].as_array().unwrap();
    assert_eq!(answers.len(), 2, "{v}");
    let records = s.decisions();
    let follow = stopped(&records);
    assert_eq!(follow.len(), 2, "{records:#?}");
    for (answer, tool) in answers.iter().zip(["read_file", "create_issue"]) {
        assert_eq!(answer["decision"], false, "{v}");
        assert_eq!(answer["context"]["reason"], REASON_LEASE_REVOKED);
        let f = follow.iter().find(|f| f.tool == tool).unwrap();
        assert_eq!(answer["context"]["decision_id"], json!(f.id));
    }
}

/// A lease check on a node deposed before it noticed (ADR-0037 section 2): the node serves
/// when the check begins, the store refuses the read, and the refusal ends its lead (on
/// Postgres it clears the fence). The check answers `not_leader`, not `lease_error`, so an
/// open stream ends with `not_leader`. A store fault on a node that still serves stays
/// `lease_error`.
#[tokio::test]
async fn a_lease_check_refused_because_the_node_was_deposed_is_not_leader() {
    use attenuo_proxy::{AuthError, Authorizer};
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(super::run_lock_tests::Rendezvous::plain());
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    super::bind_hops(&*leases, root(now));
    let p = pipeline_over(leases.clone(), Arc::new(MemoryAudit::new()));
    let leadership = Arc::new(crate::cluster::Leadership::manual(Some(1)));
    leadership.ensure_ready().await;
    assert!(leadership.is_serving());
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let auth = ServerAuthorizer::new(
        issuer.verifier(),
        Arc::new(p),
        attenuo_core::TenantId::default_tenant(),
    )
    .with_leadership(leadership.clone());
    leases.no_check.store(true, Ordering::SeqCst);
    let unavailable = auth.check_active(&root(now), now).await.unwrap_err();
    assert!(
        matches!(&unavailable, AuthError::LeaseInactive(r) if r == REASON_LEASE_ERROR),
        "{unavailable:?}"
    );
    let deposed = leadership.clone();
    *leases.on_failed_check.lock().unwrap() = Some(Box::new(move || deposed.set_serving(None)));
    let refused = auth.check_active(&root(now), now).await.unwrap_err();
    assert!(
        matches!(&refused, AuthError::Unavailable(r) if r == crate::cluster::NOT_LEADER),
        "{refused:?}"
    );
}
