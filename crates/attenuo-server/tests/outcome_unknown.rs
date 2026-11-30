//! Routes whose audit record's commit fails with its outcome open (ADR-0037 section 10): the
//! record may be in the log, so what the request did is not applied, and the answer is
//! `500 server_error` with code `audit_outcome_unknown`. The failures are injected at the
//! audit log's `COMMIT` (`SqliteAudit::fail_next_commit`).

mod common;

use std::sync::Arc;

use attenuo_audit::{Approval, ApprovalState, CommitFault, LeaseTree};
use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, LeaseId};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};

use common::agent_configs;

const POLICY: &str = "permit(principal, action, resource);\n";
const POLICY_V2: &str = "@id(\"v2\")\npermit(principal, action, resource);\n";

struct Harness {
    server: Spawned,
    state: Arc<AppState>,
    dir: tempfile::TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
        cfg.admin.token = Some("admin".into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = agent_configs(&["coder"], |id| format!("{id}-secret"));
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, POLICY).unwrap();
        cfg.policy.policies_path = Some(policy);
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let server = spawn_router(router).await.unwrap();
        Self { server, state, dir }
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(path, Some("admin"), Some(body)).await
    }

    async fn send(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = reqwest::Client::new().post(self.server.url(path));
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        (status, r.json().await.unwrap())
    }

    /// A root token for alice through `POST /admin/root-token`: `(token, lease)`.
    async fn mint(&self) -> (String, String) {
        let (status, v) = self
            .post(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example",
                       "agent": "planner", "capabilities": ["github:*"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        (
            v["access_token"].as_str().unwrap().into(),
            v["lease"].as_str().unwrap().into(),
        )
    }

    async fn exchange(&self, parent: &str) -> (StatusCode, Value) {
        self.send(
            "/token",
            None,
            Some(json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": parent,
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "actor": "coder",
                "authorization_details": [{
                    "type": "attenuo_capabilities",
                    "capabilities": [{"server": "github", "tool": "read_file"}],
                }],
                "client_id": "coder",
                "client_secret": "coder-secret",
            })),
        )
        .await
    }

    fn audit_len(&self) -> u64 {
        self.state.audit.len().unwrap()
    }
}

/// The issuance record of a minted root token is committed, then the commit reports an I/O
/// error: no token is answered, the lease is revoked, and the code says the record may be in
/// the log.
#[tokio::test]
async fn a_root_mint_whose_record_may_be_in_the_log_is_refused_and_its_lease_revoked() {
    let h = Harness::start().await;
    h.state
        .audit
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h
        .post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example",
                   "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(v.get("token").is_none(), "{v}");
    // The issuance record is in the log, and the lease it names is revoked.
    let head = attenuo_audit::AuditSink::head(h.state.audit.as_ref())
        .unwrap()
        .unwrap();
    assert_eq!(head.record.tool, "token.root");
    let lease = head.record.leases.last().unwrap().clone();
    assert!(LeaseTree::get(h.state.leases.as_ref(), &lease)
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    let metrics = h.state.metrics.render();
    assert!(
        metrics.contains("attenuo_audit_append_outcome_unknown_total 1\n"),
        "{metrics}"
    );
    // The next mint goes through.
    let (status, _) = h
        .post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example",
                   "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// An operator's grant whose record may be in the log: the approval is removed all the same
/// (a grant record with no grant behind it lets nothing through), and the answer says so.
#[tokio::test]
async fn a_grant_whose_record_may_be_in_the_log_removes_the_approval() {
    let h = Harness::start().await;
    let now = time::OffsetDateTime::now_utc();
    let lease = LeaseId::new("run0");
    h.state
        .leases
        .register(&lease, None, now + time::Duration::hours(1))
        .unwrap();
    let chain = DelegationChain::root(
        attenuo_core::OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
        now,
        time::Duration::hours(1),
        lease.clone(),
    )
    .unwrap();
    let a = Approval {
        id: uuid::Uuid::new_v4().to_string(),
        chain_id: lease.clone(),
        lease,
        call_hash: "0".repeat(64),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        decision_id: uuid::Uuid::new_v4().to_string(),
        chain,
        created_at: now,
        expires_at: now + time::Duration::minutes(10),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    };
    let (a, _) = h.state.leases.create_approval(&a).unwrap();
    for (fault, lookup) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::AutoRolledBack, true),
        (CommitFault::BusyLeftOpen, false),
    ] {
        let (a, _) = h
            .state
            .leases
            .create_approval(&Approval {
                id: uuid::Uuid::new_v4().to_string(),
                call_hash: format!("{:064x}", fault as u8),
                ..a.clone()
            })
            .unwrap();
        h.state.audit.fail_next_commit(fault, lookup);
        let (status, v) = h
            .post(
                &format!("/admin/approvals/{}", a.id),
                json!({"decision": "grant"}),
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "audit_outcome_unknown", "{fault:?}: {v}");
        assert!(
            h.state.leases.approval(&a.id).unwrap().is_none(),
            "{fault:?}: the approval is removed"
        );
    }
    // A grant whose record is confirmed absent (left open and rolled back): an ordinary
    // failure, the approval removed.
    let (b, _) = h
        .state
        .leases
        .create_approval(&Approval {
            id: uuid::Uuid::new_v4().to_string(),
            call_hash: "f".repeat(64),
            ..a.clone()
        })
        .unwrap();
    h.state
        .audit
        .fail_next_commit(CommitFault::BusyLeftOpen, true);
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{}", b.id),
            json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_ne!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(h.state.leases.approval(&b.id).unwrap().is_none());
}

/// `POST /token` (an exchange) whose issuance record may be in the log: no token is answered
/// and the new lease is revoked, whether the lookup found the record or found nothing after a
/// disk fault that SQLite rolled back itself.
#[tokio::test]
async fn an_exchange_whose_record_may_be_in_the_log_answers_no_token() {
    let h = Harness::start().await;
    let (root, root_lease) = h.mint().await;
    h.state
        .audit
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h.exchange(&root).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
    // The issuance record is in the log, and the child lease it names is revoked.
    let head = attenuo_audit::AuditSink::head(h.state.audit.as_ref())
        .unwrap()
        .unwrap();
    let lease = head.record.leases.last().unwrap().clone();
    assert_ne!(lease.0, root_lease);
    assert!(LeaseTree::get(h.state.leases.as_ref(), &lease)
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());

    // A subject token is exchanged once at most: a fresh root for each exchange.
    let (root, _) = h.mint().await;
    let before = h.audit_len();
    h.state
        .audit
        .fail_next_commit(CommitFault::AutoRolledBack, true);
    let (status, v) = h.exchange(&root).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
    assert_eq!(h.audit_len(), before);
    // The next exchange goes through.
    let (root, _) = h.mint().await;
    let (status, v) = h.exchange(&root).await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// `POST /token/renew` whose record may be in the log: the renewal is undone, so the lease
/// keeps its old expiry, and the answer says the record may be in the log.
#[tokio::test]
async fn a_renewal_whose_record_may_be_in_the_log_is_undone() {
    let h = Harness::start().await;
    let (token, lease) = h.mint().await;
    let lease = LeaseId::new(lease);
    let expiry = || {
        LeaseTree::get(h.state.leases.as_ref(), &lease)
            .unwrap()
            .unwrap()
            .expires_at
    };
    let before = expiry();
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::AutoRolledBack] {
        h.state.audit.fail_next_commit(fault, true);
        let (status, v) = h.send("/token/renew", Some(&token), None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "audit_outcome_unknown", "{fault:?}: {v}");
        assert_eq!(expiry(), before, "{fault:?}");
    }
    let (status, v) = h.send("/token/renew", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // A renewal does move the expiry, so the checks above see it undone.
    assert!(expiry() > before);
}

/// A record-first reload (`POST /admin/policies/reload`) whose record may be in the log: the
/// new policies are not applied, and `admin_action_not_audited` says the log may hold a record
/// of the change.
#[tokio::test]
async fn a_policy_reload_whose_record_may_be_in_the_log_is_not_applied() {
    let h = Harness::start().await;
    let loaded = || h.state.loaded_policies.read().unwrap().sha256.clone();
    let before = loaded();
    std::fs::write(h.dir.path().join("policies.cedar"), POLICY_V2).unwrap();
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::AutoRolledBack] {
        h.state.audit.fail_next_commit(fault, true);
        let (status, v) = h.post("/admin/policies/reload", json!({})).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "admin_action_not_audited", "{fault:?}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .unwrap()
                .contains("could not say whether its record"),
            "{fault:?}: {v}"
        );
        assert_eq!(loaded(), before, "{fault:?}");
    }
    let (status, v) = h.post("/admin/policies/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_ne!(loaded(), before);
}
