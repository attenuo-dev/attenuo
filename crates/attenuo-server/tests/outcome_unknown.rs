//! Routes whose audit record's commit fails with its outcome open (ADR-0037 section 10): the
//! record may be in the log, so what the request did is not applied, and the answer is
//! `500 server_error` with code `audit_outcome_unknown`. The failures are injected at the
//! audit log's `COMMIT` (`SqliteAudit::fail_next_commit`).

use std::sync::Arc;

use attenuo_audit::{Approval, ApprovalState, CommitFault, LeaseTree};
use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, LeaseId};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};

struct Harness {
    server: Spawned,
    state: Arc<AppState>,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
        cfg.admin.token = Some("admin".into());
        cfg.dev.allow_root_mint = true;
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let server = spawn_router(router).await.unwrap();
        Self {
            server,
            state,
            _dir: dir,
        }
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .post(self.server.url(path))
            .bearer_auth("admin")
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap())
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
        (CommitFault::ErrorWithoutCommit, false),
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
    // A grant whose record is confirmed absent: an ordinary failure, the approval removed.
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
        .fail_next_commit(CommitFault::ErrorWithoutCommit, true);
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
