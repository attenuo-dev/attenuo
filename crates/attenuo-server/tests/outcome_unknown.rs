//! Routes whose audit record's commit fails with its outcome open (ADR-0037 section 10): the
//! record may be in the log, so what the request did is not applied, and the answer is
//! `500 server_error` with code `audit_outcome_unknown`. The failures are injected at the
//! audit log's `COMMIT` (`SqliteAudit::fail_next_commit`).

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use attenuo_audit::{ApprovalStore, LeaseRegistry};
use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_audit::{Approval, ApprovalState, CommitFault, LeaseSelector, LeaseTree};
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
        Self::start_with(|_| {}).await
    }

    /// As [`start`](Self::start), with `more` applied to the config last.
    async fn start_with(more: impl FnOnce(&mut Config)) -> Self {
        Self::start_clocked(attenuo_core::clock::system_clock(), more).await
    }

    /// As [`start_with`](Self::start_with), reading the time from `clock`.
    async fn start_clocked(
        clock: Arc<dyn attenuo_core::Clock>,
        more: impl FnOnce(&mut Config),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
        cfg.admin.token = Some("admin".into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = agent_configs(&["coder"], |id| format!("{id}-secret"));
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, POLICY).unwrap();
        cfg.policy.policies_path = Some(policy);
        more(&mut cfg);
        let (router, state) = attenuo_server::build_with_clock(&cfg, clock).unwrap();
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
        self.state.unscoped_audit().len().unwrap()
    }
}

/// The issuance record of a minted root token is committed, then the commit reports an I/O
/// error: no token is answered, the lease is revoked, and the code says the record may be in
/// the log.
#[tokio::test]
async fn a_root_mint_whose_record_may_be_in_the_log_is_refused_and_its_lease_revoked() {
    let h = Harness::start().await;
    h.state
        .unscoped_audit()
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
    let head = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
        .unwrap()
        .unwrap();
    assert_eq!(head.record.tool, "token.root");
    let lease = head.record.leases.last().unwrap().clone();
    assert!(LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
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

/// ADR-0038: a record this server wrote but could not confirm is its own, not another
/// writer's. The mint's commit lands and the lookup gives no answer, so the outcome stays
/// unknown; the next write finds that record at the head and goes on, with no single-writer
/// latch, and `/readyz` has no `audit_single_writer` member.
#[tokio::test]
async fn its_own_unconfirmed_record_does_not_latch_the_single_writer() {
    let h = Harness::start().await;
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, false);
    let (status, v) = h
        .post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example",
                   "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    let head = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
        .unwrap()
        .unwrap();
    assert_eq!(head.record.tool, "token.root", "the record is in the log");
    let (status, v) = h
        .post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example",
                   "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let stats = h.state.metrics.audit_append_stats().unwrap();
    assert_eq!(stats.single_writer_latched, None);
    let r = reqwest::get(h.server.url("/readyz")).await.unwrap();
    let body: Value = r.json().await.unwrap();
    assert!(
        body["checks"].get("audit_single_writer").is_none(),
        "{body}"
    );
    assert!(h
        .state
        .metrics
        .render()
        .contains("attenuo_audit_single_writer_latched 0\n"));
}

/// An operator's grant whose record may be in the log: the approval is removed all the same
/// (a grant record with no grant behind it lets nothing through), and the answer says so.
#[tokio::test]
async fn a_grant_whose_record_may_be_in_the_log_removes_the_approval() {
    let h = Harness::start().await;
    let now = time::OffsetDateTime::now_utc();
    let lease = LeaseId::new("run0");
    h.state
        .tenants()
        .default_tenant()
        .stores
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
    bind(&h, &chain);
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
        untrusted_args_left_out: 0,
        index_incomplete: false,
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
    let (a, _) = h
        .state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .create_approval(&a)
        .unwrap();
    for (fault, lookup) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::AutoRolledBack, true),
        (CommitFault::BusyLeftOpen, false),
    ] {
        let (a, _) = h
            .state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .create_approval(&Approval {
                id: uuid::Uuid::new_v4().to_string(),
                call_hash: format!("{:064x}", fault as u8),
                ..a.clone()
            })
            .unwrap();
        h.state.unscoped_audit().fail_next_commit(fault, lookup);
        let (status, v) = h
            .post(
                &format!("/admin/approvals/{}", a.id),
                json!({"decision": "grant"}),
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "audit_outcome_unknown", "{fault:?}: {v}");
        assert!(
            h.state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .approval(&a.id)
                .unwrap()
                .is_none(),
            "{fault:?}: the approval is removed"
        );
    }
    // A grant whose record is confirmed absent (left open and rolled back): an ordinary
    // failure, the approval removed.
    let (b, _) = h
        .state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .create_approval(&Approval {
            id: uuid::Uuid::new_v4().to_string(),
            call_hash: "f".repeat(64),
            ..a.clone()
        })
        .unwrap();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::BusyLeftOpen, true);
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{}", b.id),
            json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_ne!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(h
        .state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .approval(&b.id)
        .unwrap()
        .is_none());
}

/// `POST /token` (an exchange) whose issuance record may be in the log: no token is answered
/// and the new lease is revoked, whether the lookup found the record or found nothing after a
/// disk fault that SQLite rolled back itself.
#[tokio::test]
async fn an_exchange_whose_record_may_be_in_the_log_answers_no_token() {
    let h = Harness::start().await;
    let (root, root_lease) = h.mint().await;
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h.exchange(&root).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
    // The issuance record is in the log, and the child lease it names is revoked.
    let head = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
        .unwrap()
        .unwrap();
    let lease = head.record.leases.last().unwrap().clone();
    assert_ne!(lease.0, root_lease);
    assert!(LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());

    // A subject token is exchanged once at most: a fresh root for each exchange.
    let (root, _) = h.mint().await;
    let before = h.audit_len();
    h.state
        .unscoped_audit()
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
        LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
            .unwrap()
            .unwrap()
            .expires_at
    };
    let before = expiry();
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::AutoRolledBack] {
        h.state.unscoped_audit().fail_next_commit(fault, true);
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
    let loaded = || {
        h.state
            .tenants()
            .default_tenant()
            .loaded_policies
            .snapshot()
            .sha256
            .clone()
    };
    let before = loaded();
    std::fs::write(h.dir.path().join("policies.cedar"), POLICY_V2).unwrap();
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::AutoRolledBack] {
        h.state.unscoped_audit().fail_next_commit(fault, true);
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

/// A fake IdP that publishes one ES256 key through OIDC discovery.
struct Idp {
    issuer: String,
    encoding: jsonwebtoken::EncodingKey,
    _server: Spawned,
}

impl Idp {
    async fn start() -> Self {
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "ec1",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        });
        // The issuer URL is known once the listener is bound: discovery reads it from a cell.
        let cell = Arc::new(std::sync::OnceLock::<String>::new());
        let read = cell.clone();
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || {
                    let iss = read.get().cloned().unwrap_or_default();
                    async move {
                        axum::Json(json!({ "issuer": iss, "jwks_uri": format!("{iss}/jwks") }))
                    }
                }),
            )
            .route(
                "/jwks",
                axum::routing::get(move || {
                    let jwk = jwk.clone();
                    async move { axum::Json(json!({ "keys": [jwk] })) }
                }),
            );
        let server = spawn_router(app).await.unwrap();
        let issuer = server.url("").trim_end_matches('/').to_string();
        cell.set(issuer.clone()).unwrap();
        Self {
            issuer,
            encoding: jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()),
            _server: server,
        }
    }

    /// An ID token for alice; `n` makes each one a fresh credential.
    fn id_token(&self, n: u32) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("ec1".into());
        let claims = json!({
            "iss": self.issuer, "aud": "attenuo-client", "sub": "alice",
            "iat": now, "exp": now + 300, "jti": format!("t{n}"),
        });
        jsonwebtoken::encode(&header, &claims, &self.encoding).unwrap()
    }

    /// The server config that lets `coder` present this IdP's ID tokens for `github:*`.
    fn trust(&self, cfg: &mut Config) {
        use attenuo_server::config::{CapSpec, IdpConfig, RootGrant};
        cfg.idps = vec![IdpConfig {
            issuer: self.issuer.clone(),
            audience: "attenuo-client".into(),
            jwks_url: None,
            allowed_algs: vec!["ES256".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            id_jag_ceiling: None,
            credentials: attenuo_server::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            ca_pem_path: None,
            client_ids: BTreeMap::from([("coder".to_string(), "attenuo-client".to_string())]),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        }];
        cfg.root_grants = vec![RootGrant {
            subject: None,
            issuer: self.issuer.clone(),
            agent: "coder".into(),
            capabilities: vec![CapSpec::Short("github:*".into())],
            attributes: BTreeMap::new(),
            may_act: None,
        }];
    }
}

/// IdP intake (`POST /token` with an ID token) whose issuance record may be in the log: no
/// token is answered and the new root lease is revoked, whether the lookup found the record
/// or found nothing after a disk fault that SQLite rolled back itself.
#[tokio::test]
async fn an_intake_whose_record_may_be_in_the_log_answers_no_token_and_revokes_its_lease() {
    let idp = Idp::start().await;
    let h = Harness::start_with(|cfg| idp.trust(cfg)).await;
    let intake = |n: u32| {
        let body = serde_urlencoded::to_string([
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", idp.id_token(n).as_str()),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
            ("client_id", "coder"),
            ("client_secret", "coder-secret"),
            ("scope", "github:read_file"),
        ])
        .unwrap();
        let req = reqwest::Client::new()
            .post(h.server.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        async move {
            let r = req.send().await.unwrap();
            let status = r.status();
            (status, r.json::<Value>().await.unwrap())
        }
    };
    let live = || {
        h.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .preview_selected(&LeaseSelector::Subject("alice".into()))
            .unwrap()
            .matched
    };
    for (n, fault) in [CommitFault::ErrorAfterCommit, CommitFault::AutoRolledBack]
        .into_iter()
        .enumerate()
    {
        let before = h.audit_len();
        h.state.unscoped_audit().fail_next_commit(fault, true);
        let (status, v) = intake(u32::try_from(n).unwrap()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "audit_outcome_unknown", "{fault:?}: {v}");
        assert!(v.get("access_token").is_none(), "{fault:?}: {v}");
        // No lease of alice's is left live: the one just issued was revoked.
        assert_eq!(live(), Vec::<LeaseId>::new(), "{fault:?}");
        if fault == CommitFault::ErrorAfterCommit {
            let head = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
                .unwrap()
                .unwrap();
            assert_eq!(head.record.tool, "token.root", "{fault:?}");
            let lease = head.record.leases.last().unwrap().clone();
            assert!(LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some());
        } else {
            assert_eq!(h.audit_len(), before, "{fault:?}");
        }
    }
    // The next intake goes through, and its lease is live.
    let (status, v) = intake(9).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(live().len(), 1);
}

// When the undo fails too. The undo's write is refused by a trigger in the lease store, so
// every try fails (the route tries three times), and the change stays in the store with no
// record behind it. The server then refuses it in memory: these tests check that refusal,
// the `undo_failed_total` count, `/readyz`, and that the answer is the one a failed append
// gives anyway (nothing about the undo, the store or the ids).

/// The message of the injected store error: it must never reach an answer.
const UNDO_FAULT: &str = "injected undo fault";

impl Harness {
    /// Run `sql` (triggers that refuse an undo) on the lease store's connection.
    fn lease_sql(&self, sql: &str) {
        self.state
            .unscoped_leases()
            .with_connection(|c| {
                c.execute_batch(sql)
                    .map_err(|e| attenuo_audit::AuditError::Storage(e.to_string()))
            })
            .unwrap();
    }

    /// Every revocation fails.
    fn fail_revocations(&self) {
        self.lease_sql(&format!(
            "CREATE TRIGGER undo_fault BEFORE UPDATE OF revoked_at ON leases \
             BEGIN SELECT RAISE(ABORT, '{UNDO_FAULT}'); END;"
        ));
    }

    /// Every removal of an approval fails.
    fn fail_approval_removals(&self) {
        self.lease_sql(&format!(
            "CREATE TRIGGER undo_fault BEFORE DELETE ON approvals \
             BEGIN SELECT RAISE(ABORT, '{UNDO_FAULT}'); END;"
        ));
    }

    async fn readyz(&self) -> Value {
        reqwest::get(self.server.url("/readyz"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    fn undo_failed(&self, kind: &str) -> String {
        let metrics = self.state.metrics.render();
        let line = metrics
            .lines()
            .find(|l| l.starts_with(&format!("attenuo_undo_failed_total{{kind=\"{kind}\"}} ")))
            .unwrap_or_else(|| panic!("no undo_failed_total for {kind}: {metrics}"));
        line.rsplit(' ').next().unwrap().to_string()
    }
}

/// The chain `token` carries: what its lease is bound to.
fn chain_of(h: &Harness, token: &str) -> DelegationChain {
    h.state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(token, h.state.now())
        .unwrap()
        .chain
}

/// A one-hop chain over `lease`: what any token or chain naming the lease is checked with.
fn chain_over(lease: &LeaseId, now: time::OffsetDateTime) -> DelegationChain {
    DelegationChain::root(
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
    .unwrap()
}

/// The answer of a failed append whose undo failed too: the same fixed body as when the
/// undo works, with nothing of the undo, the store or `ids` in it.
fn assert_plain_answer(status: StatusCode, v: &Value, ids: &[&str]) {
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "audit_outcome_unknown", "{v}");
    assert_eq!(
        v["detail"],
        attenuo_server::error::AUDIT_OUTCOME_UNKNOWN_DETAIL,
        "{v}"
    );
    let text = v.to_string();
    for needle in [UNDO_FAULT, "undo", "trigger", "sqlite"]
        .iter()
        .chain(ids.iter())
    {
        assert!(!text.contains(needle), "{needle} in {v}");
    }
}

/// The issued lease named by the head record of the log: live in the store (its revocation
/// failed), refused by the lease check.
fn assert_issued_lease_refused(h: &Harness, tool: &str) -> LeaseId {
    let head = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
        .unwrap()
        .unwrap();
    assert_eq!(head.record.tool, tool);
    let lease = head.record.leases.last().unwrap().clone();
    let now = h.state.now();
    let row = LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
        .unwrap()
        .unwrap();
    assert!(row.revoked_at.is_none(), "the revocation was meant to fail");
    assert!(row.is_active(now));
    let (reason, _) = h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain_over(&lease, now), now)
        .unwrap_err();
    assert_eq!(reason, "lease_revoked");
    lease
}

async fn assert_undo_degraded(h: &Harness) {
    let r = h.readyz().await;
    assert_eq!(r["degraded"], true, "{r}");
    assert_eq!(r["checks"]["undo"], "failed", "{r}");
}

/// `POST /admin/root-token`: the record may be in the log and the lease cannot be revoked.
#[tokio::test]
async fn a_root_mint_whose_lease_cannot_be_revoked_is_refused_by_the_lease_check() {
    let h = Harness::start().await;
    let r = h.readyz().await;
    assert!(r["checks"].get("undo").is_none(), "{r}");
    h.fail_revocations();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h
        .post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example",
                   "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert!(v.get("access_token").is_none(), "{v}");
    let lease = assert_issued_lease_refused(&h, "token.root");
    assert_plain_answer(status, &v, &[&lease.0]);
    assert_eq!(h.undo_failed("lease_issue"), "1");
    assert_undo_degraded(&h).await;
    // Other leases are not touched: the next mint goes through and its lease is live.
    let (other, _) = h.mint().await;
    let now = h.state.now();
    assert!(h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain_of(&h, &other), now)
        .is_ok());
}

/// `POST /token` (an exchange): the child lease cannot be revoked.
#[tokio::test]
async fn an_exchange_whose_lease_cannot_be_revoked_is_refused_by_the_lease_check() {
    let h = Harness::start().await;
    let (root, root_lease) = h.mint().await;
    h.fail_revocations();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h.exchange(&root).await;
    assert!(v.get("access_token").is_none(), "{v}");
    let lease = assert_issued_lease_refused(&h, "token.exchange");
    assert_ne!(lease.0, root_lease);
    assert_plain_answer(status, &v, &[&lease.0]);
    assert_eq!(h.undo_failed("lease_issue"), "1");
    assert_undo_degraded(&h).await;
    // The parent is not held.
    let now = h.state.now();
    assert!(h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain_of(&h, &root), now)
        .is_ok());
}

/// IdP intake (`POST /token` with an ID token): the new root lease cannot be revoked.
#[tokio::test]
async fn an_intake_whose_lease_cannot_be_revoked_is_refused_by_the_lease_check() {
    let idp = Idp::start().await;
    let h = Harness::start_with(|cfg| idp.trust(cfg)).await;
    h.fail_revocations();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let body = serde_urlencoded::to_string([
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", idp.id_token(0).as_str()),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:id_token",
        ),
        ("client_id", "coder"),
        ("client_secret", "coder-secret"),
        ("scope", "github:read_file"),
    ])
    .unwrap();
    let r = reqwest::Client::new()
        .post(h.server.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let v: Value = r.json().await.unwrap();
    assert!(v.get("access_token").is_none(), "{v}");
    let lease = assert_issued_lease_refused(&h, "token.root");
    assert_plain_answer(status, &v, &[&lease.0]);
    assert_eq!(h.undo_failed("lease_issue"), "1");
    assert_undo_degraded(&h).await;
}

/// `POST /token/renew`: the old expiry cannot be put back. The time the renewal added is
/// refused (from the old expiry on, the lease check answers `lease_expired`) until a later
/// renewal of the lease is recorded.
#[tokio::test]
async fn a_renewal_that_cannot_be_undone_adds_no_usable_time() {
    let h = Harness::start().await;
    let (token, lease) = h.mint().await;
    let lease = LeaseId::new(lease);
    let stored = |h: &Harness| {
        let id = lease.0.clone();
        h.state
            .unscoped_leases()
            .with_connection(move |c| {
                c.query_row("SELECT expires_at FROM leases WHERE id = ?1", [id], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(|e| attenuo_audit::AuditError::Storage(e.to_string()))
            })
            .unwrap()
    };
    let previous = LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
        .unwrap()
        .unwrap()
        .expires_at;
    // Only the undo (setting the stored expiry back) is refused.
    let before = stored(&h);
    h.lease_sql(&format!(
        "CREATE TRIGGER undo_fault BEFORE UPDATE OF expires_at ON leases \
         WHEN NEW.expires_at = '{before}' AND OLD.expires_at <> '{before}' \
         BEGIN SELECT RAISE(ABORT, '{UNDO_FAULT}'); END;"
    ));
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::AutoRolledBack, true);
    let (status, v) = h.send("/token/renew", Some(&token), None).await;
    assert_plain_answer(status, &v, &[&lease.0]);
    let renewed = LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
        .unwrap()
        .unwrap()
        .expires_at;
    assert!(renewed > previous, "the undo was meant to fail");
    assert_eq!(h.undo_failed("lease_renew"), "1");
    assert_undo_degraded(&h).await;
    let chain = chain_of(&h, &token);
    // Before the old expiry the lease is live; from it on the added time is refused, though
    // the store holds the new expiry.
    let inside = previous - time::Duration::seconds(1);
    assert!(h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain, inside)
        .is_ok());
    let (reason, _) = h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain, previous)
        .unwrap_err();
    assert_eq!(reason, "lease_expired");
    let between = previous + (renewed - previous) / 2;
    assert!(LeaseTree::get(h.state.unscoped_leases().as_ref(), &lease)
        .unwrap()
        .unwrap()
        .is_active(between));
    assert_eq!(
        h.state
            .tenants()
            .default_tenant()
            .pipeline
            .check_leases(&chain, between)
            .unwrap_err()
            .0,
        "lease_expired"
    );
    // A renewal that is recorded covers the store's expiry again: the hold goes.
    let (status, v) = h.send("/token/renew", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .check_leases(&chain, between)
        .is_ok());
    let r = h.readyz().await;
    assert!(r["checks"].get("undo").is_none(), "{r}");
}

/// Bind the one lease of `chain` to it, as the issuer does.
fn bind(h: &Harness, chain: &DelegationChain) {
    h.state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .bind(&chain.hops[0].lease, &chain.digest())
        .unwrap();
}

/// An approval for a gated `github/delete_repo` by run `run0`, asked through the pipeline:
/// `(chain, call, approval id)`.
fn ask(h: &Harness) -> (DelegationChain, attenuo_core::ToolCall, String) {
    let now = h.state.now();
    let lease = LeaseId::new("run0");
    h.state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .register(&lease, None, now + time::Duration::hours(1))
        .unwrap();
    let chain = chain_over(&lease, now);
    bind(h, &chain);
    let call = attenuo_core::ToolCall::new("github", "delete_repo", json!({"repo": "x"}));
    let d = h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .decide_with(&chain, &call, &ctx(), now);
    let id = d
        .approval
        .as_ref()
        .unwrap_or_else(|| panic!("an approval is opened: {d:#?}"))
        .approval_id
        .to_string();
    (chain, call, id)
}

fn ctx() -> attenuo_proxy::CallContext {
    attenuo_proxy::CallContext {
        token_presented: true,
        ..Default::default()
    }
}

/// A policy that gates every call behind an approval.
const GATED: &str = "permit(principal, action, resource);\n\
     @id(\"ask\")\n@obligation(\"approval\")\n\
     forbid (principal, action, resource) when { !context.approval.present };\n";

async fn gated_harness() -> Harness {
    let h = Harness::start_with(|cfg| {
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([("delete_repo".to_string(), attenuo_policy::ToolAttrs::new())]),
        )]);
    })
    .await;
    std::fs::write(h.dir.path().join("policies.cedar"), GATED).unwrap();
    let (status, v) = h.post("/admin/policies/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    h
}

/// `POST /admin/approvals/{id}`: a grant whose record may be in the log and whose approval
/// cannot be removed stays granted in the store, and no call can use it.
#[tokio::test]
async fn a_grant_that_cannot_be_removed_lets_no_call_through() {
    let h = gated_harness().await;
    let (chain, call, id) = ask(&h);
    h.fail_approval_removals();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{id}"),
            json!({"decision": "grant"}),
        )
        .await;
    assert_plain_answer(status, &v, &[&id]);
    assert_eq!(
        h.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .approval(&id)
            .unwrap()
            .unwrap()
            .state,
        ApprovalState::Granted,
        "the removal was meant to fail"
    );
    assert_eq!(h.undo_failed("approval_decision"), "1");
    assert_undo_degraded(&h).await;
    // The agent's identical retry finds the grant and is refused, and the approval is
    // consumed by that refusal, so it is gone for good.
    let now = h.state.now();
    let d = h
        .state
        .tenants()
        .default_tenant()
        .pipeline
        .decide_with(&chain, &call, &ctx(), now);
    assert!(!d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, "approval_invalid", "{d:#?}");
    assert_eq!(
        h.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .approval(&id)
            .unwrap()
            .unwrap()
            .state,
        ApprovalState::Consumed
    );
    // It cannot be decided again either.
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{id}"),
            json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "approval_unrecorded", "{v}");
    assert!(!v.to_string().contains(&id), "{v}");
}

impl Harness {
    async fn get(&self, path: &str, bearer: &str) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .get(self.server.url(path))
            .bearer_auth(bearer)
            .send()
            .await
            .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap())
    }

    /// Make the next renewal of `lease` fail to be recorded and fail to be undone: the store
    /// keeps the renewed expiry and the server holds the lease from its old expiry on.
    async fn renew_unrecorded(&self, token: &str, lease: &LeaseId) {
        let id = lease.0.clone();
        let before: String = self
            .state
            .unscoped_leases()
            .with_connection(move |c| {
                c.query_row("SELECT expires_at FROM leases WHERE id = ?1", [id], |r| {
                    r.get(0)
                })
                .map_err(|e| attenuo_audit::AuditError::Storage(e.to_string()))
            })
            .unwrap();
        self.lease_sql(&format!(
            "CREATE TRIGGER renew_undo_fault BEFORE UPDATE OF expires_at ON leases \
             WHEN NEW.expires_at = '{before}' AND OLD.expires_at <> '{before}' \
             BEGIN SELECT RAISE(ABORT, '{UNDO_FAULT}'); END;"
        ));
        self.state
            .unscoped_audit()
            .fail_next_commit(CommitFault::AutoRolledBack, true);
        let (status, v) = self.send("/token/renew", Some(token), None).await;
        assert_plain_answer(status, &v, &[&lease.0]);
        assert_eq!(self.undo_failed("lease_renew"), "1");
    }
}

/// An exchange under a parent lease the server holds (its renewal could not be recorded or
/// undone, and the clock passed the old expiry) is refused as the store would refuse an
/// expired parent: the answer says nothing of the hold. The admin views show the lease
/// as held and not active.
#[tokio::test]
async fn a_held_parent_refuses_an_exchange_as_the_store_would() {
    let clock = attenuo_core::ManualClock::new();
    let h = Harness::start_clocked(clock.clone(), |_| {}).await;
    let (root, lease) = h.mint().await;
    let lease = LeaseId::new(lease);
    clock.advance(std::time::Duration::from_secs(100));
    h.renew_unrecorded(&root, &lease).await;
    // Past the old expiry (300 s after the mint), before the unrecorded one (400 s).
    clock.advance(std::time::Duration::from_secs(210));
    let (status, v) = h.exchange(&root).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "lease_expired", "{v}");
    let text = v.to_string();
    for needle in ["held", "audit record", "store keeps", "undo"] {
        assert!(!text.contains(needle), "{needle} in {v}");
    }
    // The admin views: held, so not active, though the registry row is live.
    let (status, v) = h.get(&format!("/admin/leases/{}", lease.0), "admin").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (v["active"].clone(), v["held"].clone()),
        (json!(false), json!(true)),
        "{v}"
    );
    let (status, v) = h
        .get(&format!("/admin/leases/{}/tree", lease.0), "admin")
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["nodes"][0]["active"], false, "{v}");
    assert_eq!(v["nodes"][0]["held"], true, "{v}");
    let renewal_record = attenuo_audit::AuditSink::head(h.state.unscoped_audit().as_ref())
        .unwrap()
        .unwrap();
    let (status, v) = h
        .get(
            &format!("/admin/audit/records/{}", renewal_record.record.id),
            "admin",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let states = v["lease_states"].as_array().unwrap();
    let mine = states
        .iter()
        .find(|s| s["lease_id"] == json!(lease.0))
        .unwrap();
    assert_eq!(
        (mine["active"].clone(), mine["held"].clone()),
        (json!(false), json!(true)),
        "{v}"
    );
}

/// `GET /approvals/{id}` with the run's token: an approval held after its grant could not be
/// recorded or removed gets no approval token; and once the token's lease is held, the
/// approval is answered as one of another run (404).
#[tokio::test]
async fn a_held_approval_or_lease_shows_no_approval_token() {
    let clock = attenuo_core::ManualClock::new();
    let h = Harness::start_clocked(clock.clone(), |cfg| {
        cfg.approvals.ttl_seconds = 3600;
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([("delete_repo".to_string(), attenuo_policy::ToolAttrs::new())]),
        )]);
    })
    .await;
    std::fs::write(h.dir.path().join("policies.cedar"), GATED).unwrap();
    let (status, v) = h.post("/admin/policies/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (token, lease) = h.mint().await;
    let lease = LeaseId::new(lease);
    let now = h.state.now();
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_ignoring_resources(&token, now)
        .unwrap()
        .chain;
    let call = attenuo_core::ToolCall::new("github", "delete_repo", json!({"repo": "x"}));
    let ask = |chain: &DelegationChain| {
        let d = h.state.tenants().default_tenant().pipeline.decide_with(
            chain,
            &call,
            &ctx(),
            h.state.now(),
        );
        d.approval
            .as_ref()
            .unwrap_or_else(|| panic!("an approval is opened: {d:#?}"))
            .approval_id
            .to_string()
    };
    // A grant that is recorded: the run's token gets the approval token.
    let first = ask(&chain);
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{first}"),
            json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, v) = h.get(&format!("/approvals/{first}"), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v.get("approval_token").is_some(), "{v}");
    // Use it, so that the next ask opens a new approval.
    let d = h.state.tenants().default_tenant().pipeline.decide_with(
        &chain,
        &call,
        &ctx(),
        h.state.now(),
    );
    assert!(d.is_allow(), "{d:#?}");

    // A grant that is neither recorded nor removed: no approval token.
    let id = ask(&chain);
    h.fail_approval_removals();
    h.state
        .unscoped_audit()
        .fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{id}"),
            json!({"decision": "grant"}),
        )
        .await;
    assert_plain_answer(status, &v, &[&id]);
    let (status, v) = h.get(&format!("/approvals/{id}"), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "granted", "{v}");
    assert!(v.get("approval_token").is_none(), "{v}");
    // Deciding it again is refused with its own code.
    let (status, v) = h
        .post(
            &format!("/admin/approvals/{id}"),
            json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "approval_unrecorded", "{v}");

    // The token's lease held past its old expiry: the approval is not this run's any more.
    clock.advance(std::time::Duration::from_secs(100));
    h.renew_unrecorded(&token, &lease).await;
    clock.advance(std::time::Duration::from_secs(210));
    let (status, v) = h.get(&format!("/approvals/{first}"), &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
}
