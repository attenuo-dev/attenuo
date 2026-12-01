//! Routes whose audit record's commit fails with its outcome open (ADR-0037 section 10): the
//! record may be in the log, so what the request did is not applied, and the answer is
//! `500 server_error` with code `audit_outcome_unknown`. The failures are injected at the
//! audit log's `COMMIT` (`SqliteAudit::fail_next_commit`).

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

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

/// A fake IdP that publishes one ES256 key through OIDC discovery.
struct Idp {
    issuer: String,
    encoding: jsonwebtoken::EncodingKey,
    _server: Spawned,
}

impl Idp {
    async fn start() -> Self {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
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
        h.state.audit.fail_next_commit(fault, true);
        let (status, v) = intake(u32::try_from(n).unwrap()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{fault:?}: {v}");
        assert_eq!(v["code"], "audit_outcome_unknown", "{fault:?}: {v}");
        assert!(v.get("access_token").is_none(), "{fault:?}: {v}");
        // No lease of alice's is left live: the one just issued was revoked.
        assert_eq!(live(), Vec::<LeaseId>::new(), "{fault:?}");
        if fault == CommitFault::ErrorAfterCommit {
            let head = attenuo_audit::AuditSink::head(h.state.audit.as_ref())
                .unwrap()
                .unwrap();
            assert_eq!(head.record.tool, "token.root", "{fault:?}");
            let lease = head.record.leases.last().unwrap().clone();
            assert!(LeaseTree::get(h.state.leases.as_ref(), &lease)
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
