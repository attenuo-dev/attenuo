//! What `POST /token` and the bearer routes do with a JWS header that carries `crit`, and
//! with an ID token or ID-JAG whose `sub` breaks the subject rules.
//!
//! `crit` (RFC 7515 section 4.1.11) lists extensions the recipient must understand or else
//! refuse the JWS. This server understands none, so each kind of JWS it verifies is refused
//! with `crit` and accepted without it: an ID token, an ID-JAG, a Workload Authorization Grant,
//! a client assertion, an actor token, and the server's own delegation token at an exchange,
//! at the MCP proxy and at the AuthZEN evaluation route. Every credential is signed in the
//! test with a key made at run time; the fake key server serves its public half.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_policy::ToolAttrs;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::config::{
    ActorTrustConfig, AgentConfig, CapSpec, IdpConfig, RootGrant, SubjectToAgent, WagClientAuth,
    WagIssuerConfig, DEFAULT_IDP_CREDENTIALS,
};
use attenuo_server::{AppState, Config};
use attenuo_token::client_assertion::CLIENT_ASSERTION_TYPE;
use attenuo_token::DpopKey;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

const ADMIN: &str = "strict-credentials-admin-0123456789abcdef";
const BASE: &str = "https://attenuo.example";
const IDP: &str = "https://idp.example";
const WIP: &str = "https://wip.example";
const ACTORS: &str = "https://actors.example";
const PREFIX: &str = "wag/agents/";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const KID: &str = "k1";

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn secret(agent: &str) -> String {
    format!("{agent}-secret-for-tests")
}

fn basic(agent: &str) -> (&'static str, String) {
    (
        "authorization",
        format!(
            "Basic {}",
            STANDARD.encode(format!("{agent}:{}", secret(agent)))
        ),
    )
}

fn jti() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The `crit` values a test tries: a list of names, an empty list and a value that is not a
/// list. RFC 7515 forbids the last two; all three are refused.
fn crits() -> [Value; 3] {
    [json!(["exp"]), json!([]), json!("exp")]
}

/// `header` with `crit` set to `crit`, or as it is for `None`.
fn with_crit(mut header: Value, crit: Option<&Value>) -> Value {
    if let Some(c) = crit {
        header["crit"] = c.clone();
    }
    header
}

struct Harness {
    key: DpopKey,
    _dir: tempfile::TempDir,
    _keys: Spawned,
    _upstream: (FakeMcpServer, Spawned),
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Harness {
    /// One key signs for the IdP, the WIP, the actor token issuer and the agent `signer`.
    async fn start() -> Self {
        let key = DpopKey::generate().unwrap();
        let mut jwk = key.public_jwk().clone();
        jwk["kid"] = KID.into();
        jwk["alg"] = "EdDSA".into();
        let doc = json!({ "keys": [jwk] });
        let served = doc.clone();
        let keys = spawn_router(Router::new().route(
            "/jwks",
            get(move || {
                let d = served.clone();
                async move { Json(d) }
            }),
        ))
        .await
        .unwrap();
        let up = FakeMcpServer::new(&["read_ticket"]);
        let task = up.spawn().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, "permit(principal, action, resource);\n").unwrap();

        let mut cfg = Config::default();
        cfg.policy.policies_path = Some(policy);
        cfg.policy.catalog = BTreeMap::from([(
            "tickets".to_string(),
            BTreeMap::from([("read_ticket".to_string(), ToolAttrs::new())]),
        )]);
        cfg.server.public_url = Some(BASE.into());
        cfg.admin.serve_on_main_listener = true;
        cfg.issuer.issuer = BASE.into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.admin.token = Some(ADMIN.into());
        cfg.upstreams = vec![UpstreamConfig::new("tickets", task.url("/mcp"))];
        let mut agents = common::agent_configs(&["planner", "coder"], secret);
        agents.push(AgentConfig::with_jwks("signer", doc.to_string()));
        cfg.agents = agents;
        let jwks_url = keys.url("/jwks");
        cfg.idps = vec![IdpConfig {
            issuer: IDP.into(),
            audience: String::new(),
            jwks_url: Some(jwks_url.clone()),
            allowed_algs: vec!["EdDSA".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            id_jag_ceiling: None,
            credentials: DEFAULT_IDP_CREDENTIALS.to_vec(),
            ca_pem_path: None,
            client_ids: BTreeMap::new(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        }];
        cfg.root_grants = ["planner", "signer"]
            .into_iter()
            .map(|agent| RootGrant {
                subject: None,
                issuer: IDP.into(),
                agent: agent.into(),
                capabilities: vec![CapSpec::Short("tickets:*".into())],
                attributes: BTreeMap::new(),
                may_act: None,
            })
            .collect();
        cfg.wag_issuers = vec![WagIssuerConfig {
            profile: "draft-carleton-workload-authz-grant-02".into(),
            issuer: WIP.into(),
            jwks: None,
            jwks_url: Some(jwks_url.clone()),
            ca_pem_path: None,
            allowed_algs: vec!["EdDSA".into()],
            subject_prefix: PREFIX.into(),
            client_auth: WagClientAuth::None,
            platform_client: None,
            tenant_claim: None,
            tenant_value: None,
            capabilities: vec![CapSpec::Short("tickets:read_*".into())],
            attribute_claims: vec![],
            max_assertion_lifetime_seconds: 300,
            max_token_ttl_seconds: 300,
            clock_skew_seconds: 60,
            jwks_ttl_seconds: 300,
            scopes: None,
            require_dpop: false,
            requests_per_minute: 0,
        }];
        cfg.actor_trust = vec![ActorTrustConfig {
            issuer: Some(ACTORS.into()),
            jwks_url: Some(jwks_url),
            spiffe_trust_domain: None,
            spiffe_bundle_url: None,
            ca_pem_path: None,
            audience: BASE.into(),
            subject_to_agent: SubjectToAgent::Sub,
            allowed_algs: vec!["EdDSA".into()],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            token_types: None,
        }];
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            key,
            _dir: dir,
            _keys: keys,
            _upstream: (up, task),
            server: spawn_router(router).await.unwrap(),
            state,
            client: reqwest::Client::new(),
        }
    }

    fn sign(&self, header: Value, claims: &Value) -> String {
        self.key.sign_jws(&header, claims)
    }

    /// An ID token for `sub`, issued to the client `aud`, with `crit` when given.
    fn id_token(&self, sub: &str, aud: &str, crit: Option<&Value>) -> String {
        let header = with_crit(json!({"alg": "EdDSA", "kid": KID, "typ": "JWT"}), crit);
        self.sign(
            header,
            &json!({"iss": IDP, "aud": aud, "sub": sub, "iat": now(), "exp": now() + 300,
                    "jti": jti()}),
        )
    }

    /// An ID-JAG for `sub`, presented by `planner`.
    fn id_jag(&self, sub: &str, crit: Option<&Value>) -> String {
        let header = with_crit(
            json!({"alg": "EdDSA", "kid": KID, "typ": "oauth-id-jag+jwt"}),
            crit,
        );
        self.sign(
            header,
            &json!({"iss": IDP, "aud": BASE, "sub": sub, "client_id": "planner",
                    "iat": now(), "exp": now() + 300, "jti": jti()}),
        )
    }

    async fn post(
        &self,
        pairs: &[(&str, &str)],
        headers: &[(&str, String)],
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .post(self.server.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(serde_urlencoded::to_string(pairs).unwrap());
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// Hop 0 with `id_token`, `planner` authenticated by its secret.
    async fn id_token_intake(&self, id_token: &str) -> (StatusCode, Value) {
        self.post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", id_token),
                ("subject_token_type", ID_TOKEN),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("planner")],
        )
        .await
    }

    /// Hop 0 with the ID-JAG `assertion`, `planner` authenticated by its secret.
    async fn id_jag_intake(&self, assertion: &str) -> (StatusCode, Value) {
        self.post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", assertion),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("planner")],
        )
        .await
    }

    /// A root token for `planner`, from a fresh ID token.
    async fn root(&self) -> String {
        let got = self
            .id_token_intake(&self.id_token("alice", "planner", None))
            .await;
        assert_eq!(got.0, StatusCode::OK, "{}", got.1);
        got.1["access_token"].as_str().unwrap().to_owned()
    }

    /// `token`, a delegation token, signed again by the server's own key with `crit` added
    /// when given: a header the server never writes, under a signature that verifies.
    fn resign(&self, token: &str, crit: Option<&Value>) -> String {
        let pem = self
            .state
            .tenants()
            .default_tenant()
            .keys()
            .issuer
            .private_key_pem();
        let mut parts = token.split('.');
        let (head, payload) = (parts.next().unwrap(), parts.next().unwrap());
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).unwrap()).unwrap();
        let header = with_crit(header, crit);
        let message = format!(
            "{}.{payload}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap())
        );
        let key = jsonwebtoken::EncodingKey::from_ed_pem(pem.as_bytes()).unwrap();
        let sig =
            jsonwebtoken::crypto::sign(message.as_bytes(), &key, jsonwebtoken::Algorithm::EdDSA)
                .unwrap();
        format!("{message}.{sig}")
    }

    /// `tools/call` of `tickets/read_ticket` with `token` as the bearer.
    async fn mcp_call(&self, token: &str) -> StatusCode {
        self.client
            .post(self.server.url("/mcp/tickets"))
            .bearer_auth(token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "read_ticket", "arguments": {}}}))
            .send()
            .await
            .unwrap()
            .status()
    }

    /// An AuthZEN evaluation of `tickets/read_ticket` with `token` as the bearer.
    async fn evaluation(&self, token: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.server.url("/access/v1/evaluation"))
            .bearer_auth(token)
            .json(&json!({
                "subject": {"type": "agent", "id": ""},
                "action": {"name": "read_ticket"},
                "resource": {"type": "tool", "id": "tickets/read_ticket"},
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

/// The `error` and `error_description` of an answer.
fn codes(got: &(StatusCode, Value)) -> (u16, &str, &str) {
    (
        got.0.as_u16(),
        got.1["error"].as_str().unwrap_or_default(),
        got.1["error_description"].as_str().unwrap_or_default(),
    )
}

/// An ID token and an ID-JAG with `crit` are `malformed_token`; the same without it mint a
/// root token.
#[tokio::test]
async fn an_id_token_or_id_jag_with_crit_is_refused() {
    let h = &Harness::start().await;
    let got = h
        .id_token_intake(&h.id_token("alice", "planner", None))
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let got = h.id_jag_intake(&h.id_jag("alice", None)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for crit in crits() {
        let got = h
            .id_token_intake(&h.id_token("alice", "planner", Some(&crit)))
            .await;
        assert_eq!(
            codes(&got),
            (400, "invalid_grant", "malformed_token"),
            "{crit}"
        );
        let got = h.id_jag_intake(&h.id_jag("alice", Some(&crit))).await;
        assert_eq!(
            codes(&got),
            (400, "invalid_grant", "malformed_token"),
            "{crit}"
        );
    }
}

/// A Workload Authorization Grant with `crit` is `malformed_token`; without it, a token.
#[tokio::test]
async fn a_wag_with_crit_is_refused() {
    let h = &Harness::start().await;
    let wag = |crit: Option<&Value>| {
        h.sign(
            with_crit(
                json!({"alg": "EdDSA", "kid": KID, "typ": "oauth-wag+jwt"}),
                crit,
            ),
            &json!({"iss": WIP, "sub": "agent-1", "aud": BASE, "iat": now() - 5,
                    "exp": now() + 200, "jti": jti()}),
        )
    };
    let redeem = |assertion: String| async move {
        h.post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &assertion),
                ("scope", "tickets:read_ticket"),
            ],
            &[],
        )
        .await
    };
    let got = redeem(wag(None)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for crit in crits() {
        let got = redeem(wag(Some(&crit))).await;
        assert_eq!(
            codes(&got),
            (400, "invalid_grant", "malformed_token"),
            "{crit}"
        );
    }
}

/// A client assertion with `crit` is `client_assertion_malformed`, before the client is
/// looked up; without it the agent authenticates.
#[tokio::test]
async fn a_client_assertion_with_crit_is_refused() {
    let h = &Harness::start().await;
    let assertion = |client: &str, crit: Option<&Value>| {
        h.sign(
            with_crit(
                json!({"alg": "EdDSA", "kid": KID, "typ": "client-authentication+jwt"}),
                crit,
            ),
            &json!({"iss": client, "sub": client, "aud": BASE, "iat": now(),
                    "exp": now() + 60, "jti": jti()}),
        )
    };
    let intake = |a: String| async move {
        let id_token = h.id_token("alice", "signer", None);
        h.post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &id_token),
                ("subject_token_type", ID_TOKEN),
                ("scope", "tickets:read_ticket"),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE),
                ("client_assertion", &a),
            ],
            &[],
        )
        .await
    };
    let got = intake(assertion("signer", None)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for crit in crits() {
        // A known client and an unknown one get the same answer.
        for client in ["signer", "nobody"] {
            let got = intake(assertion(client, Some(&crit))).await;
            assert_eq!(
                codes(&got),
                (401, "invalid_client", "client_assertion_malformed"),
                "{client} {crit}"
            );
        }
    }
}

/// An actor token with `crit` is `actor_token_malformed`; without it, it authenticates the
/// agent at hop 0.
#[tokio::test]
async fn an_actor_token_with_crit_is_refused() {
    let h = &Harness::start().await;
    let actor_token = |crit: Option<&Value>| {
        h.sign(
            with_crit(json!({"alg": "EdDSA", "kid": KID, "typ": "JWT"}), crit),
            &json!({"iss": ACTORS, "sub": "planner", "aud": BASE, "iat": now(),
                    "exp": now() + 60, "jti": jti()}),
        )
    };
    let intake = |a: String| async move {
        let id_token = h.id_token("alice", "planner", None);
        h.post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &id_token),
                ("subject_token_type", ID_TOKEN),
                ("scope", "tickets:read_ticket"),
                ("actor_token", &a),
                ("actor_token_type", JWT),
            ],
            &[],
        )
        .await
    };
    let got = intake(actor_token(None)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for crit in crits() {
        let got = intake(actor_token(Some(&crit))).await;
        assert_eq!(
            codes(&got),
            (400, "invalid_request", "actor_token_malformed"),
            "{crit}"
        );
    }
}

/// The server's own token with `crit`, under a signature by its own key, is refused as the
/// subject token of an exchange, at the MCP proxy and at the AuthZEN route; the same token
/// signed again without `crit` is accepted at each.
#[tokio::test]
async fn the_servers_own_token_with_crit_is_refused() {
    let h = &Harness::start().await;
    let root = h.root().await;
    let exchange = |subject_token: String| async move {
        h.post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &subject_token),
                ("subject_token_type", JWT),
                ("actor", "coder"),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("coder")],
        )
        .await
    };
    let plain = h.resign(&root, None);
    let got = exchange(plain.clone()).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_ne!(h.mcp_call(&plain).await, StatusCode::UNAUTHORIZED);
    let got = h.evaluation(&plain).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for crit in crits() {
        let token = h.resign(&root, Some(&crit));
        let got = exchange(token.clone()).await;
        assert_eq!(codes(&got).0, 400, "{crit}: {}", got.1);
        assert_eq!(got.1["error"], "invalid_grant", "{crit}: {}", got.1);
        assert!(got.1.get("access_token").is_none(), "{crit}: {}", got.1);
        assert_eq!(h.mcp_call(&token).await, StatusCode::UNAUTHORIZED, "{crit}");
        let got = h.evaluation(&token).await;
        assert_eq!(
            (got.0, got.1["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid_token")),
            "{crit}: {}",
            got.1
        );
    }
}

/// The `sub` rules of a Workload Authorization Grant hold for an ID token and an ID-JAG too:
/// a `sub` over 255 bytes, with a control or invisible formatting character, or with white
/// space at either end is `invalid_subject`, with the rule in `detail`. 255 bytes is accepted.
#[tokio::test]
async fn an_unusable_subject_is_refused_at_intake() {
    let h = &Harness::start().await;
    for sub in ["a".repeat(255), "alice@example.com".into()] {
        let got = h.id_token_intake(&h.id_token(&sub, "planner", None)).await;
        assert_eq!(got.0, StatusCode::OK, "{sub}: {}", got.1);
        let got = h.id_jag_intake(&h.id_jag(&sub, None)).await;
        assert_eq!(got.0, StatusCode::OK, "{sub}: {}", got.1);
    }
    for (sub, rule) in [
        ("a".repeat(256), "longer than 255 bytes"),
        ("alice\nbob".into(), "holds a control character"),
        ("alice\u{7f}".into(), "holds a control character"),
        (
            "ali\u{200b}ce".into(),
            "holds an invisible formatting character",
        ),
        (
            "alice\u{202e}".into(),
            "holds an invisible formatting character",
        ),
        (" alice".into(), "starts or ends with white space"),
        ("alice\u{a0}".into(), "starts or ends with white space"),
    ] {
        let detail = format!("the credential's sub is not usable: {rule}");
        for got in [
            h.id_token_intake(&h.id_token(&sub, "planner", None)).await,
            h.id_jag_intake(&h.id_jag(&sub, None)).await,
        ] {
            assert_eq!(
                codes(&got),
                (400, "invalid_grant", "invalid_subject"),
                "{sub:?}: {}",
                got.1
            );
            assert_eq!(got.1["detail"], detail.as_str(), "{sub:?}");
            assert_eq!(got.1["code"], "invalid_subject", "{sub:?}");
        }
    }
}
