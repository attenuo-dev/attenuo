//! Hop-0 intake against a fake identity provider: an axum app on an ephemeral port serving OIDC
//! discovery and a JWKS with Ed25519 keys generated in the test, minting ID tokens and ID-JAGs.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::jsonrpc::CODE_DENIED;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::config::{
    AgentConfig, CapSpec, IdJagCeilingConfig, IdpConfig, IdpCredential, RootGrant,
};
use attenuo_server::{AppState, Config};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use common::sha256_hex;

const ISSUER: &str = "https://attenuo.test";
const AUDIENCE: &str = "attenuo-test";
const CLIENT_AUD: &str = "attenuo-client";
const ADMIN: &str = "test-admin-token";
const PLANNER_SECRET: &str = "planner-secret";
const CODER_SECRET: &str = "coder-secret";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

const POLICY: &str = r#"
@id("reads")
permit(principal, action == Action::"github/read_file", resource);

@id("issues")
permit(principal, action == Action::"github/create_issue", resource);
"#;

// ---------------------------------------------------------------------------------------------
// The fake IdP.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct IdpKey {
    kid: String,
    encoding: EncodingKey,
    x: String,
}

impl IdpKey {
    fn generate(kid: &str) -> Self {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self {
            kid: kid.into(),
            encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
            x: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
        }
    }

    fn jwk(&self) -> Value {
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
               "kid": self.kid, "x": self.x})
    }
}

struct FakeIdp {
    issuer: String,
    published: Arc<RwLock<Vec<IdpKey>>>,
    jwks_hits: Arc<AtomicUsize>,
    key: IdpKey,
    _task: AbortOnDrop,
}

impl FakeIdp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let key = IdpKey::generate("k1");
        let published = Arc::new(RwLock::new(vec![key.clone()]));
        let jwks_hits = Arc::new(AtomicUsize::new(0));
        let discovery = json!({
            "issuer": issuer,
            "jwks_uri": format!("{issuer}/jwks"),
            "id_token_signing_alg_values_supported": ["EdDSA"],
        });
        let (keys, hits) = (published.clone(), jwks_hits.clone());
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let d = discovery.clone();
                    async move { Json(d) }
                }),
            )
            .route(
                "/jwks",
                get(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let jwks: Vec<Value> = keys.read().unwrap().iter().map(IdpKey::jwk).collect();
                    async move { Json(json!({ "keys": jwks })) }
                }),
            );
        let task = AbortOnDrop(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
        Self {
            issuer,
            published,
            jwks_hits,
            key,
            _task: task,
        }
    }

    fn hits(&self) -> usize {
        self.jwks_hits.load(Ordering::SeqCst)
    }

    /// Publish exactly `keys` from now on.
    fn publish(&self, keys: &[&IdpKey]) {
        *self.published.write().unwrap() = keys.iter().map(|k| (*k).clone()).collect();
    }

    /// Standard ID token claims for `sub`, valid now.
    fn id_token_claims(&self, sub: &str) -> Value {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        json!({
            "iss": self.issuer, "aud": CLIENT_AUD, "sub": sub,
            "iat": now, "exp": now + 300, "auth_time": now - 30,
            "nonce": "n-0S6_WzA2Mj",
            "email": format!("{sub}@example.com"), "groups": ["dev"], "amr": ["pwd", "otp"],
        })
    }

    /// ID-JAG claims: audience is attenuo itself, `client_id` names the agent.
    fn id_jag_claims(&self, sub: &str, client_id: &str) -> Value {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        json!({
            "iss": self.issuer, "aud": ISSUER, "sub": sub, "client_id": client_id,
            "jti": uuid::Uuid::new_v4().to_string(), "iat": now, "exp": now + 300,
            "amr": ["hwk"],
        })
    }

    fn sign(&self, key: &IdpKey, typ: Option<&str>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key.kid.clone());
        header.typ = typ.map(str::to_owned);
        jsonwebtoken::encode(&header, claims, &key.encoding).unwrap()
    }

    fn id_token(&self, sub: &str) -> String {
        self.sign(&self.key, Some("JWT"), &self.id_token_claims(sub))
    }
}

/// Aborts the server task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ---------------------------------------------------------------------------------------------
// The attenuo server.
// ---------------------------------------------------------------------------------------------

struct Harness {
    idp: FakeIdp,
    _upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(tweak: impl FnOnce(&mut Config)) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let idp = FakeIdp::start().await;
        let upstream = FakeMcpServer::new(&["read_file", "create_issue"]);
        let upstream_task = upstream.spawn().await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policies.cedar");
        std::fs::write(&policy_path, POLICY).unwrap();

        let mut cfg = Config::default();
        cfg.issuer.issuer = ISSUER.into();
        cfg.issuer.audience = AUDIENCE.into();
        cfg.policy.policies_path = Some(policy_path);
        let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_file".to_string(), repo().readonly(true)),
                ("create_issue".to_string(), repo()),
            ]),
        )]);
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream_task.url("/mcp"))];
        cfg.admin.token = Some(ADMIN.into());
        cfg.idps = vec![IdpConfig {
            issuer: idp.issuer.clone(),
            audience: CLIENT_AUD.into(),
            jwks_url: None,
            allowed_algs: vec!["RS256".into(), "ES256".into(), "EdDSA".into()],
            attribute_claims: vec!["email".into(), "groups".into(), "amr".into()],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            id_jag_ceiling: None,
            credentials: attenuo_server::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            ca_pem_path: None,
            client_ids: ["planner", "coder"]
                .map(|a| (a.to_string(), CLIENT_AUD.to_string()))
                .into(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        }];
        cfg.agents = vec![
            AgentConfig::with_secret_sha256("planner", sha256_hex(PLANNER_SECRET)),
            AgentConfig::with_secret_sha256("coder", sha256_hex(CODER_SECRET)),
        ];
        cfg.root_grants = vec![RootGrant {
            subject: None,
            issuer: idp.issuer.clone(),
            agent: "planner".into(),
            capabilities: vec![CapSpec::Short("github:*".into())],
            attributes: BTreeMap::new(),
            may_act: None,
        }];
        tweak(&mut cfg);

        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let server = spawn_router(router).await.unwrap();
        // The tempdir only holds the policy file, which is read at build time.
        drop(dir);
        Self {
            idp,
            _upstream: upstream,
            _upstream_task: upstream_task,
            server,
            state,
            client: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    async fn post_form(
        &self,
        pairs: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> (StatusCode, Value) {
        let body = serde_urlencoded::to_string(pairs).unwrap();
        let mut req = self
            .client
            .post(self.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        if let Some((id, secret)) = basic {
            req = req.header(
                "authorization",
                format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
            );
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// An ID-token intake as `planner` with form client credentials.
    async fn intake(&self, id_token: &str, scope: &str) -> (StatusCode, Value) {
        self.intake_as("planner", PLANNER_SECRET, id_token, scope)
            .await
    }

    async fn intake_as(
        &self,
        id: &str,
        secret: &str,
        id_token: &str,
        scope: &str,
    ) -> (StatusCode, Value) {
        self.post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", id_token),
                ("subject_token_type", ID_TOKEN),
                ("actor", id),
                ("client_id", id),
                ("client_secret", secret),
                ("scope", scope),
            ],
            None,
        )
        .await
    }

    fn verify(&self, token: &str) -> attenuo_core::DelegationChain {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, OffsetDateTime::now_utc())
            .unwrap()
            .chain
    }

    async fn mcp_call(&self, token: &str, tool: &str) -> Value {
        let resp = self
            .client
            .post(self.url("/mcp/github"))
            .bearer_auth(token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": {"repo": "acme/api", "title": "t"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }
}

/// Assert an OAuth error with a stable `error_description`.
fn assert_error(got: &(StatusCode, Value), status: StatusCode, error: &str, description: &str) {
    assert_eq!(got.0, status, "{}", got.1);
    assert_eq!(got.1["error"], error, "{}", got.1);
    assert_eq!(got.1["error_description"], description, "{}", got.1);
}

// ---------------------------------------------------------------------------------------------
// OIDC ID tokens.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn valid_id_token_yields_root_token_for_the_verified_user() {
    let h = Harness::start().await;
    let claims = h.idp.id_token_claims("alice");
    let token = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    let (status, body) = h
        .intake(&token, "github:read_file github:create_issue")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["issued_token_type"], JWT);
    assert_eq!(body["token_type"], "Bearer");

    let chain = h.verify(body["access_token"].as_str().unwrap());
    let user = &chain.originating_user;
    assert_eq!(user.subject, "alice");
    assert_eq!(user.issuer, h.idp.issuer);
    assert_eq!(
        user.authenticated_at.unix_timestamp(),
        claims["auth_time"].as_i64().unwrap()
    );
    assert_eq!(user.attributes["email"], "alice@example.com");
    assert_eq!(user.attributes["groups"], json!(["dev"]));
    assert_eq!(user.attributes["amr"], json!(["pwd", "otp"]));
    assert_eq!(user.attributes["mfa"], json!(true));
    assert!(!user.attributes.contains_key("nonce"));
    assert_eq!(chain.hops.len(), 1);
    assert_eq!(chain.hops[0].agent.0, "planner");
    assert_eq!(chain.hops[0].capabilities.len(), 2);
    assert_eq!(chain.hops[0].lease.0, body["lease"].as_str().unwrap());

    // The issuance is audited as a root mint.
    let audit: Value = h
        .client
        .get(h.url("/admin/audit?from=1&limit=10"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rec = &audit["entries"][0]["record"];
    assert_eq!(rec["tool"], "token.root");
    assert_eq!(rec["reason"], "token_issued");
    assert_eq!(rec["originating_subject"], "alice");
}

/// A provider may sign other tokens for the same client with the same key and the header `typ`
/// `JWT`. One that says what it is in its payload is no ID token; a value that names no other
/// kind says nothing.
#[tokio::test]
async fn a_token_whose_claims_name_another_kind_is_no_id_token() {
    let h = Harness::start().await;
    let with = |claim: &str, value: Value| {
        let mut c = h.idp.id_token_claims("alice");
        c["jti"] = json!(uuid::Uuid::new_v4().to_string());
        c[claim] = value;
        h.idp.sign(&h.idp.key, Some("JWT"), &c)
    };
    let logout = json!({"http://schemas.openid.net/event/backchannel-logout": {}});
    let mut other: Vec<(&str, Value)> = vec![
        ("events", logout),
        ("events", json!({})),
        ("events", Value::Null),
        ("token_use", json!("access")),
        ("token_use", json!("ACCESS")),
    ];
    for typ in [
        "Bearer",
        "bearer",
        "DPoP",
        "Refresh",
        "Offline",
        "Logout",
        "Serialized-ID",
        "at+jwt",
        "application/at+jwt",
        "logout+jwt",
    ] {
        other.push(("typ", json!(typ)));
    }
    for (claim, value) in other {
        let got = h.intake(&with(claim, value.clone()), "github:*").await;
        assert_eq!(got.1["detail"], "typ_mismatch", "{claim}: {value}");
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "typ_mismatch",
        );
    }
    for (claim, value) in [
        ("token_use", json!("id")),
        ("token_use", json!(1)),
        ("typ", json!("ID")),
        ("typ", json!("JWT")),
        ("typ", json!("vendor-kind")),
        ("typ", Value::Null),
        ("event", json!({})),
    ] {
        let (status, body) = h.intake(&with(claim, value.clone()), "github:*").await;
        assert_eq!(status, StatusCode::OK, "{claim}: {value}: {body}");
    }
}

/// With `id_token_required_claims`, an ID token without one of the claims, or with it null, is
/// refused; any other value will do. The refused token is not used up, and an ID-JAG is not
/// asked for them.
#[tokio::test]
async fn an_id_token_must_carry_the_claims_its_issuers_entry_requires() {
    let h = Harness::start_with(|cfg| {
        cfg.idps[0].id_token_required_claims = vec!["nonce".into(), "acr".into()];
    })
    .await;
    let with = |nonce: Option<Value>, acr: Option<Value>| {
        let mut c = h.idp.id_token_claims("alice");
        let members = c.as_object_mut().unwrap();
        members.remove("nonce");
        members.extend(nonce.map(|v| ("nonce".to_owned(), v)));
        members.extend(acr.map(|v| ("acr".to_owned(), v)));
        members.insert("jti".into(), json!(uuid::Uuid::new_v4().to_string()));
        h.idp.sign(&h.idp.key, Some("JWT"), &c)
    };
    let (n, a) = (|| Some(json!("n1")), || Some(json!("1")));
    for token in [
        with(None, a()),
        with(n(), None),
        with(Some(Value::Null), a()),
        with(n(), Some(Value::Null)),
        with(None, None),
    ] {
        let got = h.intake(&token, "github:*").await;
        assert_eq!(got.1["detail"], "missing_claim", "{}", got.1);
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "missing_claim",
        );
    }
    for token in [with(n(), a()), with(Some(json!("")), Some(json!(false)))] {
        let (status, body) = h.intake(&token, "github:*").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let claims = h.idp.id_jag_claims("alice", "planner");
    let (status, body) = present_id_jag(&h, &claims).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A security event token in the dress of an ID-JAG is refused too. The claims that name an ID
/// token's kind say nothing about an ID-JAG, whose header `typ` is required.
#[tokio::test]
async fn an_id_jag_with_events_is_refused() {
    let h = Harness::start().await;
    let mut claims = h.idp.id_jag_claims("alice", "planner");
    claims["events"] = json!({});
    assert_error(
        &present_id_jag(&h, &claims).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "typ_mismatch",
    );
    let mut claims = h.idp.id_jag_claims("alice", "planner");
    claims["typ"] = json!("Bearer");
    let (status, body) = present_id_jag(&h, &claims).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `claims` as an ID-JAG in a JWT bearer grant of `planner`.
async fn present_id_jag(h: &Harness, claims: &Value) -> (StatusCode, Value) {
    let assertion = h.idp.sign(&h.idp.key, Some("oauth-id-jag+jwt"), claims);
    h.post_form(
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
            ("client_id", "planner"),
            ("client_secret", PLANNER_SECRET),
            ("scope", "github:*"),
        ],
        None,
    )
    .await
}

#[tokio::test]
async fn bad_id_tokens_are_rejected_with_stable_codes() {
    let h = Harness::start().await;
    let idp = &h.idp;
    let with = |k: &str, v: Value| {
        let mut c = idp.id_token_claims("alice");
        c[k] = v;
        idp.sign(&idp.key, Some("JWT"), &c)
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let bad = |code: &'static str, token: String| (code, token);

    // Same kid, different key: the signature cannot verify.
    let impostor = IdpKey {
        kid: idp.key.kid.clone(),
        ..IdpKey::generate("x")
    };
    let cases = vec![
        bad(
            "credential_audience_mismatch",
            with("aud", json!("someone-else")),
        ),
        bad(
            "credential_audience_mismatch",
            with("aud", json!(["a", "b"])),
        ),
        bad(
            "untrusted_issuer",
            with("iss", json!("https://evil.example")),
        ),
        bad("expired", with("exp", json!(now - 3600))),
        bad("not_yet_valid", with("iat", json!(now + 3600))),
        bad("missing_claim", with("sub", Value::Null)),
        // Optional time claims: one that is present must be a number.
        bad("missing_claim", with("nbf", json!((now - 60).to_string()))),
        bad("missing_claim", with("nbf", Value::Null)),
        // The JWT library does not decode claims whose `exp` or `nbf` is an object or an array
        // with a member. An empty one is decoded, and is no number.
        bad("bad_signature", with("nbf", json!({"seconds": now - 60}))),
        bad("bad_signature", with("exp", json!({"seconds": now + 60}))),
        bad("bad_signature", with("exp", json!([now + 60]))),
        bad("missing_claim", with("nbf", json!({}))),
        bad("missing_claim", with("nbf", json!([]))),
        bad("missing_claim", with("exp", json!({}))),
        bad(
            "missing_claim",
            with("auth_time", json!((now - 60).to_string())),
        ),
        bad("missing_claim", with("auth_time", Value::Null)),
        bad(
            "bad_signature",
            idp.sign(&impostor, Some("JWT"), &idp.id_token_claims("alice")),
        ),
        bad(
            "typ_mismatch",
            idp.sign(
                &idp.key,
                Some("oauth-id-jag+jwt"),
                &idp.id_token_claims("alice"),
            ),
        ),
        bad("malformed_token", "not-a-jwt".to_string()),
    ];
    for (code, token) in cases {
        let got = h.intake(&token, "github:read_file").await;
        assert_error(&got, StatusCode::BAD_REQUEST, "invalid_grant", code);
    }

    // An audience given as an array that contains ours is fine when `azp` names us too; without
    // it, or with another party, the token is refused (SR-37).
    let no_azp = with("aud", json!(["other", CLIENT_AUD]));
    let got = h.intake(&no_azp, "github:read_file").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_audience_mismatch",
    );
    let mut claims = idp.id_token_claims("alice");
    claims["aud"] = json!(["other", CLIENT_AUD]);
    claims["azp"] = json!(CLIENT_AUD);
    let ok = idp.sign(&idp.key, Some("JWT"), &claims);
    assert_eq!(h.intake(&ok, "github:read_file").await.0, StatusCode::OK);

    // A kid the IdP never published: one refetch, then rejected.
    let before = idp.hits();
    let stranger = IdpKey::generate("never-published");
    let token = idp.sign(&stranger, Some("JWT"), &idp.id_token_claims("alice"));
    let got = h.intake(&token, "github:read_file").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "unknown_kid",
    );
    assert_eq!(idp.hits(), before + 1);
    // A second unknown kid inside the cooldown does not hit the IdP again.
    let got = h.intake(&token, "github:read_file").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "unknown_kid",
    );
    assert_eq!(idp.hits(), before + 1);
}

/// A refused credential's body carries only the stable sub-code: the verifier's text, which
/// names the issuer, the expected audience and the `kid`, stays in the server log (SR-17).
#[tokio::test]
async fn intake_refusals_do_not_echo_the_verifier() {
    let h = Harness::start().await;
    let idp = &h.idp;
    let assert_opaque = |got: &(StatusCode, Value), code: &str, secrets: &[&str]| {
        assert_error(got, StatusCode::BAD_REQUEST, "invalid_grant", code);
        assert_eq!(got.1["detail"], code, "{}", got.1);
        let text = got.1.to_string();
        for s in secrets {
            assert!(!text.contains(s), "body leaks {s:?}: {text}");
        }
    };

    // An ID token issued to another client.
    let mut c = idp.id_token_claims("alice");
    c["aud"] = json!("someone-else");
    let got = h
        .intake(&idp.sign(&idp.key, Some("JWT"), &c), "github:read_file")
        .await;
    assert_opaque(
        &got,
        "credential_audience_mismatch",
        &["someone-else", CLIENT_AUD, "planner", &idp.issuer],
    );

    // An ID-JAG whose audience is not attenuo.
    let mut c = idp.id_jag_claims("alice", "planner");
    c["aud"] = json!("https://elsewhere.example");
    let jag = idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c);
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &jag),
                ("subject_token_type", ID_JAG),
                ("scope", "github:read_file"),
            ],
            Some(("planner", PLANNER_SECRET)),
        )
        .await;
    assert_opaque(
        &got,
        "audience_mismatch",
        &["elsewhere.example", ISSUER, &idp.issuer],
    );

    // A key the IdP never published.
    let stranger = IdpKey::generate("never-published-kid");
    let token = idp.sign(&stranger, Some("JWT"), &idp.id_token_claims("alice"));
    let got = h.intake(&token, "github:read_file").await;
    assert_opaque(
        &got,
        "unknown_kid",
        &["never-published-kid", &idp.issuer, "kid "],
    );

    // An issuer that is not configured.
    let mut c = idp.id_token_claims("alice");
    c["iss"] = json!("https://evil.example");
    let got = h
        .intake(&idp.sign(&idp.key, Some("JWT"), &c), "github:read_file")
        .await;
    assert_opaque(&got, "untrusted_issuer", &["evil.example"]);
}

#[tokio::test]
async fn client_authentication_is_required() {
    let h = Harness::start().await;
    let token = h.idp.id_token("alice");
    for (id, secret, code) in [
        ("planner", "wrong", "client_authentication_failed"),
        ("ghost", PLANNER_SECRET, "client_authentication_failed"),
    ] {
        let got = h.intake_as(id, secret, &token, "github:read_file").await;
        assert_error(&got, StatusCode::UNAUTHORIZED, "invalid_client", code);
    }
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &token),
                ("subject_token_type", ID_TOKEN),
                ("scope", "github:read_file"),
            ],
            None,
        )
        .await;
    assert_error(
        &got,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client_auth_missing",
    );
    // Basic with a wrong secret.
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &token),
                ("subject_token_type", ID_TOKEN),
                ("scope", "github:read_file"),
            ],
            Some(("planner", "nope")),
        )
        .await;
    assert_error(
        &got,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client_authentication_failed",
    );
    // An authenticated agent cannot name another actor.
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &token),
                ("subject_token_type", ID_TOKEN),
                ("actor", "coder"),
                ("client_id", "planner"),
                ("client_secret", PLANNER_SECRET),
                ("scope", "github:read_file"),
            ],
            None,
        )
        .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "actor_mismatch",
    );
    // Client failures never reach the IdP.
    assert_eq!(h.idp.hits(), 0);
}

#[tokio::test]
async fn no_agents_configured_rejects_all_intake() {
    let h = Harness::start_with(|cfg| cfg.agents.clear()).await;
    let token = h.idp.id_token("alice");
    let got = h.intake(&token, "github:read_file").await;
    assert_error(
        &got,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "no_agents_configured",
    );
}

/// Finding E2, the rest: a hop-0 request whose `may_act` names an agent id with a control
/// character is refused with its own code, before the ID token is used up.
#[tokio::test]
async fn a_may_act_entry_with_a_control_character_is_refused_at_intake() {
    let h = Harness::start().await;
    let id_token = h.idp.id_token("alice");
    let ask = |may_act: String| {
        let id_token = id_token.clone();
        let h = &h;
        async move {
            h.post_form(
                &[
                    ("grant_type", EXCHANGE),
                    ("subject_token", &id_token),
                    ("subject_token_type", ID_TOKEN),
                    ("actor", "planner"),
                    ("client_id", "planner"),
                    ("client_secret", PLANNER_SECRET),
                    ("scope", "github:read_file"),
                    ("may_act", &may_act),
                ],
                None,
            )
            .await
        }
    };
    let got = ask(format!("reviewer coder{}", '\u{7}')).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "may_act_control_character",
    );
    assert_eq!(got.1["code"], "may_act_control_character", "{}", got.1);
    // Nothing was used up: the same ID token still mints.
    let got = ask("reviewer".into()).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

#[tokio::test]
async fn capabilities_are_capped_by_root_grants() {
    let h = Harness::start_with(|cfg| {
        // alice alone may also use slack; a subject-pinned grant wins over the general one.
        cfg.root_grants.push(RootGrant {
            subject: Some("alice".into()),
            issuer: cfg.idps[0].issuer.clone(),
            agent: "planner".into(),
            capabilities: vec![
                CapSpec::Short("github:*".into()),
                CapSpec::Short("slack:post_message".into()),
            ],
            attributes: BTreeMap::new(),
            may_act: None,
        });
    })
    .await;
    let alice = h.idp.id_token("alice");
    let bob = h.idp.id_token("bob");

    let got = h.intake(&bob, "github:read_file slack:post_message").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_grant",
    );
    assert_eq!(h.intake(&bob, "github:read_file").await.0, StatusCode::OK);
    assert_eq!(
        h.intake(&alice, "github:read_file slack:post_message")
            .await
            .0,
        StatusCode::OK
    );
    let got = h.intake(&alice, "jira:*").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_grant",
    );

    // `coder` is a known agent but has no root grant for this IdP.
    let got = h
        .intake_as("coder", CODER_SECRET, &alice, "github:read_file")
        .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "no_root_grant",
    );

    // Nothing requested.
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &alice),
                ("subject_token_type", ID_TOKEN),
                ("client_id", "planner"),
                ("client_secret", PLANNER_SECRET),
            ],
            None,
        )
        .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "no_capabilities_requested",
    );
}

#[tokio::test]
async fn jwks_is_cached_and_refetched_on_key_rotation() {
    let h = Harness::start().await;
    let idp = &h.idp;
    assert_eq!(
        h.intake(&idp.id_token("alice"), "github:read_file").await.0,
        StatusCode::OK
    );
    assert_eq!(idp.hits(), 1);
    assert_eq!(
        h.intake(&idp.id_token("bob"), "github:read_file").await.0,
        StatusCode::OK
    );
    assert_eq!(idp.hits(), 1, "second token is verified from the cache");

    // The IdP rotates to a new key and retires the old one.
    let k2 = IdpKey::generate("k2");
    idp.publish(&[&k2]);
    let token = idp.sign(&k2, None, &idp.id_token_claims("alice"));
    let (status, body) = h.intake(&token, "github:read_file").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(idp.hits(), 2, "unknown kid triggers exactly one refetch");
    assert_eq!(
        h.verify(body["access_token"].as_str().unwrap())
            .originating_user
            .subject,
        "alice"
    );

    // The retired key is gone from the cache.
    let got = h.intake(&idp.id_token("alice"), "github:read_file").await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "unknown_kid",
    );
}

#[tokio::test]
async fn unreachable_idp_is_temporarily_unavailable() {
    let h = Harness::start_with(|cfg| {
        cfg.idps[0].jwks_url = Some("http://127.0.0.1:9/jwks".into());
    })
    .await;
    let got = h.intake(&h.idp.id_token("alice"), "github:read_file").await;
    assert_error(
        &got,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "jwks_unavailable",
    );
}

// ---------------------------------------------------------------------------------------------
// ID-JAG.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn id_jag_yields_root_token_and_typ_is_enforced() {
    let h = Harness::start().await;
    let idp = &h.idp;
    let jag = idp.sign(
        &idp.key,
        Some("oauth-id-jag+jwt"),
        &idp.id_jag_claims("alice", "planner"),
    );

    // As a token exchange, with HTTP Basic client authentication and no explicit actor.
    let (status, body) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &jag),
                ("subject_token_type", ID_JAG),
                ("scope", "github:read_file"),
            ],
            Some(("planner", PLANNER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let chain = h.verify(body["access_token"].as_str().unwrap());
    assert_eq!(chain.originating_user.subject, "alice");
    assert_eq!(chain.originating_user.attributes["mfa"], json!(true));
    assert_eq!(chain.hops[0].agent.0, "planner");

    // Each ID-JAG is used once.
    let (status, body) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &jag),
                ("subject_token_type", ID_JAG),
                ("scope", "github:read_file"),
            ],
            Some(("planner", PLANNER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error_description"], "replayed");

    // As the draft presents it: jwt-bearer with `assertion`.
    let jag = idp.sign(
        &idp.key,
        Some("oauth-id-jag+jwt"),
        &idp.id_jag_claims("alice", "planner"),
    );
    let (status, body) = h
        .post_form(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &jag),
                ("client_id", "planner"),
                ("client_secret", PLANNER_SECRET),
                ("scope", "github:read_file"),
            ],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let jag_request = |token: String| {
        let h = &h;
        async move {
            h.post_form(
                &[
                    ("grant_type", EXCHANGE),
                    ("subject_token", &token),
                    ("subject_token_type", ID_JAG),
                    ("client_id", "planner"),
                    ("client_secret", PLANNER_SECRET),
                    ("scope", "github:read_file"),
                ],
                None,
            )
            .await
        }
    };
    // Without the ID-JAG typ (for example an ID token passed off as an ID-JAG).
    let untyped = idp.sign(
        &idp.key,
        Some("JWT"),
        &idp.id_jag_claims("alice", "planner"),
    );
    let got = jag_request(untyped).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "typ_mismatch",
    );
    // Issued to a different client than the one presenting it.
    let other = idp.sign(
        &idp.key,
        Some("oauth-id-jag+jwt"),
        &idp.id_jag_claims("alice", "coder"),
    );
    let got = jag_request(other).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "client_id_mismatch",
    );
    // Audience must be attenuo, not the IdP client id.
    let mut c = idp.id_jag_claims("alice", "planner");
    c["aud"] = json!(CLIENT_AUD);
    let got = jag_request(idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c)).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "audience_mismatch",
    );
    // Missing client_id.
    let mut c = idp.id_jag_claims("alice", "planner");
    c.as_object_mut().unwrap().remove("client_id");
    let got = jag_request(idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c)).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "missing_claim",
    );
}

/// An ID-JAG request as `planner` (jwt-bearer, form client credentials), with a `DPoP` header
/// when `dpop` is given.
async fn jag_bearer(h: &Harness, jag: &str, dpop: Option<String>) -> (StatusCode, Value) {
    let body = serde_urlencoded::to_string([
        ("grant_type", JWT_BEARER),
        ("assertion", jag),
        ("client_id", "planner"),
        ("client_secret", PLANNER_SECRET),
        ("scope", "github:read_file"),
    ])
    .unwrap();
    let mut req = h
        .client
        .post(h.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
    if let Some(p) = dpop {
        req = req.header("DPoP", p);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    (status, resp.json().await.unwrap_or(Value::Null))
}

/// A root token minted from an ID token and one minted from an ID-JAG carry the chain their
/// lease is bound to, the user's attributes and times included, so a call with either passes
/// the comparison the lease check makes.
#[tokio::test]
async fn the_lease_of_an_intake_is_bound_to_the_chain_of_its_token() {
    let h = Harness::start().await;
    let from_id_token = h.intake(&h.idp.id_token("alice"), "github:read_file").await;
    let jag = h.idp.sign(
        &h.idp.key,
        Some("oauth-id-jag+jwt"),
        &h.idp.id_jag_claims("alice", "planner"),
    );
    let from_id_jag = jag_bearer(&h, &jag, None).await;
    for (what, (status, body)) in [("ID token", from_id_token), ("ID-JAG", from_id_jag)] {
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        let chain = h.verify(body["access_token"].as_str().unwrap());
        let tenant = h.state.tenants().default_tenant();
        let bound = attenuo_audit::LeaseRegistry::binding(
            &*tenant.stores.leases,
            &chain.hops.last().unwrap().lease,
        );
        assert_eq!(bound.unwrap(), Some(chain.digest()), "{what}");
        let checked = tenant.pipeline.check_leases(&chain, h.state.now());
        assert_eq!(checked, Ok(()), "{what}");
    }
}

/// The checks draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4.1 adds to (or states more
/// plainly than) what -04 had: the `typ` media type in either spelling, a one-element `aud`,
/// `jti` required.
#[tokio::test]
async fn id_jag_draft_06_claim_rules() {
    let h = Harness::start().await;
    let idp = &h.idp;
    let ok = |got: &(StatusCode, Value)| assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    // `typ` with the `application/` prefix is the same media type (RFC 7515 §4.1.9).
    for typ in ["application/oauth-id-jag+jwt", "OAuth-ID-JAG+JWT"] {
        let jag = idp.sign(&idp.key, Some(typ), &idp.id_jag_claims("alice", "planner"));
        ok(&jag_bearer(&h, &jag, None).await);
    }
    // Another `+jwt` type with the prefix is still refused.
    let jag = idp.sign(
        &idp.key,
        Some("application/at+jwt"),
        &idp.id_jag_claims("alice", "planner"),
    );
    assert_error(
        &jag_bearer(&h, &jag, None).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "typ_mismatch",
    );

    // `aud` as a one-element array is accepted; with a second audience it is refused, even
    // when attenuo is one of them.
    let mut c = idp.id_jag_claims("alice", "planner");
    c["aud"] = json!([ISSUER]);
    ok(&jag_bearer(&h, &idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c), None).await);
    for aud in [json!([ISSUER, "https://other-as.example"]), json!([])] {
        let mut c = idp.id_jag_claims("alice", "planner");
        c["aud"] = aud;
        assert_error(
            &jag_bearer(&h, &idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c), None).await,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "audience_mismatch",
        );
    }

    // `jti` is REQUIRED.
    let mut c = idp.id_jag_claims("alice", "planner");
    c.as_object_mut().unwrap().remove("jti");
    assert_error(
        &jag_bearer(&h, &idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c), None).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "missing_claim",
    );

    // Without `[[idps]] tenant`, a `tenant` claim is not checked.
    let mut c = idp.id_jag_claims("alice", "planner");
    c["tenant"] = json!("acme");
    ok(&jag_bearer(&h, &idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c), None).await);
}

/// `[[idps]] tenant`: the issuer is multi-tenant, and an ID-JAG must carry that `tenant`
/// (draft -06 §4.4.1). ID tokens are not affected.
#[tokio::test]
async fn id_jag_tenant_is_checked_when_configured() {
    let h = Harness::start_with(|cfg| cfg.idps[0].tenant = Some("acme".into())).await;
    let idp = &h.idp;
    let jag = |tenant: Option<Value>| {
        let mut c = idp.id_jag_claims("alice", "planner");
        if let Some(t) = tenant {
            c["tenant"] = t;
        }
        idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c)
    };
    let got = jag_bearer(&h, &jag(Some(json!("acme"))), None).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    for (tenant, code) in [
        (None, "missing_claim"),
        (Some(json!("globex")), "tenant_mismatch"),
        (Some(json!(["acme"])), "tenant_mismatch"),
    ] {
        assert_error(
            &jag_bearer(&h, &jag(tenant), None).await,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            code,
        );
    }
    let (status, body) = h.intake(&idp.id_token("alice"), "github:read_file").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A sender-constrained ID-JAG (`cnf.jkt`, draft -04 §9.8.1.2, -06 §4.4.1) is accepted only
/// with a DPoP proof by that key, and the root token is bound to it.
#[tokio::test]
async fn id_jag_bound_to_a_dpop_key_needs_its_proof() {
    use attenuo_token::DpopKey;
    // `[token] dpop` is "optional" by default.
    let h = Harness::start().await;
    let idp = &h.idp;
    let (key, other) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
    let bound = |cnf: Value| {
        let mut c = idp.id_jag_claims("alice", "planner");
        c["cnf"] = cnf;
        idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c)
    };
    let url = h.url("/token");
    let proof = |k: &DpopKey| Some(k.proof("POST", &url, None, OffsetDateTime::now_utc()));
    let jkt = json!({ "jkt": key.thumbprint() });

    // No proof, or a proof by another key: refused.
    assert_error(
        &jag_bearer(&h, &bound(jkt.clone()), None).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_pop_required",
    );
    assert_error(
        &jag_bearer(&h, &bound(jkt.clone()), proof(&other)).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_pop_mismatch",
    );
    // A binding this server cannot check is refused, not ignored: an `x5t#S256` that is not a
    // SHA-256, a key binding next to it, or a member it does not know.
    for cnf in [
        json!({"x5t#S256": "abc"}),
        json!({"jkt": key.thumbprint(), "x5t#S256": "abc"}),
        json!({"jkt": key.thumbprint(), "kid": "k1"}),
    ] {
        assert_error(
            &jag_bearer(&h, &bound(cnf), proof(&key)).await,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "credential_cnf_unsupported",
        );
    }
    // A certificate binding, on a server that does not bind its tokens to certificates (and
    // over plain HTTP, with no certificate at all): refused, never a bearer token.
    let x5t = json!({ "x5t#S256": "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0" });
    assert_error(
        &jag_bearer(&h, &bound(x5t), None).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_cert_required",
    );
    // With the right proof: issued, and bound to the same key.
    let (status, body) = jag_bearer(&h, &bound(jkt.clone()), proof(&key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP", "{body}");
    let verified = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(
            body["access_token"].as_str().unwrap(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    assert_eq!(
        verified
            .claims
            .cnf
            .as_ref()
            .and_then(|c| c.key_thumbprint()),
        Some(key.thumbprint())
    );
    // An unbound ID-JAG still works without a proof.
    let jag = idp.sign(
        &idp.key,
        Some("oauth-id-jag+jwt"),
        &idp.id_jag_claims("alice", "planner"),
    );
    let got = jag_bearer(&h, &jag, None).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// The rest of draft -06 §9.11.1.2 at the Resource Authorization Server: a DPoP proof that is
/// sent is validated as RFC 9449 §4 says whether or not the ID-JAG has a `cnf` (a proof for
/// another URL, or one used before, is refused), an ID-JAG without `cnf` sent with a valid
/// proof gets a root token bound to the proof's key (the MAY), and with `[token] dpop =
/// "required"` an ID-JAG without `cnf` and without a proof is refused (as 401 `dpop_required`,
/// not the draft's `invalid_grant`; see the standards note).
#[tokio::test]
async fn id_jag_dpop_proofs_follow_draft_06_section_9_11() {
    use attenuo_server::config::DpopMode;
    use attenuo_token::DpopKey;
    let h = Harness::start().await;
    let idp = &h.idp;
    let key = DpopKey::generate().unwrap();
    let url = h.url("/token");
    let jag = |cnf: Option<Value>| {
        let mut c = idp.id_jag_claims("alice", "planner");
        if let Some(cnf) = cnf {
            c["cnf"] = cnf;
        }
        idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c)
    };
    let jkt = json!({ "jkt": key.thumbprint() });
    let now = OffsetDateTime::now_utc;

    // `cnf` and a proof by the right key, but for another URL: the proof is checked first.
    let wrong_url = key.proof("POST", "https://elsewhere.test/token", None, now());
    assert_error(
        &jag_bearer(&h, &jag(Some(jkt.clone())), Some(wrong_url)).await,
        StatusCode::UNAUTHORIZED,
        "invalid_dpop_proof",
        "invalid_dpop_proof",
    );

    // No `cnf`, a valid proof: issued, bound to the proof's key.
    let p = key.proof("POST", &url, None, now());
    let (status, body) = jag_bearer(&h, &jag(None), Some(p.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP", "{body}");
    let verified = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(body["access_token"].as_str().unwrap(), now())
        .unwrap();
    assert_eq!(
        verified
            .claims
            .cnf
            .as_ref()
            .and_then(|c| c.key_thumbprint()),
        Some(key.thumbprint())
    );
    // The same proof again (no `cnf`, and with `cnf`): refused as replayed.
    for cnf in [None, Some(jkt.clone())] {
        assert_error(
            &jag_bearer(&h, &jag(cnf), Some(p.clone())).await,
            StatusCode::UNAUTHORIZED,
            "invalid_dpop_proof",
            "invalid_dpop_proof",
        );
    }
    // No `cnf`, a proof for another URL: refused, not ignored.
    let wrong_url = key.proof("POST", "https://elsewhere.test/token", None, now());
    assert_error(
        &jag_bearer(&h, &jag(None), Some(wrong_url)).await,
        StatusCode::UNAUTHORIZED,
        "invalid_dpop_proof",
        "invalid_dpop_proof",
    );

    // Sender-constrained tokens required: no `cnf` and no proof is refused.
    let h = Harness::start_with(|cfg| cfg.token.dpop = DpopMode::Required).await;
    let unbound = {
        let idp = &h.idp;
        idp.sign(
            &idp.key,
            Some("oauth-id-jag+jwt"),
            &idp.id_jag_claims("alice", "planner"),
        )
    };
    assert_error(
        &jag_bearer(&h, &unbound, None).await,
        StatusCode::UNAUTHORIZED,
        "dpop_required",
        "dpop_required",
    );
}

/// With `[token] dpop = "off"` the server checks no proofs, so a bound ID-JAG is refused.
#[tokio::test]
async fn id_jag_bound_to_a_key_is_refused_when_dpop_is_off() {
    use attenuo_server::config::DpopMode;
    use attenuo_token::DpopKey;
    let h = Harness::start_with(|cfg| cfg.token.dpop = DpopMode::Off).await;
    let idp = &h.idp;
    let key = DpopKey::generate().unwrap();
    let mut c = idp.id_jag_claims("alice", "planner");
    c["cnf"] = json!({ "jkt": key.thumbprint() });
    let jag = idp.sign(&idp.key, Some("oauth-id-jag+jwt"), &c);
    let p = key.proof("POST", &h.url("/token"), None, OffsetDateTime::now_utc());
    assert_error(
        &jag_bearer(&h, &jag, Some(p)).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_pop_required",
    );
}

// ---------------------------------------------------------------------------------------------
// The dev mint is off by default.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn dev_root_mint_is_not_mounted_by_default() {
    let h = Harness::start().await;
    let resp = h
        .client
        .post(h.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .json(
            &json!({"subject": "alice", "issuer": h.idp.issuer, "agent": "planner",
                      "capabilities": ["github:*"]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------------------------
// End to end: ID token -> root -> exchange -> proxy.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn id_token_to_root_to_exchange_to_proxy() {
    let h = Harness::start().await;
    // Hop 0 from the IdP, client authenticated with HTTP Basic.
    let (status, root) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &h.idp.id_token("alice")),
                ("subject_token_type", ID_TOKEN),
                ("actor", "planner"),
                ("scope", "github:*"),
            ],
            Some(("planner", PLANNER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{root}");
    let root_token = root["access_token"].as_str().unwrap();

    // Hop 1: planner delegates read_file only to coder.
    let (status, child) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", root_token),
                ("subject_token_type", JWT),
                ("actor", "coder"),
                ("scope", "github:read_file"),
            ],
            Some(("coder", CODER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{child}");
    let child_token = child["access_token"].as_str().unwrap();
    let chain = h.verify(child_token);
    assert_eq!(chain.originating_user.subject, "alice");
    assert_eq!(chain.originating_user.issuer, h.idp.issuer);
    assert_eq!(chain.hops.len(), 2);

    // Through the proxy: read_file is allowed, create_issue was never delegated to coder.
    let ok = h.mcp_call(child_token, "read_file").await;
    assert!(ok.get("result").is_some(), "{ok}");
    let denied = h.mcp_call(child_token, "create_issue").await;
    assert_eq!(denied["error"]["code"], json!(CODE_DENIED), "{denied}");
    assert_eq!(denied["error"]["data"]["reason"], "capability_denied");
    // The root holder itself may create issues.
    let ok = h.mcp_call(root_token, "create_issue").await;
    assert!(ok.get("result").is_some(), "{ok}");
}

/// An ID token mints one root token, and that token does not outlive it.
#[tokio::test]
async fn id_tokens_are_used_once_and_cap_the_root_ttl() {
    let h = Harness::start().await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = h.idp.id_token_claims("alice");
    claims["exp"] = json!(now + 120);
    let token = h.idp.sign(&h.idp.key, Some("JWT"), &claims);

    // A long TTL is asked for; the root token ends when the ID token does.
    let (status, body) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &token),
                ("subject_token_type", ID_TOKEN),
                ("client_id", "planner"),
                ("client_secret", PLANNER_SECRET),
                ("scope", "github:read_file"),
                ("requested_ttl_seconds", "86400"),
            ],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["expires_in"].as_i64().unwrap() <= 120, "{body}");
    let chain = h.verify(body["access_token"].as_str().unwrap());
    assert!(chain.hops[0].expires_at.unix_timestamp() <= now + 120);

    // The same ID token again (no `jti`, so keyed by its hash): refused.
    let again = h.intake(&token, "github:read_file").await;
    assert_error(&again, StatusCode::BAD_REQUEST, "invalid_grant", "replayed");
    // A token with a `jti` is keyed by (iss, jti).
    let mut claims = h.idp.id_token_claims("alice");
    claims["jti"] = json!("id-token-1");
    let with_jti = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    assert_eq!(
        h.intake(&with_jti, "github:read_file").await.0,
        StatusCode::OK
    );
    // A token re-signed with the same (iss, jti) is the same credential.
    claims["exp"] = json!(now + 200);
    let same_jti = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    assert_error(
        &h.intake(&same_jti, "github:read_file").await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "replayed",
    );

    // Inside the clock skew after `exp` the token still verifies, but there is no lifetime
    // left to give a root token.
    let mut claims = h.idp.id_token_claims("alice");
    claims["exp"] = json!(now - 5);
    let expiring = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    assert_error(
        &h.intake(&expiring, "github:read_file").await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_expired",
    );
}

/// Ten hours: an ID token or ID-JAG this long-lived must not give a root token as long.
const LONG: i64 = 36_000;

/// The three ways to mint a root token here, each asking for `ttl` seconds (none when
/// `None`) from a credential that lives [`LONG`]: an ID token and an ID-JAG at `POST /token`,
/// and `POST /admin/root-token`. Each answer's `expires_in`, checked against the lifetime the
/// token itself carries.
async fn root_lifetimes(h: &Harness, ttl: Option<u64>) -> [(&'static str, i64); 3] {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let ttl_text = ttl.map(|t| t.to_string());
    let lifetime = |body: &Value| -> i64 {
        let chain = h.verify(body["access_token"].as_str().unwrap());
        let hop = &chain.hops[0];
        let carried = (hop.expires_at - hop.issued_at).whole_seconds();
        let said = body["expires_in"].as_i64().unwrap();
        assert_eq!(
            said, carried,
            "expires_in tells the lifetime the token carries: {body}"
        );
        said
    };

    let mut claims = h.idp.id_token_claims("alice");
    claims["exp"] = json!(now + LONG);
    // Each call presents a new credential: one used before is refused as a replay.
    claims["jti"] = json!(uuid::Uuid::new_v4().to_string());
    let id_token = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    let mut form = vec![
        ("grant_type", EXCHANGE),
        ("subject_token", id_token.as_str()),
        ("subject_token_type", ID_TOKEN),
        ("actor", "planner"),
        ("scope", "github:read_file"),
    ];
    if let Some(t) = &ttl_text {
        form.push(("requested_ttl_seconds", t));
    }
    let (status, body) = h.post_form(&form, Some(("planner", PLANNER_SECRET))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let from_id_token = lifetime(&body);

    let mut claims = h.idp.id_jag_claims("alice", "planner");
    claims["exp"] = json!(now + LONG);
    let jag = h.idp.sign(&h.idp.key, Some("oauth-id-jag+jwt"), &claims);
    let mut form = vec![
        ("grant_type", EXCHANGE),
        ("subject_token", jag.as_str()),
        ("subject_token_type", ID_JAG),
        ("scope", "github:read_file"),
    ];
    if let Some(t) = &ttl_text {
        form.push(("requested_ttl_seconds", t));
    }
    let (status, body) = h.post_form(&form, Some(("planner", PLANNER_SECRET))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let from_id_jag = lifetime(&body);

    let mut req = json!({"subject": "alice", "issuer": h.idp.issuer, "agent": "planner",
                         "capabilities": ["github:read_file"]});
    if let Some(t) = ttl {
        req["ttl_seconds"] = json!(t);
    }
    let resp = h
        .client
        .post(h.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let from_dev_mint = lifetime(&body);

    [
        ("id_token", from_id_token),
        ("id_jag", from_id_jag),
        ("admin_root_token", from_dev_mint),
    ]
}

/// `[issuer] max_ttl_seconds` caps every hop-0 mint: a request above it gets the cap (cut down,
/// not refused), one at it or below gets what it asked for, and no request gets the default.
#[tokio::test]
async fn max_ttl_caps_every_root_mint() {
    let h = Harness::start_with(|cfg| {
        cfg.issuer.default_ttl_seconds = 600;
        cfg.issuer.max_ttl_seconds = Some(1200);
        cfg.dev.allow_root_mint = true;
    })
    .await;
    for (ttl, want) in [
        (Some(u64::try_from(LONG).unwrap()), 1200),
        (Some(u64::MAX), 1200),
        (Some(1201), 1200),
        (Some(1200), 1200),
        (Some(300), 300),
        (None, 600),
    ] {
        for (path, got) in root_lifetimes(&h, ttl).await {
            assert_eq!(got, want, "{path}, asked for {ttl:?}");
        }
    }
}

/// Without `max_ttl_seconds` the cap is `default_ttl_seconds`: a 10 hour credential and a
/// request for 10 hours give a root token of the default lifetime.
#[tokio::test]
async fn without_max_ttl_the_default_is_the_cap() {
    let h = Harness::start_with(|cfg| {
        cfg.issuer.default_ttl_seconds = 600;
        cfg.dev.allow_root_mint = true;
    })
    .await;
    for (ttl, want) in [
        (Some(u64::try_from(LONG).unwrap()), 600),
        (Some(601), 600),
        (Some(599), 599),
        (None, 600),
    ] {
        for (path, got) in root_lifetimes(&h, ttl).await {
            assert_eq!(got, want, "{path}, asked for {ttl:?}");
        }
    }
}

/// An exchange never outlives its parent, whatever it asks for: the cap of the root token
/// holds for the whole chain.
#[tokio::test]
async fn an_exchange_never_outlives_its_capped_parent() {
    let h = Harness::start_with(|cfg| {
        cfg.issuer.default_ttl_seconds = 600;
        cfg.issuer.max_ttl_seconds = Some(1200);
    })
    .await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = h.idp.id_token_claims("alice");
    claims["exp"] = json!(now + LONG);
    let id_token = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    let (status, root) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &id_token),
                ("subject_token_type", ID_TOKEN),
                ("actor", "planner"),
                ("scope", "github:*"),
                ("requested_ttl_seconds", "36000"),
            ],
            Some(("planner", PLANNER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{root}");
    let root_token = root["access_token"].as_str().unwrap();
    let root_exp = h.verify(root_token).hops[0].expires_at;
    let (status, child) = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", root_token),
                ("subject_token_type", JWT),
                ("actor", "coder"),
                ("scope", "github:read_file"),
                ("requested_ttl_seconds", "36000"),
            ],
            Some(("coder", CODER_SECRET)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{child}");
    let chain = h.verify(child["access_token"].as_str().unwrap());
    assert_eq!(chain.hops[1].expires_at, root_exp);
    assert!(child["expires_in"].as_i64().unwrap() <= 1200, "{child}");
}

// ---------------------------------------------------------------------------------------------
// `[idps.id_jag_ceiling]`: the ID-JAG's own claims as a ceiling under `[[root_grants]]`.
// ---------------------------------------------------------------------------------------------

const GITHUB_RESOURCE: &str = "https://mcp.test/github";
const SLACK_RESOURCE: &str = "https://mcp.test/slack";
const JIRA_RESOURCE: &str = "https://mcp.test/jira";

/// A harness whose root grant gives `github:*` and `slack:*`, with a ceiling on the IdP when
/// `ceiling` is set: three resources (jira is mapped but not granted) and two scopes.
async fn ceiling_harness(ceiling: bool) -> Harness {
    Harness::start_with(|cfg| {
        cfg.root_grants[0].capabilities = vec![
            CapSpec::Short("github:*".into()),
            CapSpec::Short("slack:*".into()),
        ];
        if ceiling {
            cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
                resources: BTreeMap::from([
                    (GITHUB_RESOURCE.to_string(), vec!["github".to_string()]),
                    (SLACK_RESOURCE.to_string(), vec!["slack".to_string()]),
                    (JIRA_RESOURCE.to_string(), vec!["jira".to_string()]),
                ]),
                scopes: BTreeMap::from([
                    (
                        "files.read".to_string(),
                        vec![CapSpec::Short("github:read_file".into())],
                    ),
                    ("everything".to_string(), vec![CapSpec::Short("*:*".into())]),
                ]),
            });
        }
    })
    .await
}

/// An ID-JAG for alice and planner, with `extra` claims set.
fn jag_with(h: &Harness, extra: Value) -> String {
    let mut c = h.idp.id_jag_claims("alice", "planner");
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    h.idp.sign(&h.idp.key, Some("oauth-id-jag+jwt"), &c)
}

/// Present `jag` as planner (jwt-bearer), asking with `ask` (`scope` or
/// `authorization_details`).
async fn present(h: &Harness, jag: &str, ask: (&str, &str)) -> (StatusCode, Value) {
    h.post_form(
        &[
            ("grant_type", JWT_BEARER),
            ("assertion", jag),
            ("client_id", "planner"),
            ("client_secret", PLANNER_SECRET),
            ask,
        ],
        None,
    )
    .await
}

/// The audit record of the root token with this lease.
async fn root_record(h: &Harness, lease: &str) -> Value {
    let audit: Value = h
        .client
        .get(h.url("/admin/audit?from=1&limit=1000"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["record"].clone())
        .find(|r| r["tool"] == "token.root" && r["leases"][0] == lease)
        .unwrap_or_else(|| panic!("no token.root record for {lease}: {audit}"))
}

/// The arguments digest an intake record of `token` has, with `extra` members added to the
/// arguments the server has always recorded.
fn intake_digest(h: &Harness, token: &str, extra: Value) -> String {
    let chain = h.verify(token);
    let mut args = json!({
        "agent": "planner",
        "requested": chain.hops[0].capabilities,
        "credential": "id-jag",
        "idp": h.idp.issuer,
        "agent_auth": "client_secret",
        "dpop_bound": false,
    });
    for (k, v) in extra.as_object().unwrap() {
        args[k] = v.clone();
    }
    attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest()
}

fn caps(token_caps: &attenuo_core::CapabilitySet) -> Vec<String> {
    token_caps.iter().map(|c| c.display()).collect()
}

/// Without `[idps.id_jag_ceiling]` the claims are ignored: an ID-JAG whose claims name nothing
/// mappable still gets what the root grant and the request allow, and the audit record's
/// arguments are exactly the ones recorded before the option existed.
#[tokio::test]
async fn id_jag_claims_are_ignored_without_a_ceiling() {
    let h = ceiling_harness(false).await;
    let jag = jag_with(
        &h,
        json!({
            "resource": "https://unmapped.example",
            "scope": "nothing",
            "authorization_details": [{"type": "payment_initiation"}],
        }),
    );
    let got = present(&h, &jag, ("scope", "github:read_file slack:post_message")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        ["github:read_file", "slack:post_message"]
    );
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(rec["arguments_digest"], intake_digest(&h, token, json!({})));
    // And the record has no `id_jag_ceiling` member (SR-126): it is as it was before.
    assert!(rec.get("id_jag_ceiling").is_none(), "{rec}");
    // A request wider than the grant keeps its old code.
    let jag = jag_with(&h, json!({}));
    assert_error(
        &present(&h, &jag, ("scope", "jira:create_issue")).await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_grant",
    );
}

/// How many `root_token` records the audit log holds.
async fn root_records(h: &Harness) -> usize {
    let audit: Value = h
        .client
        .get(h.url("/admin/audit?kind=root_token&limit=1000"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    audit["entries"].as_array().unwrap().len()
}

/// The SHA-256 (hex) of the RFC 8785 JSON of `value`, computed here rather than by the
/// server's helper, so the record's `claims_digest` is checked independently.
fn jcs_sha256(value: &Value) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(
        attenuo_core::jcs::to_vec(value).unwrap(),
    ))
}

/// SR-126: under `[idps.id_jag_ceiling]` the root token record names the claims that narrowed
/// the grant in a readable `id_jag_ceiling` member, with the digest of their full values (not
/// the log line's cut ones). Not on an ID token's record, and a refused intake writes no
/// record. The arguments digest keeps its `id_jag_ceiling` member as before.
#[tokio::test]
async fn the_root_token_record_shows_the_id_jag_ceiling_sr126() {
    let h = ceiling_harness(true).await;
    // A `resource` value longer than the 512 bytes the log line keeps.
    let long = format!("https://unmapped.example/{}", "x".repeat(600));
    let claims = json!({
        "resource": [GITHUB_RESOURCE, SLACK_RESOURCE, long],
        "scope": "files.read",
        "authorization_details": [{
            "type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}],
        }],
    });
    let got = present(
        &h,
        &jag_with(&h, claims.clone()),
        ("scope", "github:read_file"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(rec["kind"], "root_token");
    assert_eq!(
        rec["id_jag_ceiling"],
        json!({
            "claims": ["resource", "scope", "authorization_details"],
            "claims_digest": jcs_sha256(&claims),
        }),
        "{rec}"
    );
    assert_eq!(
        rec["arguments_digest"],
        intake_digest(
            &h,
            token,
            json!({"id_jag_ceiling": ["resource", "scope", "authorization_details"]})
        )
    );

    // One claim: only it is named, and only its value is in the digest.
    let one = json!({"scope": "files.read"});
    let got = present(
        &h,
        &jag_with(&h, one.clone()),
        ("scope", "github:read_file"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(
        rec["id_jag_ceiling"],
        json!({"claims": ["scope"], "claims_digest": jcs_sha256(&one)}),
        "{rec}"
    );

    // None of the claims: the ceiling ran and kept the grant; the member says so with an empty
    // list and the digest of `{}`. A `null` claim is absent, as the ceiling reads it.
    let got = present(
        &h,
        &jag_with(&h, json!({"scope": null})),
        ("scope", "slack:post_message"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(
        rec["id_jag_ceiling"],
        json!({"claims": [], "claims_digest": jcs_sha256(&json!({}))}),
        "{rec}"
    );

    // An ID token under the same entry: no member.
    let got = h
        .intake(&h.idp.id_token("alice"), "slack:post_message")
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert!(rec.get("id_jag_ceiling").is_none(), "{rec}");

    // Refusals at the ceiling write no record.
    let before = root_records(&h).await;
    assert_error(
        &present(
            &h,
            &jag_with(&h, json!({"scope": "files.read"})),
            ("scope", "github:create_issue"),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_id_jag",
    );
    assert_error(
        &present(
            &h,
            &jag_with(&h, json!({"scope": "nothing"})),
            ("scope", "github:read_file"),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "id_jag_ceiling_empty",
    );
    assert_eq!(
        root_records(&h).await,
        before,
        "a refused intake wrote a record"
    );
}

/// With the ceiling, each of `resource`, `scope` and `authorization_details` narrows the root
/// grant; the audit record names the claims used.
#[tokio::test]
async fn id_jag_ceiling_narrows_by_each_claim() {
    let h = ceiling_harness(true).await;
    let exceeds = |got: &(StatusCode, Value)| {
        assert_error(
            got,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope_exceeds_id_jag",
        )
    };

    // resource: github only, so slack is out.
    let res = json!({"resource": GITHUB_RESOURCE});
    exceeds(
        &present(
            &h,
            &jag_with(&h, res.clone()),
            ("scope", "slack:post_message"),
        )
        .await,
    );
    let got = present(
        &h,
        &jag_with(&h, res.clone()),
        ("scope", "github:create_issue"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(
        rec["arguments_digest"],
        intake_digest(&h, token, json!({"id_jag_ceiling": ["resource"]}))
    );

    // scope: read_file only.
    let scope = json!({"scope": "files.read"});
    exceeds(
        &present(
            &h,
            &jag_with(&h, scope.clone()),
            ("scope", "github:create_issue"),
        )
        .await,
    );
    let got = present(
        &h,
        &jag_with(&h, scope.clone()),
        ("scope", "github:read_file"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    // authorization_details: read_file under a repository prefix; the constraint carries over,
    // so asking without it is too much.
    let details = json!({"authorization_details": [{
        "type": "attenuo_capabilities",
        "capabilities": [{"server": "github", "tool": "read_file",
                          "constraints": {"repo": {"op": "prefix", "value": "acme/"}}}],
    }]});
    exceeds(
        &present(
            &h,
            &jag_with(&h, details.clone()),
            ("scope", "github:read_file"),
        )
        .await,
    );
    let ask = json!([{"type": "attenuo_capabilities", "capabilities": [
        {"server": "github", "tool": "read_file",
         "constraints": {"repo": {"op": "prefix", "value": "acme/api"}}}]}])
    .to_string();
    let got = present(
        &h,
        &jag_with(&h, details.clone()),
        ("authorization_details", &ask),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    // All three together: their intersection.
    let all = json!({"resource": [GITHUB_RESOURCE, SLACK_RESOURCE], "scope": "files.read",
                     "authorization_details": details["authorization_details"]});
    exceeds(
        &present(
            &h,
            &jag_with(&h, all.clone()),
            ("scope", "slack:post_message"),
        )
        .await,
    );
    let got = present(&h, &jag_with(&h, all), ("authorization_details", &ask)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(
        rec["arguments_digest"],
        intake_digest(
            &h,
            token,
            json!({"id_jag_ceiling": ["resource", "scope", "authorization_details"]})
        )
    );

    // None of the claims: the root grant as it is, and the record says the ceiling ran.
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("scope", "slack:post_message"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let rec = root_record(&h, got.1["lease"].as_str().unwrap()).await;
    assert_eq!(
        rec["arguments_digest"],
        intake_digest(&h, token, json!({"id_jag_ceiling": []}))
    );

    // ID tokens are not affected by the ceiling.
    let got = h
        .intake(&h.idp.id_token("alice"), "slack:post_message")
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// A claim naming more than the root grant gives adds nothing; an unmapped resource or scope
/// and an unknown `authorization_details` type name nothing; when nothing is left the request
/// is refused with `id_jag_ceiling_empty`.
#[tokio::test]
async fn id_jag_ceiling_never_widens_and_fails_closed() {
    let h = ceiling_harness(true).await;

    // `everything` maps to `*:*` and jira is a mapped resource, but the grant has neither.
    for wide in [
        json!({"scope": "everything"}),
        json!({"resource": [GITHUB_RESOURCE, JIRA_RESOURCE]}),
    ] {
        assert_error(
            &present(
                &h,
                &jag_with(&h, wide.clone()),
                ("scope", "jira:create_issue"),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope_exceeds_grant",
        );
        let got = present(&h, &jag_with(&h, wide), ("scope", "github:read_file")).await;
        assert_eq!(got.0, StatusCode::OK, "{}", got.1);
        let token = got.1["access_token"].as_str().unwrap();
        assert_eq!(
            caps(&h.verify(token).hops[0].capabilities),
            ["github:read_file"]
        );
    }
    // Only jira, which the grant does not give: nothing is left.
    let empty = |got: &(StatusCode, Value)| {
        assert_error(
            got,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "id_jag_ceiling_empty",
        )
    };
    empty(
        &present(
            &h,
            &jag_with(&h, json!({"resource": JIRA_RESOURCE})),
            ("scope", "github:read_file"),
        )
        .await,
    );

    // Unmapped, unknown or malformed: names nothing.
    for claims in [
        json!({"resource": "https://unmapped.example"}),
        json!({"resource": format!("{GITHUB_RESOURCE}/")}),
        json!({"scope": "admin"}),
        json!({"scope": ["files.read"]}),
        json!({"authorization_details": [{"type": "payment_initiation", "capabilities": [
            {"server": "github", "tool": "*"}]}]}),
        json!({"authorization_details": [{"type": "attenuo_capabilities", "capabilities": [
            {"server": "github", "tool": "*", "constraint": {}}]}]}),
        // A mapped resource with an unmapped scope: each claim present must allow it.
        json!({"resource": GITHUB_RESOURCE, "scope": "admin"}),
    ] {
        empty(&present(&h, &jag_with(&h, claims), ("scope", "github:read_file")).await);
    }
    // An unmapped token next to a mapped one: the mapped one counts.
    let got = present(
        &h,
        &jag_with(&h, json!({"scope": "admin files.read"})),
        ("scope", "github:read_file"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    // A refusal does not use the ID-JAG up (as with `scope_exceeds_grant`).
    let jag = jag_with(&h, json!({"scope": "files.read"}));
    assert_error(
        &present(&h, &jag, ("scope", "github:create_issue")).await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_id_jag",
    );
    assert_eq!(
        present(&h, &jag, ("scope", "github:read_file")).await.0,
        StatusCode::OK
    );
}

/// The ceiling bounds the whole chain: an exchange from the root token cannot ask for what the
/// root grant gives but the ID-JAG did not, and the proxy does not allow it either.
#[tokio::test]
async fn a_later_exchange_cannot_exceed_the_id_jag_ceiling() {
    let h = ceiling_harness(true).await;
    let jag = jag_with(&h, json!({"scope": "files.read"}));
    let got = present(&h, &jag, ("scope", "github:read_file")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let root = got.1["access_token"].as_str().unwrap().to_owned();

    for ask in ["github:create_issue", "github:*", "slack:post_message"] {
        let (status, body) = h
            .post_form(
                &[
                    ("grant_type", EXCHANGE),
                    ("subject_token", &root),
                    ("subject_token_type", JWT),
                    ("actor", "coder"),
                    ("scope", ask),
                ],
                Some(("coder", CODER_SECRET)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ask}: {body}");
        assert_eq!(body["code"], "scope_exceeds_parent", "{ask}: {body}");
    }
    let ok = h.mcp_call(&root, "read_file").await;
    assert!(ok.get("result").is_some(), "{ok}");
    let denied = h.mcp_call(&root, "create_issue").await;
    assert_eq!(
        denied["error"]["data"]["reason"], "capability_denied",
        "{denied}"
    );
}

/// SR-124: `scope_exceeds_id_jag` names the capability as the caller asked for it, not with
/// the root grant's limits copied in, so a refusal does not tell the caller the grant's figures
/// for a capability its ID-JAG does not allow.
#[tokio::test]
async fn scope_exceeds_id_jag_does_not_show_the_grant_limits_sr124() {
    let h = Harness::start_with(|cfg| {
        let mut github: attenuo_core::Capability = attenuo_core::Capability::new("github", "*");
        github.limits = attenuo_core::Limits::default().with_calls(7);
        cfg.root_grants[0].capabilities = vec![CapSpec::Full(github)];
        cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
            resources: BTreeMap::new(),
            scopes: BTreeMap::from([(
                "files.read".to_string(),
                vec![CapSpec::Short("github:read_file".into())],
            )]),
        });
    })
    .await;
    let got = present(
        &h,
        &jag_with(&h, json!({"scope": "files.read"})),
        ("scope", "github:create_issue"),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_id_jag",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(detail.contains("github:create_issue"), "{detail}");
    assert!(!detail.contains("limits"), "{detail}");
    // Asking for both tools splits the grant's one `calls: 7` into two capabilities, which
    // hop 0 refuses before the ceiling is read (SR-121), without the figure either.
    let got = present(
        &h,
        &jag_with(&h, json!({"scope": "files.read"})),
        ("scope", "github:read_file github:create_issue"),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(
        !detail.contains("limits=") && !detail.contains('7'),
        "{detail}"
    );
    // Within both, the root token carries the grant's limit, as before.
    let got = present(
        &h,
        &jag_with(&h, json!({"scope": "files.read"})),
        ("scope", "github:read_file"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [r#"github:read_file limits={"calls":7}"#]
    );
}

/// Three `banking:send_money` capabilities, one per recipient, as an `authorization_details`
/// request value.
fn three_payees() -> String {
    let pay = |who: &str| {
        json!({"server": "banking", "tool": "send_money",
               "constraints": {"to": {"op": "equals", "value": who}}})
    };
    json!([{"type": "attenuo_capabilities",
            "capabilities": [pay("alice"), pay("bob"), pay("carol")]}])
    .to_string()
}

/// SR-121, the budget in an ID-JAG claim: under an unlimited root grant `banking:*`, the
/// ID-JAG's `authorization_details` names `banking:send_money` with `sum` 100. A request split
/// into three capabilities, one per recipient, would get the 100 three times; it is refused
/// with `limit_split_at_root`, naming the capabilities as requested. One capability with
/// `one_of` gets the claim's figure once. Without the ceiling the claim is ignored and the
/// split is allowed under the unlimited grant, as before.
#[tokio::test]
async fn an_id_jag_budget_is_not_split_across_capabilities_sr121() {
    let tweak = |ceiling: bool| {
        move |cfg: &mut Config| {
            cfg.root_grants[0].capabilities = vec![CapSpec::Short("banking:*".into())];
            if ceiling {
                cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
                    resources: BTreeMap::new(),
                    scopes: BTreeMap::new(),
                });
            }
        }
    };
    let budget = json!({"authorization_details": [{"type": "attenuo_capabilities",
        "capabilities": [{"server": "banking", "tool": "send_money",
                          "limits": {"sum": {"arg": "amount", "max": 100}}}]}]});
    let h = Harness::start_with(tweak(true)).await;
    let got = present(
        &h,
        &jag_with(&h, budget.clone()),
        ("authorization_details", &three_payees()),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(detail.contains("ID-JAG"), "{detail}");
    assert!(
        detail.contains("alice") && detail.contains("bob"),
        "{detail}"
    );
    assert!(
        !detail.contains("100") && !detail.contains("limits="),
        "{detail}"
    );

    let one = json!([{"type": "attenuo_capabilities", "capabilities": [
        {"server": "banking", "tool": "send_money", "constraints":
            {"to": {"op": "one_of", "value": ["alice", "bob", "carol"]}}}]}])
    .to_string();
    let got = present(
        &h,
        &jag_with(&h, budget.clone()),
        ("authorization_details", &one),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let caps = caps(&h.verify(token).hops[0].capabilities);
    assert_eq!(caps.len(), 1);
    assert!(
        caps[0].contains(r#""sum":{"arg":"amount","max":100}"#),
        "{caps:?}"
    );

    // The ceiling off: the claim is not read, the grant is unlimited, the split is allowed.
    let h = Harness::start_with(tweak(false)).await;
    let got = present(
        &h,
        &jag_with(&h, budget),
        ("authorization_details", &three_payees()),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(
        h.verify(got.1["access_token"].as_str().unwrap()).hops[0]
            .capabilities
            .len(),
        3
    );
}

/// SR-121, the budget in `[[root_grants]]`: the same split is refused at intake, for an
/// ID-JAG and for an ID token, before any ceiling is read.
#[tokio::test]
async fn a_root_grant_budget_is_not_split_at_intake_sr121() {
    let h = Harness::start_with(|cfg| {
        let mut banking = attenuo_core::Capability::new("banking", "*");
        banking.limits = attenuo_core::Limits::default().with_sum("amount", 100);
        cfg.root_grants[0].capabilities = vec![CapSpec::Full(banking)];
    })
    .await;
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("authorization_details", &three_payees()),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(detail.contains("[[root_grants]]"), "{detail}");
    assert!(!detail.contains("100"), "{detail}");

    let id_token = h
        .idp
        .sign(&h.idp.key, Some("JWT"), &h.idp.id_token_claims("alice"));
    let got = h
        .post_form(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &id_token),
                ("subject_token_type", ID_TOKEN),
                ("client_id", "planner"),
                ("client_secret", PLANNER_SECRET),
                ("authorization_details", &three_payees()),
            ],
            None,
        )
        .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    // One payee is one capability, and fine.
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("scope", "banking:send_money"),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// `banking:send_money` with `to` pinned to `who`, and `sum` of `amount` up to `max` when
/// given, as JSON for a claim or a request.
fn payee(who: &str, max: Option<u64>) -> Value {
    let mut cap = json!({"server": "banking", "tool": "send_money",
                         "constraints": {"to": {"op": "equals", "value": who}}});
    if let Some(max) = max {
        cap["limits"] = json!({"sum": {"arg": "amount", "max": max}});
    }
    cap
}

/// An `authorization_details` value (claim or request) of these capabilities.
fn details(caps: &[Value]) -> Value {
    json!([{"type": "attenuo_capabilities", "capabilities": caps}])
}

/// A harness whose root grant is the unlimited `banking:*` and whose ceiling maps the scope
/// token `payments` to `banking:send_money`, with `sum` 100 when `limited`.
async fn payments_harness(limited: bool) -> Harness {
    Harness::start_with(move |cfg| {
        cfg.root_grants[0].capabilities = vec![CapSpec::Short("banking:*".into())];
        let mut pay = attenuo_core::Capability::new("banking", "send_money");
        if limited {
            pay.limits = attenuo_core::Limits::default().with_sum("amount", 100);
        }
        cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
            resources: BTreeMap::new(),
            scopes: BTreeMap::from([("payments".to_string(), vec![CapSpec::Full(pay)])]),
        });
    })
    .await
}

/// SR-127: the budget is in `scopes` (`payments` gives `banking:send_money` a `sum` of 100),
/// and the ID-JAG's `authorization_details` names `alice` and `bob` under it. The ceiling's
/// last step holds one capability per recipient, each with the 100 copied in, so a request for
/// both passed the split check against the final ceiling and got the 100 twice. The split is
/// judged against every step of the ceiling, so it is refused as without the claim.
#[tokio::test]
async fn a_scopes_budget_is_not_split_by_authorization_details_sr127() {
    let h = payments_harness(true).await;
    let both = details(&[payee("alice", None), payee("bob", None)]);
    let jag = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": both.clone()}),
    );
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    // Named as requested, never with the ceiling's limits (SR-121, SR-124).
    let detail = got.1["detail"].as_str().unwrap();
    assert!(detail.contains("ID-JAG"), "{detail}");
    assert!(
        detail.contains("alice") && detail.contains("bob"),
        "{detail}"
    );
    assert!(
        !detail.contains("100") && !detail.contains("limits=") && !detail.contains("sum"),
        "{detail}"
    );

    // The scope alone: refused as before, against the final ceiling.
    let scope_only = jag_with(&h, json!({"scope": "payments"}));
    let got = present(
        &h,
        &scope_only,
        ("authorization_details", &both.to_string()),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );

    // One recipient of the two the claim names: one capability, the scope's 100 once.
    let got = present(
        &h,
        &jag,
        (
            "authorization_details",
            &details(&[payee("alice", None)]).to_string(),
        ),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [
            r#"banking:send_money{to={"op":"equals","value":"alice"}} limits={"sum":{"arg":"amount","max":100}}"#
        ]
    );

    // Both recipients in one capability (`one_of`), which the claim names: one `sum` of 100.
    let either = details(&[json!({"server": "banking", "tool": "send_money",
        "constraints": {"to": {"op": "one_of", "value": ["alice", "bob"]}}})]);
    let jag_either = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": either.clone()}),
    );
    let got = present(
        &h,
        &jag_either,
        ("authorization_details", &either.to_string()),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    let issued = caps(&h.verify(token).hops[0].capabilities);
    assert_eq!(issued.len(), 1, "{issued:?}");
    assert!(
        issued[0].contains(r#""sum":{"arg":"amount","max":100}"#),
        "{issued:?}"
    );

    // Lower figures of the claim's own under the scope's 100 (50 to alice, 50 to bob): sound,
    // answered 200 before, and refused now, as SR-121 refuses a split into halves.
    let halves = details(&[payee("alice", Some(50)), payee("bob", Some(50))]);
    let jag_halves = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": halves.clone()}),
    );
    let got = present(
        &h,
        &jag_halves,
        ("authorization_details", &both.to_string()),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(
        !detail.contains("100") && !detail.contains("50"),
        "{detail}"
    );
}

/// SR-127, what does not change. The limits in `authorization_details` itself, under a scope
/// without limits: each named capability has its own budget, as the last step of the ceiling,
/// and the request for both is answered as before. A ceiling with no limits at all: the split
/// is allowed as before.
#[tokio::test]
async fn a_budget_in_authorization_details_is_kept_sr127() {
    let h = payments_harness(false).await;
    let both = details(&[payee("alice", None), payee("bob", None)]);
    let halves = details(&[payee("alice", Some(50)), payee("bob", Some(50))]);
    let jag = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": halves}),
    );
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [
            r#"banking:send_money{to={"op":"equals","value":"alice"}} limits={"sum":{"arg":"amount","max":50}}"#,
            r#"banking:send_money{to={"op":"equals","value":"bob"}} limits={"sum":{"arg":"amount","max":50}}"#,
        ]
    );
    // One limit in the claim, two capabilities under it: refused, as since SR-121.
    let one = details(&[json!({"server": "banking", "tool": "send_money",
        "limits": {"sum": {"arg": "amount", "max": 100}}})]);
    let jag_one = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": one}),
    );
    let got = present(&h, &jag_one, ("authorization_details", &both.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );

    // No limits anywhere: the two recipients are two unlimited capabilities, as before.
    let jag = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": both.clone()}),
    );
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [
            r#"banking:send_money{to={"op":"equals","value":"alice"}}"#,
            r#"banking:send_money{to={"op":"equals","value":"bob"}}"#,
        ]
    );
}

/// A harness whose root grant is the unlimited `banking:*` and whose ceiling maps the scope
/// token `payments` to these capabilities.
async fn scopes_harness(payments: Vec<attenuo_core::Capability>) -> Harness {
    Harness::start_with(move |cfg| {
        cfg.root_grants[0].capabilities = vec![CapSpec::Short("banking:*".into())];
        cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
            resources: BTreeMap::new(),
            scopes: BTreeMap::from([(
                "payments".to_string(),
                payments.into_iter().map(CapSpec::Full).collect(),
            )]),
        });
    })
    .await
}

/// SR-131: a limited `scopes` capability over two limited capabilities of the root grant. The
/// ceiling keeps the grant's two (each within the scope's figure) with their own limits, so
/// the scope's figure was in no set hop 0 checked: alice and bob got 50 each, 100 against the
/// scope's 60. What the claim named is now checked too.
#[tokio::test]
async fn a_scopes_limit_over_several_grant_capabilities_is_one_budget_sr131() {
    let to = |who: &str, max: u64| {
        attenuo_core::Capability::new("banking", "send_money")
            .with_constraint("to", attenuo_core::ArgConstraint::Equals(json!(who)))
            .with_limits(attenuo_core::Limits::default().with_sum("amount", max))
    };
    let h = Harness::start_with(move |cfg| {
        cfg.root_grants[0].capabilities =
            vec![CapSpec::Full(to("alice", 50)), CapSpec::Full(to("bob", 50))];
        cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
            resources: BTreeMap::new(),
            scopes: BTreeMap::from([(
                "payments".to_string(),
                vec![CapSpec::Full(
                    attenuo_core::Capability::new("banking", "send_money")
                        .with_limits(attenuo_core::Limits::default().with_sum("amount", 60)),
                )],
            )]),
        });
    })
    .await;
    let jag = jag_with(&h, json!({"scope": "payments"}));
    let both = details(&[payee("alice", None), payee("bob", None)]);
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(
        detail.contains("alice") && detail.contains("bob"),
        "named as requested: {detail}"
    );
    assert!(
        !detail.contains("50") && !detail.contains("60") && !detail.contains("sum"),
        "{detail}"
    );
    // One of them alone: the grant's figure, which is within the scope's.
    let alice = details(&[payee("alice", None)]);
    let got = present(&h, &jag, ("authorization_details", &alice.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [
            r#"banking:send_money{to={"op":"equals","value":"alice"}} limits={"sum":{"arg":"amount","max":50}}"#
        ]
    );
    // Without the scope claim the grant alone decides, as before.
    let jag = jag_with(&h, json!({}));
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// SR-128 under the ceiling: a `scopes` entry with `banking:*` (`calls` 10) and
/// `banking:send_money` (`calls` 1). A request for `send_money` is under both, so it carries
/// `calls` 1, whether the ID-JAG has the scope alone (the final ceiling holds both) or also
/// `authorization_details` naming `send_money` (the final ceiling holds `send_money` with the
/// 10 that `meet` copied from `banking:*`; the scope step, kept for the split check since
/// SR-127, lowers it). `send_money` and `get_balance` are both under `banking:*`: a split.
#[tokio::test]
async fn overlapping_scopes_limits_are_combined_at_intake_sr128() {
    let limited = |tool: &str, calls: u64| {
        attenuo_core::Capability::new("banking", tool)
            .with_limits(attenuo_core::Limits::default().with_calls(calls))
    };
    let h = scopes_harness(vec![limited("*", 10), limited("send_money", 1)]).await;
    let send = details(&[json!({"server": "banking", "tool": "send_money"})]);
    for claims in [
        json!({"scope": "payments"}),
        json!({"scope": "payments", "authorization_details": send.clone()}),
    ] {
        let jag = jag_with(&h, claims.clone());
        let got = present(&h, &jag, ("authorization_details", &send.to_string())).await;
        assert_eq!(got.0, StatusCode::OK, "{claims}: {}", got.1);
        let token = got.1["access_token"].as_str().unwrap();
        assert_eq!(
            caps(&h.verify(token).hops[0].capabilities),
            [r#"banking:send_money limits={"calls":1}"#],
            "{claims}"
        );
    }
    let two = details(&[
        json!({"server": "banking", "tool": "send_money"}),
        json!({"server": "banking", "tool": "get_balance"}),
    ]);
    let jag = jag_with(&h, json!({"scope": "payments"}));
    let got = present(&h, &jag, ("authorization_details", &two.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );

    // "100 in all, at most 30 of it to alice" in `scopes`, the claim naming alice and bob:
    // alice is under both scope capabilities and bob under the wide one, so the request for
    // both splits the wide one (it answered 200 with 30 and 100 before).
    let to = |who: &[&str]| {
        attenuo_core::Capability::new("banking", "send_money").with_constraint(
            "to",
            attenuo_core::ArgConstraint::OneOf(who.iter().map(|w| json!(w)).collect()),
        )
    };
    let sum = |max| attenuo_core::Limits::default().with_sum("amount", max);
    let h = scopes_harness(vec![
        to(&["alice", "bob", "carol"]).with_limits(sum(100)),
        attenuo_core::Capability::new("banking", "send_money")
            .with_constraint("to", attenuo_core::ArgConstraint::Equals(json!("alice")))
            .with_limits(sum(30)),
    ])
    .await;
    let both = details(&[payee("alice", None), payee("bob", None)]);
    let jag = jag_with(
        &h,
        json!({"scope": "payments", "authorization_details": both.clone()}),
    );
    let got = present(&h, &jag, ("authorization_details", &both.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_split_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(
        detail.contains("alice") && detail.contains("bob"),
        "named as requested: {detail}"
    );
    assert!(
        !detail.contains("100") && !detail.contains("30") && !detail.contains("sum"),
        "{detail}"
    );
    // Alice alone: the lower figure.
    let alice = details(&[payee("alice", None)]);
    let got = present(&h, &jag, ("authorization_details", &alice.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let token = got.1["access_token"].as_str().unwrap();
    assert_eq!(
        caps(&h.verify(token).hops[0].capabilities),
        [
            r#"banking:send_money{to={"op":"equals","value":"alice"}} limits={"sum":{"arg":"amount","max":30}}"#
        ]
    );
}

/// SR-128: two `scopes` capabilities over one requested capability whose `sum` limits count
/// different arguments. One capability holds one `sum`, so the request is refused with
/// `limit_conflict_at_root`, named as requested and without the figures, rather than one of
/// the two limits dropped.
#[tokio::test]
async fn limits_one_capability_cannot_carry_are_refused_sr128() {
    let h = scopes_harness(vec![
        attenuo_core::Capability::new("banking", "*")
            .with_limits(attenuo_core::Limits::default().with_sum("amount", 100)),
        attenuo_core::Capability::new("banking", "send_money")
            .with_limits(attenuo_core::Limits::default().with_sum("fee", 5)),
    ])
    .await;
    let send = details(&[json!({"server": "banking", "tool": "send_money"})]);
    let jag = jag_with(&h, json!({"scope": "payments"}));
    let got = present(&h, &jag, ("authorization_details", &send.to_string())).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "limit_conflict_at_root",
    );
    let detail = got.1["detail"].as_str().unwrap();
    assert!(detail.contains("banking:send_money"), "{detail}");
    assert!(detail.contains("ID-JAG"), "{detail}");
    assert!(
        !detail.contains("100") && !detail.contains("fee") && !detail.contains("amount"),
        "{detail}"
    );
    // A tool only `banking:*` covers is not affected.
    let balance = details(&[json!({"server": "banking", "tool": "get_balance"})]);
    let got = present(&h, &jag, ("authorization_details", &balance.to_string())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// SR-123 at intake: a hop-0 request over 1,024 capabilities, or with a `one_of` over 1,024
/// values, is refused before it is attenuated against the root grant.
#[tokio::test]
async fn an_intake_request_is_bounded_in_size_sr123() {
    let h = Harness::start().await;
    let many: Vec<String> = (0..1025).map(|i| format!("github:t{i}")).collect();
    let got = present(&h, &jag_with(&h, json!({})), ("scope", &many.join(" "))).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "too_many_capabilities",
    );
    let long = json!([{"type": "attenuo_capabilities", "capabilities": [
        {"server": "github", "tool": "read_file", "constraints":
            {"repo": {"op": "one_of", "value": (0..1025).collect::<Vec<_>>()}}}]}])
    .to_string();
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("authorization_details", &long),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "one_of_too_long",
    );
    // Two lists of 513 values: each within the per-list bound, 1,026 values together.
    let values: Vec<usize> = (0..513).collect();
    let two = json!([{"type": "attenuo_capabilities", "capabilities": [
        {"server": "github", "tool": "read_file", "constraints":
            {"repo": {"op": "one_of", "value": values}}},
        {"server": "github", "tool": "list_issues", "constraints":
            {"repo": {"op": "one_of", "value": values}}}]}])
    .to_string();
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("authorization_details", &two),
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "too_many_one_of_values",
    );
    let got = present(
        &h,
        &jag_with(&h, json!({})),
        ("scope", &many[..1024].join(" ")),
    )
    .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

// ---------------------------------------------------------------------------------------------
// `[[idps]] credentials` (SR-122): which credentials an entry accepts at hop 0.
// ---------------------------------------------------------------------------------------------

/// The ceiling harness with `credentials` set on the IdP.
async fn credentials_harness(credentials: &[IdpCredential]) -> Harness {
    let credentials = credentials.to_vec();
    Harness::start_with(move |cfg| {
        cfg.root_grants[0].capabilities = vec![
            CapSpec::Short("github:*".into()),
            CapSpec::Short("slack:*".into()),
        ];
        cfg.idps[0].id_jag_ceiling = Some(IdJagCeilingConfig {
            resources: BTreeMap::from([
                (GITHUB_RESOURCE.to_string(), vec!["github".to_string()]),
                (SLACK_RESOURCE.to_string(), vec!["slack".to_string()]),
            ]),
            scopes: BTreeMap::new(),
        });
        cfg.idps[0].credentials = credentials;
    })
    .await
}

/// Present `jag` as planner through a token exchange (`subject_token_type` id-jag).
async fn present_by_exchange(h: &Harness, jag: &str, scope: &str) -> (StatusCode, Value) {
    h.post_form(
        &[
            ("grant_type", EXCHANGE),
            ("subject_token", jag),
            ("subject_token_type", ID_JAG),
            ("client_id", "planner"),
            ("client_secret", PLANNER_SECRET),
            ("scope", scope),
        ],
        None,
    )
    .await
}

/// A refusal for a kind the entry does not list: `invalid_grant` /
/// `credential_type_not_accepted`, with the sub-code as the whole `detail` (SR-17), so the
/// body names neither the issuer nor the entry's list.
fn assert_not_accepted(got: &(StatusCode, Value)) {
    assert_error(
        got,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "credential_type_not_accepted",
    );
    assert_eq!(got.1["detail"], "credential_type_not_accepted", "{}", got.1);
    assert_eq!(got.1["code"], "credential_type_not_accepted", "{}", got.1);
}

/// Without the key both kinds are accepted, the ceiling binds the ID-JAG only, and the same
/// user's ID token still gets past it: the answers SR-122 describes, unchanged by default.
#[tokio::test]
async fn by_default_an_entry_accepts_both_credentials_sr122() {
    let h = credentials_harness(attenuo_server::config::DEFAULT_IDP_CREDENTIALS).await;
    let jag = jag_with(&h, json!({"resource": GITHUB_RESOURCE}));
    assert_error(
        &present(&h, &jag, ("scope", "slack:post_message")).await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_id_jag",
    );
    let got = h
        .intake(&h.idp.id_token("alice"), "slack:post_message")
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let got = present(&h, &jag, ("scope", "github:read_file")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// `credentials = ["id-jag"]` closes SR-122: the ID token that got past the ceiling is refused,
/// before any key fetch and without being used up; ID-JAGs are accepted under the ceiling, by
/// both grant types.
#[tokio::test]
async fn an_id_jag_only_entry_refuses_id_tokens_sr122() {
    let h = credentials_harness(&[IdpCredential::IdJag]).await;
    let id_token = h.idp.id_token("alice");
    let (markers, hits) = (h.state.replay.len(), h.idp.hits());
    for scope in ["slack:post_message", "github:read_file"] {
        assert_not_accepted(&h.intake(&id_token, scope).await);
    }
    // Refused where an unknown issuer is, before the JWKS is fetched, and nothing was recorded
    // as used.
    assert_eq!(h.idp.hits(), hits);
    assert_eq!(h.state.replay.len(), markers);
    // An unknown issuer is still `untrusted_issuer`, at the same step.
    let mut claims = h.idp.id_token_claims("alice");
    claims["iss"] = json!("https://evil.example");
    let stranger = h.idp.sign(&h.idp.key, Some("JWT"), &claims);
    assert_error(
        &h.intake(&stranger, "github:read_file").await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "untrusted_issuer",
    );
    assert_eq!(h.idp.hits(), hits);

    // ID-JAGs: accepted, still under the ceiling.
    let jag = jag_with(&h, json!({"resource": GITHUB_RESOURCE}));
    assert_error(
        &present(&h, &jag, ("scope", "slack:post_message")).await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "scope_exceeds_id_jag",
    );
    let got = present(&h, &jag, ("scope", "github:read_file")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let jag = jag_with(&h, json!({"resource": GITHUB_RESOURCE}));
    let got = present_by_exchange(&h, &jag, "github:read_file").await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// `credentials = ["id_token"]`: an ID-JAG is refused by either grant type, before any key
/// fetch and without its `jti` being used up; ID tokens are accepted.
#[tokio::test]
async fn an_id_token_only_entry_refuses_id_jags_sr122() {
    let h = credentials_harness(&[IdpCredential::IdToken]).await;
    let claims = h.idp.id_jag_claims("alice", "planner");
    let jti = claims["jti"].as_str().unwrap().to_owned();
    let jag = h.idp.sign(&h.idp.key, Some("oauth-id-jag+jwt"), &claims);
    let (markers, hits) = (h.state.replay.len(), h.idp.hits());
    assert_not_accepted(&present(&h, &jag, ("scope", "github:read_file")).await);
    assert_not_accepted(&present_by_exchange(&h, &jag, "github:read_file").await);
    assert_eq!(h.idp.hits(), hits);
    assert_eq!(h.state.replay.len(), markers);
    // The ID-JAG's (iss, jti) was never recorded: recording it now succeeds.
    let exp = claims["exp"].as_i64().unwrap();
    h.state
        .replay
        .use_once(
            &attenuo_core::TenantId::default_tenant(),
            &format!("idp\n{}\n{jti}", h.idp.issuer),
            exp,
            OffsetDateTime::now_utc(),
        )
        .expect("a refused ID-JAG is not used up");

    let got = h
        .intake(&h.idp.id_token("alice"), "slack:post_message")
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert!(h.state.replay.len() > markers);
}
