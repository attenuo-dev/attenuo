//! Workload Authorization Grant intake at `POST /token` (experimental, ADR-0042): a fake
//! Workload Identity Provider (WIP) on a loopback port serves an Ed25519 key made at run time
//! and counts the fetches of its key set; WAGs are signed in the test. One test, or more, per
//! rule of the design's security rules table (R1 to R27 but R14, which comes with tenancy).
//!
//! The per-claim codes, the start-up checks and the steps a test can only reach inside the
//! server (two requests that meet in the replay store, a failed marker write) are unit-tested
//! in `src/idp/wag_tests.rs`.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_policy::ToolAttrs;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::config::{
    ActorTrustConfig, AgentConfig, CapSpec, IdpConfig, SubjectToAgent, WagClientAuth,
    WagIssuerConfig, DEFAULT_IDP_CREDENTIALS,
};
use attenuo_server::{AppState, Config};
use attenuo_token::DpopKey;
use axum::response::Redirect;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use common::sha256_hex;

const ADMIN: &str = "wag-intake-test-admin-0123456789abcdef";
const BASE: &str = "https://attenuo.example";
const TICKETS: &str = "https://attenuo.example/mcp/tickets";
const LOGS: &str = "https://attenuo.example/mcp/logs";
const PREFIX: &str = "wag/agents/";
const PROFILE: &str = "draft-carleton-workload-authz-grant-02";
const WAG_TYP: &str = "oauth-wag+jwt";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn secret(agent: &str) -> String {
    format!("{agent}-secret-for-tests")
}

/// A signing key made at run time, with its public JWK under `kid`.
struct Key {
    key: DpopKey,
    kid: &'static str,
}

impl Key {
    fn new(kid: &'static str) -> Self {
        Self {
            key: DpopKey::generate().unwrap(),
            kid,
        }
    }

    fn jwk(&self) -> Value {
        let mut jwk = self.key.public_jwk().clone();
        jwk["kid"] = self.kid.into();
        jwk["alg"] = "EdDSA".into();
        jwk
    }

    fn sign_with(&self, header: &Value, claims: &Value) -> String {
        self.key.sign_jws(header, claims)
    }

    fn sign(&self, typ: Option<&str>, claims: &Value) -> String {
        let mut h = json!({"alg": "EdDSA", "kid": self.kid});
        if let Some(t) = typ {
            h["typ"] = t.into();
        }
        self.sign_with(&h, claims)
    }
}

/// The fake WIP: `/jwks` serves its key (or answers 500 while `down`), `/moved` redirects
/// there, `/jku` is a key set no one should ever fetch. Every path counts its hits.
struct Wip {
    issuer: String,
    key: Key,
    jwks_hits: Arc<AtomicUsize>,
    jku_hits: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
    server: Spawned,
}

impl Wip {
    async fn start() -> Self {
        let key = Key::new("wip-1");
        let doc = json!({ "keys": [key.jwk()] });
        let (jwks_hits, jku_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (a, b) = (jwks_hits.clone(), jku_hits.clone());
        let down = Arc::new(AtomicBool::new(false));
        let is_down = down.clone();
        let d = doc.clone();
        let app = Router::new()
            .route(
                "/jwks",
                get(move || {
                    a.fetch_add(1, Ordering::SeqCst);
                    let d = d.clone();
                    let failing = is_down.load(Ordering::SeqCst);
                    async move {
                        if failing {
                            Err(StatusCode::INTERNAL_SERVER_ERROR)
                        } else {
                            Ok(Json(d))
                        }
                    }
                }),
            )
            .route("/moved", get(|| async { Redirect::temporary("/jwks") }))
            .route(
                "/jku",
                get(move || {
                    b.fetch_add(1, Ordering::SeqCst);
                    let d = doc.clone();
                    async move { Json(d) }
                }),
            );
        let server = spawn_router(app).await.unwrap();
        Self {
            issuer: server.url("").trim_end_matches('/').to_owned(),
            key,
            jwks_hits,
            jku_hits,
            down,
            server,
        }
    }

    fn hits(&self) -> usize {
        self.jwks_hits.load(Ordering::SeqCst)
    }

    /// WAG claims for `sub`, valid now for 200 s, for this server.
    fn claims(&self, sub: &str) -> Value {
        json!({
            "iss": self.issuer, "sub": sub, "aud": BASE, "iat": now() - 5, "exp": now() + 200,
            "jti": uuid::Uuid::new_v4().to_string(), "roles": ["databases-team"],
        })
    }

    fn wag(&self, sub: &str) -> String {
        self.key.sign(Some(WAG_TYP), &self.claims(sub))
    }

    fn wag_with(&self, edit: impl FnOnce(&mut Value)) -> String {
        let mut c = self.claims("agent-1");
        edit(&mut c);
        self.key.sign(Some(WAG_TYP), &c)
    }

    /// The default entry: `client_auth = "none"`, keys from `/jwks`, a ceiling over
    /// `tickets`.
    fn entry(&self) -> WagIssuerConfig {
        WagIssuerConfig {
            profile: PROFILE.into(),
            issuer: self.issuer.clone(),
            jwks: None,
            jwks_url: Some(self.server.url("/jwks")),
            ca_pem_path: None,
            allowed_algs: vec!["ES256".into(), "EdDSA".into(), "RS256".into()],
            subject_prefix: PREFIX.into(),
            client_auth: WagClientAuth::None,
            platform_client: None,
            tenant_claim: None,
            tenant_value: None,
            capabilities: vec![
                CapSpec::Short("tickets:read_*".into()),
                CapSpec::Short("tickets:add_comment".into()),
            ],
            attribute_claims: vec!["roles".into()],
            max_assertion_lifetime_seconds: 300,
            max_token_ttl_seconds: 300,
            clock_skew_seconds: 60,
            jwks_ttl_seconds: 300,
            scopes: None,
            require_dpop: false,
            requests_per_minute: 0,
        }
    }
}

struct Harness {
    wip: Wip,
    _dir: tempfile::TempDir,
    _upstreams: Vec<(FakeMcpServer, Spawned)>,
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

/// The config of [`Harness::start`]: two upstreams, discovery on, the agents `planner` and
/// `platform`, and `wags` as `[[wag_issuers]]`.
fn config(
    dir: &std::path::Path,
    upstreams: &[(FakeMcpServer, Spawned)],
    wags: Vec<WagIssuerConfig>,
) -> Config {
    let mut cfg = Config::default();
    let policy = dir.join("policies.cedar");
    std::fs::write(&policy, "permit(principal, action, resource);\n").unwrap();
    cfg.policy.policies_path = Some(policy);
    cfg.policy.catalog = BTreeMap::from([
        (
            "tickets".to_string(),
            ["read_ticket", "add_comment", "delete_ticket"]
                .map(|t| (t.to_string(), ToolAttrs::new()))
                .into(),
        ),
        (
            "logs".to_string(),
            BTreeMap::from([("query".to_string(), ToolAttrs::new())]),
        ),
    ]);
    cfg.server.public_url = Some(BASE.into());
    cfg.admin.serve_on_main_listener = true;
    cfg.issuer.issuer = BASE.into();
    cfg.issuer.audience = "attenuo-test".into();
    cfg.admin.token = Some(ADMIN.into());
    cfg.upstreams = vec![
        UpstreamConfig::new("tickets", upstreams[0].1.url("/mcp")),
        UpstreamConfig::new("logs", upstreams[1].1.url("/mcp")),
    ];
    cfg.agents = common::agent_configs(&["planner", "platform"], secret);
    cfg.wag_issuers = wags;
    cfg
}

async fn upstreams() -> Vec<(FakeMcpServer, Spawned)> {
    let mut out = Vec::new();
    for tools in [
        &["read_ticket", "add_comment", "delete_ticket"][..],
        &["query"][..],
    ] {
        let up = FakeMcpServer::new(tools);
        let task = up.spawn().await.unwrap();
        out.push((up, task));
    }
    out
}

impl Harness {
    /// One entry for the WIP ([`Wip::entry`]), changed by `tweak`.
    async fn start(tweak: impl FnOnce(&Wip, &mut Config)) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let wip = Wip::start().await;
        let ups = upstreams().await;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path(), &ups, vec![wip.entry()]);
        tweak(&wip, &mut cfg);
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            wip,
            _dir: dir,
            _upstreams: ups,
            server: spawn_router(router).await.unwrap(),
            state,
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
        }
    }

    async fn post(
        &self,
        pairs: &[(&str, &str)],
        headers: &[(&str, String)],
    ) -> (StatusCode, Value) {
        let (status, _, body) = self.post_with_headers(pairs, headers).await;
        (status, body)
    }

    /// [`post`](Self::post), with the response's headers.
    async fn post_with_headers(
        &self,
        pairs: &[(&str, &str)],
        headers: &[(&str, String)],
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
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
        let headers = resp.headers().clone();
        (status, headers, resp.json().await.unwrap_or(Value::Null))
    }

    /// A WAG request with `extra` form fields.
    async fn redeem(&self, wag: &str, extra: &[(&str, &str)]) -> (StatusCode, Value) {
        let mut pairs = vec![("grant_type", JWT_BEARER), ("assertion", wag)];
        pairs.extend_from_slice(extra);
        self.post(&pairs, &[]).await
    }

    /// A JWT bearer request for `tickets:read_ticket`, with the agent `planner`'s credentials
    /// when `planner`.
    async fn bearer(&self, assertion: String, planner: bool) -> (StatusCode, Value) {
        let creds = if planner {
            vec![basic("planner")]
        } else {
            vec![]
        };
        self.post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &assertion),
                ("scope", "tickets:read_ticket"),
            ],
            &creds,
        )
        .await
    }

    /// A WAG request for `tickets:read_ticket`.
    async fn read(&self, wag: &str) -> (StatusCode, Value) {
        self.redeem(wag, &[("scope", "tickets:read_ticket")]).await
    }

    fn chain(&self, token: &str) -> attenuo_core::DelegationChain {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify_ignoring_resources(token, OffsetDateTime::now_utc())
            .unwrap()
            .chain
    }

    async fn audit(&self) -> Vec<Value> {
        let v: Value = self
            .client
            .get(self.server.url("/admin/audit?from=1&limit=1000"))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["entries"].as_array().unwrap().clone()
    }

    async fn roots(&self) -> Vec<Value> {
        self.audit()
            .await
            .into_iter()
            .filter(|e| e["record"]["tool"] == "token.root")
            .collect()
    }

    async fn call(&self, token: &str, tool: &str) -> Value {
        let resp = self
            .client
            .post(self.server.url("/mcp/tickets"))
            .bearer_auth(token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": {}}}))
            .send()
            .await
            .unwrap();
        resp.json().await.unwrap()
    }
}

fn code(got: &(StatusCode, Value)) -> (u16, &str, &str) {
    (
        got.0.as_u16(),
        got.1["error"].as_str().unwrap_or_default(),
        got.1["error_description"].as_str().unwrap_or_default(),
    )
}

/// The record's `arguments_digest` is the digest of `args` (the arguments themselves are not
/// stored).
fn assert_args(rec: &Value, args: Value) {
    assert_eq!(
        rec["arguments_digest"],
        attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest(),
        "{rec}"
    );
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

fn build_err(cfg: &Config) -> String {
    match attenuo_server::build(cfg) {
        Ok(_) => panic!("the server must refuse to start"),
        Err(e) => format!("{e:#}"),
    }
}

// ---------------------------------------------------------------------------------------------
// The way through.
// ---------------------------------------------------------------------------------------------

/// A WAG for an agent the server has never seen: a short-lived token for the prefixed
/// principal, within the ceiling, with a lease and one `token.root` record. R18 (the chain
/// starts with the prefix), R22 (TTL, no refresh token).
#[tokio::test]
async fn a_wag_yields_a_token_for_the_prefixed_workload() {
    let h = Harness::start(|_, _| {}).await;
    let got = h.read(&h.wip.wag("db-agent-17")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let body = &got.1;
    assert_eq!(body["issued_token_type"], JWT);
    assert_eq!(body["token_type"], "Bearer");
    assert!(body.get("refresh_token").is_none(), "{body}");
    let expires_in = body["expires_in"].as_u64().unwrap();
    assert!(expires_in <= 200 && expires_in > 150, "{expires_in}");

    let token = body["access_token"].as_str().unwrap();
    let chain = h.chain(token);
    let user = &chain.originating_user;
    assert_eq!(user.subject, format!("{PREFIX}db-agent-17"));
    assert_eq!(user.issuer, h.wip.issuer);
    assert_eq!(user.attributes["roles"], json!(["databases-team"]));
    assert_eq!(user.attributes["mfa"], json!(false));
    assert_eq!(chain.hops.len(), 1);
    assert_eq!(chain.hops[0].agent.0, format!("{PREFIX}db-agent-17"));
    assert_eq!(chain.hops[0].capabilities.len(), 1);
    // The lease is bound to exactly the chain the token carries.
    let leases = &h.state.tenants().default_tenant().stores.leases;
    let bound = attenuo_audit::LeaseRegistry::binding(&**leases, &chain.hops[0].lease);
    assert_eq!(bound.unwrap(), Some(chain.digest()));

    // Within the ceiling: allowed; outside the token's capabilities: denied.
    let allowed = h.call(token, "read_ticket").await;
    assert!(allowed.get("error").is_none(), "{allowed}");
    let denied = h.call(token, "delete_ticket").await;
    assert!(denied.get("error").is_some(), "{denied}");

    let roots = h.roots().await;
    assert_eq!(roots.len(), 1);
    let rec = &roots[0]["record"];
    assert_eq!(rec["reason"], "token_issued");
    assert_eq!(rec["originating_subject"], format!("{PREFIX}db-agent-17"));
    assert_args(
        rec,
        json!({"agent": format!("{PREFIX}db-agent-17"), "requested": chain.hops[0].capabilities,
               "credential": "wag", "idp": h.wip.issuer, "agent_auth": "wag",
               "dpop_bound": false, "wag": {"profile": PROFILE, "sub": "db-agent-17"}}),
    );
    assert!(!rec.to_string().contains("nickname"));
}

/// A request that names only `resource` gets the ceiling cut down to that server; one that
/// names a server outside the ceiling gets nothing (R21).
#[tokio::test]
async fn resource_alone_asks_for_the_cut_down_ceiling_r21() {
    let h = Harness::start(|_, cfg| {
        cfg.wag_issuers[0]
            .capabilities
            .push(CapSpec::Short("logs:query".into()));
    })
    .await;
    let got = h.redeem(&h.wip.wag("a"), &[("resource", TICKETS)]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    let caps: Vec<String> = chain.hops[0]
        .capabilities
        .iter()
        .map(|c| format!("{}:{}", c.server, c.tool))
        .collect();
    assert_eq!(caps, ["tickets:add_comment", "tickets:read_*"]);
    // With a resource named, the cut-down ceiling bounds the request too: `logs:query` is in
    // the entry's capabilities, but not at the server of `resource`.
    let got = h
        .redeem(
            &h.wip.wag("c"),
            &[
                ("resource", TICKETS),
                ("scope", "tickets:read_ticket logs:query"),
            ],
        )
        .await;
    assert_eq!(
        code(&got),
        (400, "invalid_scope", "scope_exceeds_wag_ceiling")
    );

    // A ceiling with nothing at `logs` but `logs:query`... and one without `logs` at all.
    let h = Harness::start(|_, _| {}).await;
    let wag = h.wip.wag("a");
    let got = h.redeem(&wag, &[("resource", LOGS)]).await;
    // A refused `resource` is `invalid_target` (draft -02 §7).
    assert_eq!(code(&got), (400, "invalid_target", "wag_ceiling_empty"));
    // Nothing was used up (R17).
    let got = h.redeem(&wag, &[("resource", TICKETS)]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let got = h.redeem(&h.wip.wag("b"), &[]).await;
    assert_eq!(
        code(&got),
        (400, "invalid_request", "no_capabilities_requested")
    );
}

/// R21 and R17: a request beyond the ceiling is refused, uses nothing up, and the same WAG
/// then works.
#[tokio::test]
async fn the_ceiling_bounds_the_request_and_a_refusal_uses_nothing_r21_r17() {
    let h = Harness::start(|_, _| {}).await;
    let wag = h.wip.wag("a");
    for scope in [
        "tickets:delete_ticket",
        "tickets:*",
        "logs:query",
        "tickets:read_ticket logs:query",
    ] {
        let got = h.redeem(&wag, &[("scope", scope)]).await;
        assert_eq!(
            code(&got),
            (400, "invalid_scope", "scope_exceeds_wag_ceiling"),
            "{scope}"
        );
    }
    let got = h
        .redeem(
            &wag,
            &[("scope", "tickets:read_ticket tickets:add_comment")],
        )
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(h.roots().await.len(), 1);
}

/// R22: the token lives no longer than the WAG, the entry's cap or the default TTL.
#[tokio::test]
async fn the_token_lifetime_is_clamped_r22() {
    let h = Harness::start(|_, cfg| cfg.wag_issuers[0].max_token_ttl_seconds = 60).await;
    let got = h
        .redeem(
            &h.wip.wag("a"),
            &[
                ("scope", "tickets:read_ticket"),
                ("requested_ttl_seconds", "3600"),
            ],
        )
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let e = got.1["expires_in"].as_u64().unwrap();
    assert!(e <= 60 && e > 50, "{e}");
    assert!(got.1.get("refresh_token").is_none());

    let h = Harness::start(|_, _| {}).await;
    let short = h.wip.wag_with(|c| c["exp"] = json!(now() + 30));
    let got = h.read(&short).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let e = got.1["expires_in"].as_u64().unwrap();
    assert!(e <= 30, "{e}");
}

/// A DPoP proof binds the issued token, as for every hop-0 request.
#[tokio::test]
async fn a_dpop_proof_binds_the_token() {
    let h = Harness::start(|_, _| {}).await;
    let key = DpopKey::generate().unwrap();
    let proof = key.proof(
        "POST",
        &format!("{BASE}/token"),
        None,
        OffsetDateTime::now_utc(),
    );
    let got = h
        .post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &h.wip.wag("a")),
                ("scope", "tickets:read_ticket"),
            ],
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(got.1["token_type"], "DPoP");
    let roots = h.roots().await;
    assert_eq!(roots[0]["record"]["dpop_bound"], true, "{}", roots[0]);
}

// ---------------------------------------------------------------------------------------------
// Off unless configured (R27, the parts this change keeps).
// ---------------------------------------------------------------------------------------------

/// Without `[[wag_issuers]]` a JWT bearer assertion with the WAG `typ` goes to the ID-JAG
/// path, as before, and is refused there: `typ_mismatch` for an authenticated agent,
/// `client_auth_missing` without credentials. The WIP's keys are never fetched, and no record
/// is written. The config's serialization, and so its section digests, has no trace of the
/// list.
#[tokio::test]
async fn without_an_entry_nothing_changes_r27() {
    let h = Harness::start(|_, cfg| {
        cfg.wag_issuers.clear();
        cfg.idps = vec![idp_entry("https://idp.example", None)];
    })
    .await;
    let wag = h.wip.wag("a");
    let got = h
        .post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &wag),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("planner")],
        )
        .await;
    assert_eq!(
        got.1,
        json!({"error": "invalid_grant", "code": "typ_mismatch", "detail": "typ_mismatch",
               "error_description": "typ_mismatch"}),
        "{}",
        got.1
    );
    assert_eq!(got.0, StatusCode::BAD_REQUEST);
    let got = h.read(&wag).await;
    assert_eq!(code(&got), (401, "invalid_client", "client_auth_missing"));
    assert_eq!(h.wip.hits(), 0);
    assert!(h.roots().await.is_empty());

    let cfg = Config::default();
    let v = serde_json::to_value(&cfg).unwrap();
    assert!(v.get("wag_issuers").is_none());
    let digests = format!("{:?}", cfg.section_digests().unwrap());
    assert!(!digests.contains("wag"), "{digests}");
}

fn idp_entry(issuer: &str, jwks_url: Option<String>) -> IdpConfig {
    IdpConfig {
        issuer: issuer.into(),
        audience: String::new(),
        jwks_url,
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
    }
}

// ---------------------------------------------------------------------------------------------
// Type confusion (R1 to R3; R4 and R5 are in actor_token_hop0.rs and private_key_jwt.rs).
// ---------------------------------------------------------------------------------------------

/// R1, R2: only the WAG `typ` reaches the WAG verifier, and every other JWT is the ID-JAG
/// verifier's to refuse; an ID-JAG dressed as a WAG is refused by the WAG path.
#[tokio::test]
async fn typ_routes_and_both_verifiers_check_it_r1_r2() {
    let idp_key = Key::new("idp-1");
    let idp_jwks = json!({ "keys": [idp_key.jwk()] });
    let keys = spawn_router(Router::new().route(
        "/jwks",
        get(move || {
            let d = idp_jwks.clone();
            async move { Json(d) }
        }),
    ))
    .await
    .unwrap();
    let idp = "https://idp.example".to_string();
    let idp_url = keys.url("/jwks");
    let h = Harness::start(|wip, cfg| {
        // One IdP that is also the WIP, with its own key, and one that is not.
        cfg.idps = vec![
            idp_entry(&idp, Some(idp_url.clone())),
            idp_entry(&wip.issuer, Some(idp_url.clone())),
        ];
    })
    .await;
    let creds = [basic("planner")];
    // With the agent's credentials: what the ID-JAG path needs to get to the verifier.
    let post = |assertion: String| h.bearer(assertion, true);
    // A WAG with another typ: the ID-JAG path, which refuses its typ.
    for typ in [Some("JWT"), Some("oauth-id-jag+jwt"), Some("at+jwt"), None] {
        let wag = h.wip.key.sign(typ, &h.wip.claims("a"));
        let got = post(wag).await;
        assert_eq!(got.0, StatusCode::BAD_REQUEST, "{typ:?}: {}", got.1);
        assert_eq!(got.1["error"], "invalid_grant", "{typ:?}: {}", got.1);
        assert_ne!(got.1["error_description"], "replayed");
    }
    let jag_claims = |iss: &str| {
        json!({"iss": iss, "sub": "alice", "aud": BASE, "client_id": "planner",
               "iat": now(), "exp": now() + 200, "jti": uuid::Uuid::new_v4().to_string()})
    };
    // An ID-JAG with the WAG typ, from an issuer that is no WAG issuer: untrusted there.
    let got = h
        .bearer(idp_key.sign(Some(WAG_TYP), &jag_claims(&idp)), false)
        .await;
    assert_eq!(code(&got), (400, "invalid_grant", "untrusted_issuer"));
    // From the issuer that is both, signed by its IdP key: not the WIP's key.
    let got = h
        .bearer(
            idp_key.sign(Some(WAG_TYP), &jag_claims(&h.wip.issuer)),
            false,
        )
        .await;
    assert!(
        matches!(
            code(&got).2,
            "bad_signature" | "unknown_kid" | "unsupported_alg"
        ),
        "{}",
        got.1
    );
    assert_eq!(code(&got).1, "invalid_grant");
    // A WAG with the ID-JAG typ: the ID-JAG verifier, which refuses it.
    let got = post(h.wip.key.sign(Some("oauth-id-jag+jwt"), &h.wip.claims("a"))).await;
    assert_eq!(code(&got).1, "invalid_grant", "{}", got.1);
    assert!(h.roots().await.is_empty());

    // An attenuo token and a client assertion as the assertion: the ID-JAG path refuses them.
    let ok = h.read(&h.wip.wag("a")).await;
    let token = ok.1["access_token"].as_str().unwrap().to_owned();
    let got = post(token.clone()).await;
    assert_eq!(code(&got), (400, "invalid_grant", "typ_mismatch"));
    // And a WAG is no subject token of an exchange.
    let got = h
        .post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &h.wip.wag("a")),
                ("subject_token_type", JWT),
                ("actor", "planner"),
                ("scope", "tickets:read_ticket"),
            ],
            &creds,
        )
        .await;
    assert_eq!(got.0, StatusCode::BAD_REQUEST, "{}", got.1);
    assert_eq!(h.roots().await.len(), 1);
}

/// R3: a WAG is never an ID token, also from an issuer that is in `[[idps]]` with the same
/// key.
#[tokio::test]
async fn a_wag_is_never_an_id_token_r3() {
    let h = Harness::start(|wip, cfg| {
        cfg.idps = vec![idp_entry(&wip.issuer, Some(wip.server.url("/jwks")))];
    })
    .await;
    let wag = h.wip.wag_with(|c| c["aud"] = "planner".into());
    let got = h
        .post(
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &wag),
                ("subject_token_type", ID_TOKEN),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("planner")],
        )
        .await;
    assert_eq!(code(&got), (400, "invalid_grant", "typ_mismatch"));
}

// ---------------------------------------------------------------------------------------------
// The entry and its keys (R6 to R12).
// ---------------------------------------------------------------------------------------------

/// R6: `iss` is compared exactly; an unknown one costs no key fetch.
#[tokio::test]
async fn iss_is_exact_and_no_fetch_for_an_unknown_one_r6() {
    let h = Harness::start(|_, _| {}).await;
    let iss = h.wip.issuer.clone();
    for bad in [
        format!("{iss}/"),
        iss.to_uppercase(),
        iss.replace("http://", "https://"),
    ] {
        let got = h
            .read(&h.wip.wag_with(|c| c["iss"] = bad.clone().into()))
            .await;
        assert_eq!(
            code(&got),
            (400, "invalid_grant", "untrusted_issuer"),
            "{bad}"
        );
    }
    let got = h
        .read(&h.wip.wag_with(|c| {
            c.as_object_mut().unwrap().remove("iss");
        }))
        .await;
    assert_eq!(code(&got), (400, "invalid_grant", "missing_claim"));
    assert_eq!(h.wip.hits(), 0);
}

/// R7, R19, R20, R10, R11: what refuses to start, through the server's own build.
#[tokio::test]
async fn bad_entries_refuse_to_start() {
    let wip = Wip::start().await;
    let ups = upstreams().await;
    let dir = tempfile::tempdir().unwrap();
    let with = |edit: &dyn Fn(&mut Config)| {
        let mut cfg = config(dir.path(), &ups, vec![wip.entry()]);
        edit(&mut cfg);
        build_err(&cfg)
    };
    // R7: two entries for one issuer without a tenant claim.
    let err = with(&|c| {
        let mut b = wip.entry();
        b.subject_prefix = "other/".into();
        c.wag_issuers.push(b);
    });
    assert!(err.contains("could match both entries"), "{err}");
    // R19: an `[[agents]]` id under the prefix; overlapping prefixes.
    let err = with(&|c| {
        c.agents.push(AgentConfig::with_secret_sha256(
            format!("{PREFIX}x"),
            sha256_hex("s"),
        ));
    });
    assert!(err.contains("starts with the subject_prefix"), "{err}");
    let err = with(&|c| {
        let mut b = wip.entry();
        b.issuer = "https://other.example".into();
        b.subject_prefix = "wag/".into();
        c.wag_issuers.push(b);
    });
    assert!(err.contains("overlap"), "{err}");
    // R20: nickname as an attribute.
    let err = with(&|c| c.wag_issuers[0].attribute_claims.push("nickname".into()));
    assert!(err.contains("must never decide anything"), "{err}");
    // R10: a key URL that is plain http off loopback.
    let err = with(&|c| c.wag_issuers[0].jwks_url = Some("http://keys.example/jwks".into()));
    assert!(err.contains("jwks_url"), "{err}");
    let url = "https://u:s3cret@keys.example/jwks";
    let err = with(&|c| c.wag_issuers[0].jwks_url = Some(url.into()));
    assert!(
        err.contains("jwks_url \"https://***@keys.example/jwks\": carries user info"),
        "{err}"
    );
    // R11: HMAC.
    let err = with(&|c| c.wag_issuers[0].allowed_algs = vec!["HS256".into()]);
    assert!(err.contains("symmetric algorithm"), "{err}");
    // R26 (start): the profile.
    let err = with(&|c| c.wag_issuers[0].profile = "draft-carleton-workload-authz-grant-03".into());
    assert!(err.contains("not one this server implements"), "{err}");
    assert_eq!(wip.hits(), 0);
}

/// R8: a shared issuer's entries are told apart by the tenant claim.
#[tokio::test]
async fn a_shared_issuer_needs_its_tenant_claim_r8() {
    let h = Harness::start(|_, cfg| {
        let e = &mut cfg.wag_issuers[0];
        e.tenant_claim = Some("org".into());
        e.tenant_value = Some("beta".into());
    })
    .await;
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(code(&got), (400, "invalid_grant", "missing_claim"));
    let got = h.read(&h.wip.wag_with(|c| c["org"] = "acme".into())).await;
    assert_eq!(code(&got), (400, "invalid_grant", "tenant_mismatch"));
    assert_eq!(h.wip.hits(), 0);
    let got = h.read(&h.wip.wag_with(|c| c["org"] = "beta".into())).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    let roots = h.roots().await;
    assert_args(
        &roots[0]["record"],
        json!({"agent": format!("{PREFIX}agent-1"), "requested": chain.hops[0].capabilities,
               "credential": "wag", "idp": h.wip.issuer, "agent_auth": "wag",
               "dpop_bound": false,
               "wag": {"profile": PROFILE, "sub": "agent-1", "tenant": "beta"}}),
    );
}

/// R9: a key in the header, or a `jku`, is never used, and the `jku` is never fetched.
#[tokio::test]
async fn keys_only_from_the_entry_r9() {
    let h = Harness::start(|_, _| {}).await;
    let other = Key::new("wip-1");
    let claims = h.wip.claims("a");
    let with_jwk = other.sign_with(
        &json!({"alg": "EdDSA", "kid": "wip-1", "typ": WAG_TYP, "jwk": other.jwk()}),
        &claims,
    );
    let got = h.read(&with_jwk).await;
    assert_eq!(code(&got), (400, "invalid_grant", "bad_signature"));
    let with_jku = other.sign_with(
        &json!({"alg": "EdDSA", "kid": "other", "typ": WAG_TYP,
                "jku": h.wip.server.url("/jku"), "x5u": h.wip.server.url("/jku")}),
        &h.wip.claims("a"),
    );
    let got = h.read(&with_jku).await;
    assert_eq!(code(&got), (400, "invalid_grant", "unknown_kid"));
    assert_eq!(h.wip.jku_hits.load(Ordering::SeqCst), 0);
}

/// R10: a redirect is never followed; an unknown `kid` refetches once per 30 s at most.
#[tokio::test]
async fn key_fetch_rules_r10() {
    let h = Harness::start(|wip, cfg| cfg.wag_issuers[0].jwks_url = Some(wip.server.url("/moved")))
        .await;
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(
        code(&got),
        (503, "temporarily_unavailable", "jwks_unavailable")
    );
    assert_eq!(h.wip.hits(), 0);

    let h = Harness::start(|_, _| {}).await;
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(h.wip.hits(), 1);
    let unknown = |sub: &str| {
        h.wip.key.sign_with(
            &json!({"alg": "EdDSA", "kid": "rotated", "typ": WAG_TYP}),
            &h.wip.claims(sub),
        )
    };
    let got = h.read(&unknown("b")).await;
    assert_eq!(code(&got), (400, "invalid_grant", "unknown_kid"));
    assert_eq!(h.wip.hits(), 2);
    let got = h.read(&unknown("c")).await;
    assert_eq!(code(&got), (400, "invalid_grant", "unknown_kid"));
    assert_eq!(
        h.wip.hits(),
        2,
        "a second unknown kid within 30 s fetches nothing"
    );
}

/// R11: `none`, and HMAC with the public key as the secret, are refused.
#[tokio::test]
async fn none_and_hmac_are_refused_r11() {
    let h = Harness::start(|_, _| {}).await;
    let claims = h.wip.claims("a");
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    let none = format!(
        "{}.{}.",
        enc(&json!({"alg": "none", "typ": WAG_TYP})),
        enc(&claims)
    );
    let got = h.read(&none).await;
    assert_eq!(code(&got), (400, "invalid_grant", "unsupported_alg"));
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some("wip-1".into());
    header.typ = Some(WAG_TYP.into());
    let public = json!({ "keys": [h.wip.key.jwk()] }).to_string();
    let hs = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(public.as_bytes()).unwrap(),
    )
    .unwrap();
    let got = h.read(&hs).await;
    assert_eq!(code(&got), (400, "invalid_grant", "unsupported_alg"));
}

/// R13: `aud` is this server's issuer, alone.
#[tokio::test]
async fn aud_is_this_server_alone_r13() {
    let h = Harness::start(|_, _| {}).await;
    for aud in [
        json!(format!("{BASE}/token")),
        json!("https://other.example"),
        json!([BASE, "https://other.example"]),
        // A single value (draft -02 §5.1): not an array, even of this server alone.
        json!([BASE]),
    ] {
        let got = h.read(&h.wip.wag_with(|c| c["aud"] = aud.clone())).await;
        assert_eq!(
            code(&got),
            (400, "invalid_grant", "audience_mismatch"),
            "{aud}"
        );
    }
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

// ---------------------------------------------------------------------------------------------
// Time, single use, subject (R15, R16, R18, R20).
// ---------------------------------------------------------------------------------------------

/// R15: the lifetime bound and the time claims, with the entry's skew.
#[tokio::test]
async fn lifetime_bound_and_time_claims_r15() {
    let h = Harness::start(|_, _| {}).await;
    let t = now();
    let over = h.wip.wag_with(|c| {
        c["iat"] = json!(t - 10);
        c["exp"] = json!(t + 291);
    });
    let got = h.read(&over).await;
    assert_eq!(code(&got), (400, "invalid_grant", "wag_lifetime_too_long"));
    let future = h.wip.wag_with(|c| {
        c["iat"] = json!(t + 120);
        c["exp"] = json!(t + 200);
    });
    assert_eq!(
        code(&h.read(&future).await),
        (400, "invalid_grant", "not_yet_valid")
    );
    let expired = h.wip.wag_with(|c| {
        c["iat"] = json!(t - 200);
        c["exp"] = json!(t - 61);
    });
    assert_eq!(
        code(&h.read(&expired).await),
        (400, "invalid_grant", "expired")
    );
    let at_bound = h.wip.wag_with(|c| {
        c["iat"] = json!(t - 10);
        c["exp"] = json!(t + 290);
    });
    assert_eq!(h.read(&at_bound).await.0, StatusCode::OK);
    let backwards = h.wip.wag_with(|c| {
        c["iat"] = json!(t - 10);
        c["exp"] = json!(t - 10);
    });
    assert_eq!(
        code(&h.read(&backwards).await),
        (400, "invalid_grant", "wag_lifetime_invalid")
    );
    // Expired, but within the clock skew: the token would have no lifetime left.
    let just_expired = h.wip.wag_with(|c| {
        c["iat"] = json!(t - 100);
        c["exp"] = json!(t - 5);
    });
    assert_eq!(
        code(&h.read(&just_expired).await),
        (400, "invalid_grant", "credential_expired")
    );
    assert_eq!(h.roots().await.len(), 1);
}

/// R16: `jti` is required, and a WAG is used once, per entry, also after a restart on the
/// same database.
#[tokio::test]
async fn single_use_r16() {
    let h = Harness::start(|_, cfg| {
        let mut b = cfg.wag_issuers[0].clone();
        b.issuer = format!("{}/second", cfg.wag_issuers[0].issuer);
        b.subject_prefix = "second/".into();
        cfg.wag_issuers.push(b);
    })
    .await;
    let got = h
        .read(&h.wip.wag_with(|c| {
            c.as_object_mut().unwrap().remove("jti");
        }))
        .await;
    assert_eq!(code(&got), (400, "invalid_grant", "missing_claim"));
    let jti = uuid::Uuid::new_v4().to_string();
    let wag = h.wip.wag_with(|c| c["jti"] = jti.clone().into());
    assert_eq!(h.read(&wag).await.0, StatusCode::OK);
    assert_eq!(
        code(&h.read(&wag).await),
        (400, "invalid_grant", "replayed")
    );
    // Another WAG with the same jti from the same entry: replayed too.
    let again = h.wip.wag_with(|c| {
        c["jti"] = jti.clone().into();
        c["sub"] = "other".into();
    });
    assert_eq!(
        code(&h.read(&again).await),
        (400, "invalid_grant", "replayed")
    );
    // The same jti from the other entry is that entry's own.
    let second = format!("{}/second", h.wip.issuer);
    let other = h.wip.wag_with(|c| {
        c["jti"] = jti.clone().into();
        c["iss"] = second.clone().into();
    });
    let got = h.read(&other).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(h.roots().await.len(), 2);
}

#[tokio::test]
async fn a_wag_used_before_a_restart_is_refused_after_it_r16() {
    let wip = Wip::start().await;
    let ups = upstreams().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path(), &ups, vec![wip.entry()]);
    cfg.audit.sqlite_path = dir
        .path()
        .join("attenuo.sqlite")
        .to_string_lossy()
        .into_owned();
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    let redeem = |server: &common::Running, wag: &str| {
        let req = client
            .post(server.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                serde_urlencoded::to_string([
                    ("grant_type", JWT_BEARER),
                    ("assertion", wag),
                    ("scope", "tickets:read_ticket"),
                ])
                .unwrap(),
            );
        async move {
            let resp = req.send().await.unwrap();
            let status = resp.status();
            (status, resp.json::<Value>().await.unwrap())
        }
    };
    let wag = wip.wag("a");
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let server = common::Running::start(cfg.clone(), state.clone(), router).await;
    let got = redeem(&server, &wag).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    server.stop(state).await;

    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let server = common::Running::start(cfg.clone(), state.clone(), router).await;
    let got = redeem(&server, &wag).await;
    assert_eq!(code(&got), (400, "invalid_grant", "replayed"));
    let got = redeem(&server, &wip.wag("a")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    server.stop(state).await;
}

/// R18: `sub` stays inside the prefix and holds text a record can carry.
#[tokio::test]
async fn sub_text_rules_r18() {
    let h = Harness::start(|_, _| {}).await;
    for bad in [String::new(), "a\nb".into(), "x".repeat(256)] {
        let got = h.read(&h.wip.wag(&bad)).await;
        assert_eq!(
            code(&got),
            (400, "invalid_grant", "wag_subject_invalid"),
            "{bad:?}"
        );
    }
    let got = h.read(&h.wip.wag("../planner")).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    assert_eq!(chain.hops[0].agent.0, format!("{PREFIX}../planner"));
}

/// R20: `nickname` never decides: one that names another agent changes nothing.
#[tokio::test]
async fn nickname_never_decides_r20() {
    let h =
        Harness::start(|_, cfg| cfg.wag_issuers[0].attribute_claims.push("display".into())).await;
    let got = h
        .read(&h.wip.wag_with(|c| {
            c["sub"] = "w-1".into();
            c["nickname"] = "planner".into();
        }))
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    assert_eq!(chain.hops[0].agent.0, format!("{PREFIX}w-1"));
    assert!(!chain.originating_user.attributes.contains_key("nickname"));
    let roots = h.roots().await;
    assert!(!roots[0].to_string().contains("nickname"));
}

// ---------------------------------------------------------------------------------------------
// Client authentication and cnf (R23, R24).
// ---------------------------------------------------------------------------------------------

/// R23: `client_auth = "platform"` takes the platform client only; `"none"` takes no client
/// credential at all.
#[tokio::test]
async fn client_auth_modes_r23() {
    let h = Harness::start(|_, cfg| {
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform".into());
    })
    .await;
    let wag = h.wip.wag("a");
    let form = [
        ("grant_type", JWT_BEARER),
        ("assertion", wag.as_str()),
        ("scope", "tickets:read_ticket"),
    ];
    let got = h.post(&form, &[]).await;
    assert_eq!(code(&got), (401, "invalid_client", "client_auth_missing"));
    // Every entry wants the platform: a caller without its credentials learns nothing about
    // the trusted issuers, nor about the WAG.
    let stranger = h
        .wip
        .wag_with(|c| c["iss"] = "https://stranger.example".into());
    let got = h.bearer(stranger.clone(), false).await;
    assert_eq!(code(&got), (401, "invalid_client", "client_auth_missing"));
    let scoped = h.wip.wag_with(|c| c["scope"] = "x".into());
    let got = h.bearer(scoped, false).await;
    assert_eq!(code(&got), (401, "invalid_client", "client_auth_missing"));
    let got = h.post(&form, &[basic("planner")]).await;
    assert_eq!(code(&got), (401, "invalid_client", "wag_platform_mismatch"));
    // Nor does an `[[agents]]` client that is no entry's platform: it gets the same answer
    // for an issuer that is not trusted.
    let got = h.bearer(stranger.clone(), true).await;
    assert_eq!(code(&got), (401, "invalid_client", "wag_platform_mismatch"));
    let wrong = [(
        "authorization",
        format!("Basic {}", STANDARD.encode("platform:nope")),
    )];
    let got = h.post(&form, &wrong).await;
    assert_eq!(
        code(&got),
        (401, "invalid_client", "client_authentication_failed")
    );
    // Nothing used up: the same WAG works for the platform.
    let got = h.post(&form, &[basic("platform")]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    let roots = h.roots().await;
    assert_args(
        &roots[0]["record"],
        json!({"agent": format!("{PREFIX}a"), "requested": chain.hops[0].capabilities,
               "credential": "wag", "idp": h.wip.issuer, "agent_auth": "client_secret",
               "dpop_bound": false, "wag": {"profile": PROFILE, "sub": "a"}}),
    );

    let h = Harness::start(|_, _| {}).await;
    let wag = h.wip.wag("a");
    let form = [
        ("grant_type", JWT_BEARER),
        ("assertion", wag.as_str()),
        ("scope", "tickets:read_ticket"),
    ];
    let got = h.post(&form, &[basic("platform")]).await;
    assert_eq!(
        code(&got),
        (400, "invalid_request", "client_auth_not_accepted")
    );
    // A secret in the body, and a client assertion, are client credentials too.
    let platform_secret = secret("platform");
    let mut in_body = form.to_vec();
    in_body.push(("client_id", "platform"));
    in_body.push(("client_secret", &platform_secret));
    let client_assertion = h.wip.key.sign(
        Some("JWT"),
        &json!({"iss": "platform", "sub": "platform", "aud": BASE, "iat": now(),
                "exp": now() + 60, "jti": uuid::Uuid::new_v4().to_string()}),
    );
    let mut with_assertion = form.to_vec();
    with_assertion.push((
        "client_assertion_type",
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    ));
    with_assertion.push(("client_assertion", &client_assertion));
    for (what, body) in [
        ("body secret", in_body),
        ("client assertion", with_assertion),
    ] {
        let got = h.post(&body, &[]).await;
        assert_eq!(
            code(&got),
            (400, "invalid_request", "client_auth_not_accepted"),
            "{what}"
        );
    }
    let mut with_actor = form.to_vec();
    with_actor.push(("actor_token", "x.y.z"));
    with_actor.push(("actor_token_type", JWT));
    let got = h.post(&with_actor, &[]).await;
    assert_eq!(
        code(&got),
        (400, "invalid_request", "actor_token_not_accepted")
    );
    assert_eq!(h.post(&form, &[]).await.0, StatusCode::OK);
}

/// R24: a WAG with `cnf` is refused before anything is used up. In "none" mode that is once it
/// verifies (one key fetch); in "platform" mode before any fetch
/// (`platform_refusals_before_the_assertion_is_used_r24`).
#[tokio::test]
async fn cnf_is_refused_r24() {
    let h = Harness::start(|_, _| {}).await;
    let wag = h.wip.wag_with(|c| c["cnf"] = json!({"jkt": "abc"}));
    for _ in 0..2 {
        let got = h.read(&wag).await;
        assert_eq!(code(&got), (400, "invalid_grant", "wag_cnf_unsupported"));
    }
    assert_eq!(h.wip.hits(), 1);
    assert!(h.roots().await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// The grant's scope, actor tokens under a prefix, rate limits and their tables, key fetches,
// the order of refusals in "platform" mode, and the guards around issuing.
// ---------------------------------------------------------------------------------------------

/// Without a scope map, a WAG with a `scope` claim is refused: the grant's own limit must
/// never be ignored. In "none" mode once it verifies (one key fetch).
#[tokio::test]
async fn a_scope_claim_is_refused() {
    let h = Harness::start(|_, _| {}).await;
    for scope in [json!("tickets.read"), json!(""), json!(null)] {
        let got = h
            .read(&h.wip.wag_with(|c| c["scope"] = scope.clone()))
            .await;
        assert_eq!(
            code(&got),
            (400, "invalid_grant", "wag_scope_unsupported"),
            "{scope}"
        );
    }
    assert_eq!(h.wip.hits(), 1);
    assert!(h.roots().await.is_empty());
}

/// An `[[actor_trust]]` entry cannot name an agent under a `subject_prefix`, in `sub` mode or
/// in `spiffe_path` mode (whose agent ids the start cannot list), at hop 0 or at an exchange:
/// that agent id is the WAG path's alone. Another agent id goes on as before.
#[tokio::test]
async fn an_actor_token_cannot_name_an_agent_under_a_prefix() {
    const TD: &str = "example.org";
    let h = Harness::start(|wip, cfg| {
        let trust = |mode: SubjectToAgent, spiffe: bool| ActorTrustConfig {
            issuer: (!spiffe).then(|| format!("{}/actors", wip.issuer)),
            jwks_url: (!spiffe).then(|| wip.server.url("/jwks")),
            spiffe_trust_domain: spiffe.then(|| TD.into()),
            spiffe_bundle_url: spiffe.then(|| wip.server.url("/jwks")),
            ca_pem_path: None,
            audience: BASE.into(),
            subject_to_agent: mode,
            allowed_algs: vec!["EdDSA".into()],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            token_types: None,
        };
        cfg.actor_trust = vec![
            trust(SubjectToAgent::Sub, false),
            trust(SubjectToAgent::SpiffePath, true),
        ];
    })
    .await;
    let actor_token = |iss: &str, sub: &str| {
        h.wip.key.sign(
            Some("JWT"),
            &json!({"iss": iss, "sub": sub, "aud": BASE, "iat": now(), "exp": now() + 60,
                    "jti": uuid::Uuid::new_v4().to_string()}),
        )
    };
    let sub_iss = format!("{}/actors", h.wip.issuer);
    let spiffe = |path: &str| format!("spiffe://{TD}/{path}");
    let cases = [
        (sub_iss.clone(), format!("{PREFIX}coder"), true),
        (sub_iss.clone(), "planner".to_string(), false),
        (spiffe(TD), spiffe(&format!("{PREFIX}coder")), true),
        (spiffe(TD), spiffe("planner"), false),
    ];
    // Hop 0: the assertion is not a WAG, so the actor token is verified first, as on any
    // request.
    let assertion = h.wip.key.sign(Some("JWT"), &h.wip.claims("x"));
    for (iss, sub, refused) in &cases {
        let token = actor_token(iss, sub);
        let got = h
            .post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &assertion),
                    ("scope", "tickets:read_ticket"),
                    ("actor_token", &token),
                    ("actor_token_type", JWT),
                ],
                &[],
            )
            .await;
        assert_eq!(
            got.1["error_description"] == "actor_token_unmapped_subject",
            *refused,
            "hop 0 {sub}: {}",
            got.1
        );
    }
    // An exchange of a WAG's token.
    let got = h.read(&h.wip.wag("a")).await;
    let root = got.1["access_token"].as_str().unwrap().to_owned();
    for (iss, sub, refused) in &cases {
        let token = actor_token(iss, sub);
        let got = h
            .post(
                &[
                    ("grant_type", EXCHANGE),
                    ("subject_token", &root),
                    ("subject_token_type", JWT),
                    ("scope", "tickets:read_ticket"),
                    ("actor_token", &token),
                    ("actor_token_type", JWT),
                ],
                &[],
            )
            .await;
        assert_eq!(
            got.1["error_description"] == "actor_token_unmapped_subject",
            *refused,
            "exchange {sub}: {}",
            got.1
        );
    }
}

/// The workloads of an entry are counted in a table of the entry's own: `rate_limit_max_keys`
/// divided among the entries. One entry's workloads, however many, fill only its own part:
/// the `[[agents]]` (here the platform client) and the other entry's workloads still get in.
#[tokio::test]
async fn one_entrys_workloads_fill_only_its_own_table() {
    let other = Wip::start().await;
    let h = Harness::start(|_, cfg| {
        cfg.limits.token_requests_per_minute = 5;
        cfg.limits.rate_limit_max_keys = 100;
        let mut e = other.entry();
        e.subject_prefix = "wag/other/".into();
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform".into());
        cfg.wag_issuers.push(e);
    })
    .await;
    // 100 keys for two entries: 50 each.
    for i in 0..50 {
        let sub = format!("w{i}");
        assert_eq!(h.read(&h.wip.wag(&sub)).await.0, StatusCode::OK, "{sub}");
    }
    let got = h.read(&h.wip.wag("w50")).await;
    assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
    // A workload already in the table goes on.
    assert_eq!(h.read(&h.wip.wag("w0")).await.0, StatusCode::OK);
    for sub in ["x", "y"] {
        let wag = other.wag(sub);
        let got = h
            .post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                ],
                &[basic("platform")],
            )
            .await;
        assert_eq!(got.0, StatusCode::OK, "{sub}: {}", got.1);
    }
}

/// A WAG used before is refused as a replay before its workload is counted, so a caller
/// holding a used WAG cannot spend the workload's minute; and the request is not taken as
/// authenticated, so in "none" mode it counts against its peer address.
#[tokio::test]
async fn a_replayed_wag_does_not_spend_the_workloads_minute() {
    let h = Harness::start(|_, cfg| cfg.limits.token_requests_per_minute = 2).await;
    let wag = h.wip.wag("a");
    assert_eq!(h.read(&wag).await.0, StatusCode::OK);
    for _ in 0..3 {
        let got = h.read(&wag).await;
        assert_eq!(code(&got), (400, "invalid_grant", "replayed"));
    }
    assert_eq!(h.read(&h.wip.wag("a")).await.0, StatusCode::OK);

    let h = Harness::start(|_, cfg| cfg.limits.token_unauthenticated_requests_per_minute = 1).await;
    let wag = h.wip.wag("a");
    assert_eq!(h.read(&wag).await.0, StatusCode::OK);
    let got = h.read(&wag).await;
    assert_eq!(code(&got), (400, "invalid_grant", "replayed"));
    let got = h.read(&h.wip.wag("b")).await;
    assert_eq!(got.0, StatusCode::TOO_MANY_REQUESTS, "{}", got.1);
}

/// `resource` alone asks for the ceiling cut down to its servers; a request that also has a
/// `scope` or `authorization_details` member asking for nothing is refused, as on the other
/// intake paths, whatever that member holds.
#[tokio::test]
async fn only_a_bare_resource_asks_for_the_cut_down_ceiling() {
    let h = Harness::start(|_, _| {}).await;
    let json_post = |body: Value| {
        let h = &h;
        async move {
            let resp = h
                .client
                .post(h.server.url("/token"))
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            (status, resp.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let base =
        |wag: String| json!({"grant_type": JWT_BEARER, "assertion": wag, "resource": TICKETS});
    let mut cases = Vec::new();
    let mut b = base(h.wip.wag("a"));
    b["scope"] = "tickets:read_ticket".into();
    cases.push(("json scope", b));
    let mut b = base(h.wip.wag("a"));
    b["authorization_details"] = json!([{"type": "other",
        "capabilities": [{"server": "tickets", "tool": "read_ticket"}]}]);
    cases.push(("other type", b));
    let mut b = base(h.wip.wag("a"));
    b["authorization_details"] = json!([]);
    cases.push(("empty details", b));
    for (what, body) in cases {
        let got = json_post(body).await;
        assert_eq!(
            code(&got),
            (400, "invalid_request", "no_capabilities_requested"),
            "{what}: {}",
            got.1
        );
    }
    let wag = h.wip.wag("a");
    let got = h
        .redeem(&wag, &[("resource", TICKETS), ("scope", "")])
        .await;
    assert_eq!(
        code(&got),
        (400, "invalid_request", "no_capabilities_requested"),
        "form scope="
    );
    // Nothing was used up: the same WAG, with resource alone, gets its token.
    let got = json_post(base(wag)).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// In "platform" mode the refusals that need only the request and the WAG's payload come
/// before the platform client's assertion is recorded: the same assertion works with the
/// request corrected. An `actor` that is not the named workload is refused the same way.
#[tokio::test]
async fn platform_refusals_before_the_assertion_is_used_r24() {
    let pkey = Key::new("platform-key");
    let pjwks = json!({"keys": [pkey.jwk()]}).to_string();
    let h = Harness::start(|_, cfg| {
        cfg.agents
            .push(AgentConfig::with_jwks("platform-jwt", pjwks.clone()));
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform-jwt".into());
    })
    .await;
    let assertion = pkey.sign(
        Some("JWT"),
        &json!({"iss": "platform-jwt", "sub": "platform-jwt", "aud": BASE, "iat": now(),
                "exp": now() + 60, "jti": uuid::Uuid::new_v4().to_string()}),
    );
    let send = |wag: String, extra: Vec<(&'static str, String)>| {
        let (h, assertion) = (&h, assertion.clone());
        async move {
            let mut pairs: Vec<(&str, String)> = vec![
                ("grant_type", JWT_BEARER.into()),
                ("assertion", wag),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ),
                ("client_assertion", assertion),
            ];
            pairs.extend(extra);
            let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            h.post(&pairs, &[]).await
        }
    };
    let scope = || vec![("scope", "tickets:read_ticket".to_string())];
    let refusals = [
        (
            h.wip.wag_with(|c| c["cnf"] = json!({"jkt": "x"})),
            scope(),
            "wag_cnf_unsupported",
        ),
        (
            h.wip.wag_with(|c| c["scope"] = "x".into()),
            scope(),
            "wag_scope_unsupported",
        ),
        (h.wip.wag("a"), vec![], "no_capabilities_requested"),
        (
            h.wip.wag("a"),
            vec![
                ("scope", "tickets:read_ticket".to_string()),
                ("actor", format!("{PREFIX}b")),
            ],
            "actor_mismatch",
        ),
        (
            h.wip.wag("a"),
            vec![
                ("scope", "tickets:read_ticket".to_string()),
                ("actor_token", "x.y.z".to_string()),
                ("actor_token_type", JWT.to_string()),
            ],
            "actor_token_not_accepted",
        ),
    ];
    for (wag, extra, says) in refusals {
        let got = send(wag, extra).await;
        assert_eq!(got.1["error_description"], says, "{}", got.1);
    }
    let mut ok = scope();
    ok.push(("actor", format!("{PREFIX}a")));
    let got = send(h.wip.wag("a"), ok).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let got = send(h.wip.wag("b"), scope()).await;
    assert_eq!(
        got.1["error_description"], "client_assertion_replayed",
        "{}",
        got.1
    );
}

/// In "none" mode a request carries no client credential, so on a full per-peer table it is
/// refused before any work, as every request without one is (SR-109), however good its WAG:
/// the reason the config reference recommends "platform" where untrusted callers can reach
/// the server. The same WAG with the platform's credentials goes on.
#[tokio::test]
async fn on_a_full_peer_table_none_mode_is_refused() {
    use axum::extract::ConnectInfo;
    use tower::ServiceExt as _;
    let wip = Wip::start().await;
    let ups = upstreams().await;
    let dir = tempfile::tempdir().unwrap();
    let mut platform = wip.entry();
    platform.issuer = format!("{}/platform", wip.issuer);
    platform.subject_prefix = "wag/platform/".into();
    platform.client_auth = WagClientAuth::Platform;
    platform.platform_client = Some("platform".into());
    let mut cfg = config(dir.path(), &ups, vec![wip.entry(), platform]);
    cfg.limits.token_unauthenticated_requests_per_minute = 2;
    cfg.limits.rate_limit_max_keys = 100;
    let (router, _state) = attenuo_server::build(&cfg).unwrap();
    let send = |peer: [u8; 4], wag: String, creds: bool| {
        let router = router.clone();
        async move {
            let body = serde_urlencoded::to_string([
                ("grant_type", JWT_BEARER),
                ("assertion", &wag),
                ("scope", "tickets:read_ticket"),
            ])
            .unwrap();
            let mut req = axum::http::Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded");
            if creds {
                let (k, v) = basic("platform");
                req = req.header(k, v);
            }
            let mut req = req.body(axum::body::Body::from(body)).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(std::net::SocketAddr::from((peer, 40000))));
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };
    // Before the flood a good WAG is served (and not counted against its peer).
    assert_eq!(send([192, 0, 2, 1], wip.wag("a"), false).await.0, 200);
    let forged = Key::new("wip-1").sign(Some(WAG_TYP), &wip.claims("x"));
    for i in 0..100u8 {
        let got = send([198, 51, 100, i], forged.clone(), false).await;
        assert_eq!(got.0, 400, "{}", got.1);
    }
    let hits = wip.hits();
    let got = send([192, 0, 2, 2], wip.wag("b"), false).await;
    assert_eq!(
        (got.0, got.1["code"].as_str()),
        (429, Some("rate_limited")),
        "{}",
        got.1
    );
    assert_eq!(wip.hits(), hits);
    let mut claims = wip.claims("c");
    claims["iss"] = format!("{}/platform", wip.issuer).into();
    let platform_wag = wip.key.sign(Some(WAG_TYP), &claims);
    let got = send([192, 0, 2, 3], platform_wag, true).await;
    assert_eq!(got.0, 200, "{}", got.1);
}

/// `[limits] token_requests_per_minute`: the workload is counted once its WAG verifies.
#[tokio::test]
async fn the_workload_is_rate_limited() {
    let h = Harness::start(|_, cfg| cfg.limits.token_requests_per_minute = 1).await;
    assert_eq!(h.read(&h.wip.wag("a")).await.0, StatusCode::OK);
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
    assert_eq!(h.read(&h.wip.wag("b")).await.0, StatusCode::OK);
}

/// In "platform" mode the platform client is counted when it authenticates, before the WAG is
/// verified: over its limit, even a WAG that would fail verification gets `429`.
#[tokio::test]
async fn the_platform_client_is_rate_limited_before_the_wag_is_verified() {
    let h = Harness::start(|_, cfg| {
        cfg.limits.token_requests_per_minute = 1;
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform".into());
    })
    .await;
    let h = &h;
    let post = |wag: String| async move {
        h.post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &wag),
                ("scope", "tickets:read_ticket"),
            ],
            &[basic("platform")],
        )
        .await
    };
    assert_eq!(post(h.wip.wag("a")).await.0, StatusCode::OK);
    let forged = Key::new("wip-1").sign(Some(WAG_TYP), &h.wip.claims("b"));
    assert_eq!(
        code(&post(forged).await),
        (429, "rate_limited", "rate_limited")
    );
    assert_eq!(h.wip.hits(), 1);
}

/// In "none" mode a WAG request counts against its peer address until the WAG verifies: one
/// that verifies is not counted there; one that fails is, and a peer over its limit is
/// refused before the next WAG is read or a key fetched.
#[tokio::test]
async fn a_failed_wag_counts_against_the_peer() {
    let h = Harness::start(|_, cfg| cfg.limits.token_unauthenticated_requests_per_minute = 1).await;
    for sub in ["a", "b"] {
        assert_eq!(h.read(&h.wip.wag(sub)).await.0, StatusCode::OK);
    }
    let forged = Key::new("wip-1").sign(Some(WAG_TYP), &h.wip.claims("c"));
    assert_eq!(
        code(&h.read(&forged).await),
        (400, "invalid_grant", "bad_signature")
    );
    let hits = h.wip.hits();
    let got = h.read(&h.wip.wag("d")).await;
    assert_eq!(got.0, StatusCode::TOO_MANY_REQUESTS, "{}", got.1);
    assert_eq!(h.wip.hits(), hits);
    assert_eq!(h.roots().await.len(), 2);
}

/// A made-up `kid` costs the WIP's real keys nothing: a refetch for it that fails keeps the
/// keys still within their TTL, and a second made-up `kid` within the refetch floor fetches
/// nothing.
#[tokio::test]
async fn a_made_up_kid_does_not_cost_the_real_keys() {
    let h = Harness::start(|_, _| {}).await;
    assert_eq!(h.read(&h.wip.wag("a")).await.0, StatusCode::OK);
    assert_eq!(h.wip.hits(), 1);
    h.wip.down.store(true, Ordering::SeqCst);
    let made_up = Key::new("made-up").sign(Some(WAG_TYP), &h.wip.claims("b"));
    let got = h.read(&made_up).await;
    assert_eq!(got.0, StatusCode::SERVICE_UNAVAILABLE, "{}", got.1);
    assert_eq!(h.wip.hits(), 2);
    // The real key still works, without a fetch.
    assert_eq!(h.read(&h.wip.wag("c")).await.0, StatusCode::OK);
    let other = Key::new("other").sign(Some(WAG_TYP), &h.wip.claims("d"));
    assert_eq!(
        code(&h.read(&other).await),
        (400, "invalid_grant", "unknown_kid")
    );
    assert_eq!(h.wip.hits(), 2);
}

/// The token's lifetime is at most `[issuer] default_ttl_seconds`, even when the entry's cap
/// is above it.
#[tokio::test]
async fn the_default_ttl_bounds_the_token_too() {
    let h = Harness::start(|_, cfg| {
        cfg.issuer.default_ttl_seconds = 60;
        cfg.wag_issuers[0].max_token_ttl_seconds = 3600;
    })
    .await;
    let got = h
        .redeem(
            &h.wip.wag("a"),
            &[
                ("scope", "tickets:read_ticket"),
                ("requested_ttl_seconds", "3600"),
            ],
        )
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let e = got.1["expires_in"].as_u64().unwrap();
    assert!(e <= 60, "{e}");
}

/// `[issuer] max_ttl_seconds` composes with the entry's cap: the lowest bound wins, and a
/// higher `max_ttl_seconds` does not lengthen the token past the default or the entry's cap.
#[tokio::test]
async fn max_ttl_composes_with_the_entry_cap() {
    async fn ask(h: &Harness) -> u64 {
        let got = h
            .redeem(
                &h.wip.wag("a"),
                &[
                    ("scope", "tickets:read_ticket"),
                    ("requested_ttl_seconds", "3600"),
                ],
            )
            .await;
        assert_eq!(got.0, StatusCode::OK, "{}", got.1);
        got.1["expires_in"].as_u64().unwrap()
    }
    // The entry's cap is the lowest.
    let h = Harness::start(|_, cfg| {
        cfg.issuer.default_ttl_seconds = 200;
        cfg.issuer.max_ttl_seconds = Some(3600);
        cfg.wag_issuers[0].max_token_ttl_seconds = 40;
    })
    .await;
    assert_eq!(ask(&h).await, 40);
    // The default is the lowest: a larger `max_ttl_seconds` does not lift it.
    let h = Harness::start(|_, cfg| {
        cfg.issuer.default_ttl_seconds = 50;
        cfg.issuer.max_ttl_seconds = Some(3600);
        cfg.wag_issuers[0].max_token_ttl_seconds = 3600;
    })
    .await;
    assert_eq!(ask(&h).await, 50);
}

/// A WAG whose use cannot be recorded mints nothing: 503 `replay_store_unavailable`. The
/// store can still be read, so the request gets past the early read of its marker and fails
/// at the write itself.
#[tokio::test]
async fn a_wag_whose_use_cannot_be_recorded_is_refused() {
    let h = Harness::start(|_, _| {}).await;
    h.state
        .unscoped_leases()
        .with_connection(|c| {
            Ok(c.execute_batch(
                "CREATE TRIGGER refuse_markers BEFORE INSERT ON used_credentials \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )?)
        })
        .unwrap();
    let got = h.read(&h.wip.wag("a")).await;
    assert_eq!(
        code(&got),
        (503, "temporarily_unavailable", "replay_store_unavailable")
    );
    assert!(got.1.get("access_token").is_none(), "{}", got.1);
    assert!(h.roots().await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Refusals after the platform client authenticated, before its assertion is recorded.
// ---------------------------------------------------------------------------------------------

/// A client assertion of `client`, signed by `key`, with a fresh `jti`.
fn client_assertion(key: &Key, client: &str) -> String {
    key.sign(
        Some("JWT"),
        &json!({"iss": client, "sub": client, "aud": BASE, "iat": now(),
                "exp": now() + 60, "jti": uuid::Uuid::new_v4().to_string()}),
    )
}

/// When every entry is "platform", every refusal between the client's authentication and the
/// recording of its assertion answers a used assertion as a replay, uncounted: whoever holds a
/// used assertion learns nothing about which issuers are trusted, nor which entry a grant
/// names, and spends nothing. An unused assertion is not recorded by such a refusal, and the
/// client is counted; so is a client that is no entry's platform.
#[tokio::test]
async fn a_used_platform_assertion_learns_nothing_and_spends_nothing() {
    let pkey = Key::new("platform-key");
    let pjwks = json!({"keys": [pkey.jwk()]}).to_string();
    let h = Harness::start(|wip, cfg| {
        cfg.limits.token_requests_per_minute = 2;
        cfg.agents
            .push(AgentConfig::with_jwks("platform-jwt", pjwks.clone()));
        cfg.agents
            .push(AgentConfig::with_jwks("second-jwt", pjwks.clone()));
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform-jwt".into());
        let mut second = wip.entry();
        second.issuer = format!("{}/second", wip.issuer);
        second.subject_prefix = "wag/second/".into();
        second.client_auth = WagClientAuth::Platform;
        second.platform_client = Some("second-jwt".into());
        cfg.wag_issuers.push(second);
    })
    .await;
    let send = |wag: String, assertion: String| {
        let h = &h;
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", &assertion),
                ],
                &[],
            )
            .await
        }
    };
    let used = client_assertion(&pkey, "platform-jwt");
    let got = send(h.wip.wag("a"), used.clone()).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let stranger = h
        .wip
        .wag_with(|c| c["iss"] = "https://stranger.example".into());
    let second = h
        .wip
        .wag_with(|c| c["iss"] = format!("{}/second", h.wip.issuer).into());
    let cnf = h.wip.wag_with(|c| c["cnf"] = json!({"jkt": "x"}));
    for (what, wag) in [
        ("an untrusted issuer", stranger.clone()),
        ("another entry's grant", second),
        ("a cnf claim", cnf),
    ] {
        let got = send(wag, used.clone()).await;
        assert_eq!(
            code(&got),
            (401, "invalid_client", "client_assertion_replayed"),
            "{what}"
        );
    }
    // Nor a DPoP proof the server would refuse, checked before the assertion is recorded.
    let got = h
        .post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &h.wip.wag("a")),
                ("scope", "tickets:read_ticket"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &used),
            ],
            &[("DPoP", "not-a-proof".to_string())],
        )
        .await;
    assert_eq!(
        code(&got),
        (401, "invalid_client", "client_assertion_replayed"),
        "a refused proof"
    );
    // Not counted: one more request is still under the limit of 2, and is counted.
    let got = send(stranger, client_assertion(&pkey, "platform-jwt")).await;
    assert_eq!(code(&got), (400, "invalid_grant", "untrusted_issuer"));
    let got = send(h.wip.wag("b"), client_assertion(&pkey, "platform-jwt")).await;
    assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
    // A client that is no entry's platform is counted when refused.
    for _ in 0..2 {
        let got = h.bearer(h.wip.wag("c"), true).await;
        assert_eq!(code(&got), (401, "invalid_client", "wag_platform_mismatch"));
    }
    let got = h.bearer(h.wip.wag("c"), true).await;
    assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
}

/// A used platform assertion sent with a request refused before it is recorded (a `scope`
/// claim, here) is answered as a replay and not counted; an unused one is counted.
#[tokio::test]
async fn an_early_refusal_counts_the_platform_once_and_never_a_replay() {
    let pkey = Key::new("platform-key");
    let pjwks = json!({"keys": [pkey.jwk()]}).to_string();
    let h = Harness::start(|_, cfg| {
        cfg.limits.token_requests_per_minute = 2;
        cfg.agents
            .push(AgentConfig::with_jwks("platform-jwt", pjwks.clone()));
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform-jwt".into());
    })
    .await;
    let send = |wag: String, assertion: String| {
        let h = &h;
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", &assertion),
                ],
                &[],
            )
            .await
        }
    };
    let used = client_assertion(&pkey, "platform-jwt");
    assert_eq!(send(h.wip.wag("a"), used.clone()).await.0, StatusCode::OK);
    let scoped = || h.wip.wag_with(|c| c["scope"] = "x".into());
    for _ in 0..3 {
        let got = send(scoped(), used.clone()).await;
        assert_eq!(
            code(&got),
            (401, "invalid_client", "client_assertion_replayed")
        );
    }
    let got = send(scoped(), client_assertion(&pkey, "platform-jwt")).await;
    assert_eq!(code(&got), (400, "invalid_grant", "wag_scope_unsupported"));
    let got = send(scoped(), client_assertion(&pkey, "platform-jwt")).await;
    assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
}

// ---------------------------------------------------------------------------------------------
// The grant's scope through [wag_issuers.scopes] (R21), require_dpop, the entry's rate limit
// (R25) and the metadata (R27).
// ---------------------------------------------------------------------------------------------

/// The scope map of the tests: `read` and `comment` inside the ceiling, `all` = `*:*`, `logs`
/// outside it.
fn scope_map() -> BTreeMap<String, Vec<CapSpec>> {
    BTreeMap::from([
        ("read".into(), vec![CapSpec::Short("tickets:read_*".into())]),
        (
            "comment".into(),
            vec![CapSpec::Short("tickets:add_comment".into())],
        ),
        ("all".into(), vec![CapSpec::Short("*:*".into())]),
        ("logs".into(), vec![CapSpec::Short("logs:query".into())]),
    ])
}

/// R21 with a scope map: the grant's scopes narrow the ceiling, a scope mapped to more than
/// the entry allows adds nothing, a scope the map does not hold refuses the grant whole, and
/// scopes that leave nothing are `wag_ceiling_empty`. A refusal
/// uses nothing up (R17). The record names the scopes that narrowed.
#[tokio::test]
async fn the_grant_scope_narrows_the_ceiling_r21() {
    let h = Harness::start(|_, cfg| cfg.wag_issuers[0].scopes = Some(scope_map())).await;
    let unmapped = h.wip.wag_with(|c| c["scope"] = "read other".into());
    let got = h.read(&unmapped).await;
    assert_eq!(code(&got), (400, "invalid_scope", "wag_scope_unmapped"));
    for bad in [json!(""), json!("read  comment"), json!(["read"])] {
        let got = h.read(&h.wip.wag_with(|c| c["scope"] = bad.clone())).await;
        assert_eq!(
            code(&got),
            (400, "invalid_grant", "wag_scope_invalid"),
            "{bad}"
        );
    }
    // In "none" mode, once the grant verifies (`payload_refusals_wait_for_the_signature`).
    assert_eq!(h.wip.hits(), 1);
    let empty = h.wip.wag_with(|c| c["scope"] = "logs".into());
    let got = h.read(&empty).await;
    assert_eq!(code(&got), (400, "invalid_scope", "wag_ceiling_empty"));

    let read = h.wip.wag_with(|c| c["scope"] = "read".into());
    let got = h.redeem(&read, &[("scope", "tickets:add_comment")]).await;
    assert_eq!(
        code(&got),
        (400, "invalid_scope", "scope_exceeds_wag_ceiling")
    );
    // `*:*` adds nothing to the entry's ceiling.
    let all = h.wip.wag_with(|c| c["scope"] = "all".into());
    let got = h.redeem(&all, &[("scope", "logs:query")]).await;
    assert_eq!(
        code(&got),
        (400, "invalid_scope", "scope_exceeds_wag_ceiling")
    );
    let got = h.redeem(&all, &[("scope", "tickets:add_comment")]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    // The refused WAG works for what its scope allows; resource alone asks for the scope's
    // part of the ceiling.
    let got = h.redeem(&read, &[("resource", TICKETS)]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    let chain = h.chain(got.1["access_token"].as_str().unwrap());
    let caps: Vec<String> = chain.hops[0]
        .capabilities
        .iter()
        .map(|c| format!("{}:{}", c.server, c.tool))
        .collect();
    assert_eq!(caps, ["tickets:read_*"]);
    let roots = h.roots().await;
    assert_args(
        &roots[1]["record"],
        json!({"agent": format!("{PREFIX}agent-1"), "requested": chain.hops[0].capabilities,
               "credential": "wag", "idp": h.wip.issuer, "agent_auth": "wag",
               "dpop_bound": false, "resources": [TICKETS],
               "wag": {"profile": PROFILE, "sub": "agent-1", "scopes": ["read"]}}),
    );
    let both = h.wip.wag_with(|c| c["scope"] = "comment read".into());
    let got = h.redeem(&both, &[("resource", LOGS)]).await;
    assert_eq!(code(&got), (400, "invalid_target", "wag_ceiling_empty"));
    // Without a map the claim stays refused (`a_scope_claim_is_refused`).
}

/// A limit of a mapped scope is one budget, even over two capabilities of the ceiling that
/// each have a lower limit of their own.
#[tokio::test]
async fn a_scope_limit_is_one_budget() {
    use attenuo_core::{Capability, Limits};
    let limited = |tool: &str, calls: u64| {
        CapSpec::Full(Capability::new("tickets", tool).with_limits(Limits {
            calls: Some(calls),
            ..Limits::default()
        }))
    };
    let h = Harness::start(|_, cfg| {
        let e = &mut cfg.wag_issuers[0];
        e.capabilities = vec![limited("read_ticket", 3), limited("add_comment", 3)];
        e.scopes = Some(BTreeMap::from([(
            "budget".to_string(),
            vec![limited("*", 5)],
        )]));
    })
    .await;
    let wag = h.wip.wag_with(|c| c["scope"] = "budget".into());
    let got = h
        .redeem(
            &wag,
            &[("scope", "tickets:read_ticket tickets:add_comment")],
        )
        .await;
    assert_eq!(code(&got), (400, "invalid_scope", "limit_split_at_root"));
    let got = h.redeem(&wag, &[("scope", "tickets:read_ticket")]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// `require_dpop`: a request without a DPoP proof is refused before anything is used up
/// (R17), and with one the token is bound to its key.
#[tokio::test]
async fn require_dpop_binds_every_token() {
    let h = Harness::start(|_, cfg| cfg.wag_issuers[0].require_dpop = true).await;
    let wag = h.wip.wag("a");
    let got = h.read(&wag).await;
    assert_eq!(code(&got), (400, "invalid_request", "wag_dpop_required"));
    let key = DpopKey::generate().unwrap();
    let with_proof = |wag: String, proof: String| {
        let h = &h;
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                ],
                &[("DPoP", proof)],
            )
            .await
        }
    };
    // An invalid proof is refused, and uses the grant up no more than a missing one: a proof
    // for another URL, then a proof used before.
    let elsewhere = key.proof(
        "POST",
        &format!("{BASE}/other"),
        None,
        OffsetDateTime::now_utc(),
    );
    let got = with_proof(wag.clone(), elsewhere).await;
    assert_eq!(
        code(&got),
        (401, "invalid_dpop_proof", "invalid_dpop_proof")
    );
    let proof = key.proof(
        "POST",
        &format!("{BASE}/token"),
        None,
        OffsetDateTime::now_utc(),
    );
    let got = with_proof(wag.clone(), proof.clone()).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
    assert_eq!(got.1["token_type"], "DPoP");
    // The token is bound to the proof's key.
    let token = got.1["access_token"].as_str().unwrap();
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_ignoring_resources(token, OffsetDateTime::now_utc())
        .unwrap()
        .claims;
    assert_eq!(
        claims.cnf.as_ref().and_then(|c| c.key_thumbprint()),
        Some(key.thumbprint())
    );
    let roots = h.roots().await;
    assert_eq!(roots[0]["record"]["dpop_bound"], true, "{}", roots[0]);
    // The same proof again, with a fresh grant: refused, and the grant is not used up.
    let fresh = h.wip.wag("b");
    let got = with_proof(fresh.clone(), proof).await;
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{}", got.1);
    assert_eq!(h.roots().await.len(), 1);
    let again = key.proof(
        "POST",
        &format!("{BASE}/token"),
        None,
        OffsetDateTime::now_utc(),
    );
    let got = with_proof(fresh, again).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// R25: `requests_per_minute` holds the whole entry, whatever `sub` each grant names, and
/// refuses with `wag_rate_limited`; another entry goes on.
#[tokio::test]
async fn the_entry_rate_limit_holds_every_workload_r25() {
    let h = Harness::start(|wip, cfg| {
        cfg.wag_issuers[0].requests_per_minute = 3;
        let mut b = wip.entry();
        b.issuer = format!("{}/second", wip.issuer);
        b.subject_prefix = "second/".into();
        cfg.wag_issuers.push(b);
    })
    .await;
    for sub in ["a", "b", "c"] {
        assert_eq!(h.read(&h.wip.wag(sub)).await.0, StatusCode::OK, "{sub}");
    }
    let held = h.wip.wag("d");
    let got = h.read(&held).await;
    assert_eq!(code(&got), (429, "rate_limited", "wag_rate_limited"));
    let other = h
        .wip
        .wag_with(|c| c["iss"] = format!("{}/second", h.wip.issuer).into());
    assert_eq!(h.read(&other).await.0, StatusCode::OK);
    // That the refused grant is not used up is checked in `src/idp/wag_tests.rs`, which can
    // read the replay store.
}

/// A workload over `[limits] token_requests_per_minute` is refused without counting its
/// entry: one holder of a valid grant cannot use up the entry's minute for the other
/// workloads. A workload under its own limit is counted by the entry, and an entry at its
/// limit refuses it, with `Retry-After`.
#[tokio::test]
async fn an_over_limit_workload_does_not_count_the_entry_r25() {
    let h = Harness::start(|_, cfg| {
        cfg.limits.token_requests_per_minute = 1;
        cfg.wag_issuers[0].requests_per_minute = 2;
    })
    .await;
    assert_eq!(h.read(&h.wip.wag("a")).await.0, StatusCode::OK);
    for _ in 0..3 {
        let got = h.read(&h.wip.wag("a")).await;
        assert_eq!(code(&got), (429, "rate_limited", "rate_limited"));
    }
    assert_eq!(h.read(&h.wip.wag("b")).await.0, StatusCode::OK);
    let (status, headers, body) = h
        .post_with_headers(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &h.wip.wag("c")),
                ("scope", "tickets:read_ticket"),
            ],
            &[],
        )
        .await;
    assert_eq!(
        code(&(status, body)),
        (429, "rate_limited", "wag_rate_limited")
    );
    let retry: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
}

/// Forged grants, and grants used before, are refused before the entry's
/// `requests_per_minute` is counted: they cannot use up the entry's minute.
#[tokio::test]
async fn forged_and_used_grants_do_not_count_the_entry_r25() {
    let h = Harness::start(|_, cfg| cfg.wag_issuers[0].requests_per_minute = 2).await;
    let used = h.wip.wag("a");
    assert_eq!(h.read(&used).await.0, StatusCode::OK);
    for i in 0..3 {
        let forged = Key::new("wip-1").sign(Some(WAG_TYP), &h.wip.claims(&format!("f{i}")));
        assert_eq!(
            code(&h.read(&forged).await),
            (400, "invalid_grant", "bad_signature")
        );
        assert_eq!(
            code(&h.read(&used).await),
            (400, "invalid_grant", "replayed")
        );
    }
    assert_eq!(h.read(&h.wip.wag("b")).await.0, StatusCode::OK);
    let got = h.read(&h.wip.wag("c")).await;
    assert_eq!(code(&got), (429, "rate_limited", "wag_rate_limited"));
}

/// In "none" mode the refusals read from a grant's payload wait for its signature: a caller
/// without a valid grant learns nothing of the entry's scope map or `require_dpop`, only that
/// its grant does not verify. Once it verifies, they come before anything is counted. In
/// "platform" mode they come before the key fetch, to the authenticated platform alone.
#[tokio::test]
async fn payload_refusals_wait_for_the_signature() {
    let h = Harness::start(|_, cfg| {
        cfg.wag_issuers[0].scopes = Some(scope_map());
        cfg.wag_issuers[0].require_dpop = true;
        cfg.wag_issuers[0].requests_per_minute = 1;
    })
    .await;
    let forger = Key::new("wip-1");
    let forged = |edit: &dyn Fn(&mut Value)| {
        let mut c = h.wip.claims("x");
        edit(&mut c);
        forger.sign(Some(WAG_TYP), &c)
    };
    for (what, wag) in [
        ("unmapped scope", forged(&|c| c["scope"] = "other".into())),
        ("mapped scope", forged(&|c| c["scope"] = "read".into())),
        ("no DPoP proof", forged(&|_| {})),
        ("a cnf claim", forged(&|c| c["cnf"] = json!({"jkt": "x"}))),
    ] {
        assert_eq!(
            code(&h.read(&wag).await),
            (400, "invalid_grant", "bad_signature"),
            "{what}"
        );
    }
    let real = h.wip.wag_with(|c| c["scope"] = "other".into());
    assert_eq!(
        code(&h.read(&real).await),
        (400, "invalid_scope", "wag_scope_unmapped")
    );
    let real = h.wip.wag_with(|c| c["scope"] = "read".into());
    assert_eq!(
        code(&h.read(&real).await),
        (400, "invalid_request", "wag_dpop_required")
    );
    // None of these counted the entry: its one request a minute is still there.
    let key = DpopKey::generate().unwrap();
    let proof = key.proof(
        "POST",
        &format!("{BASE}/token"),
        None,
        OffsetDateTime::now_utc(),
    );
    let got = h
        .post(
            &[
                ("grant_type", JWT_BEARER),
                ("assertion", &real),
                ("scope", "tickets:read_ticket"),
            ],
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    // "platform": refused before any key fetch.
    let h = Harness::start(|_, cfg| {
        let e = &mut cfg.wag_issuers[0];
        e.scopes = Some(scope_map());
        e.require_dpop = true;
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform".into());
    })
    .await;
    let post = |wag: String| {
        let h = &h;
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                ],
                &[basic("platform")],
            )
            .await
        }
    };
    let got = post(h.wip.wag_with(|c| c["scope"] = "other".into())).await;
    assert_eq!(code(&got), (400, "invalid_scope", "wag_scope_unmapped"));
    let got = post(h.wip.wag("a")).await;
    assert_eq!(code(&got), (400, "invalid_request", "wag_dpop_required"));
    assert_eq!(h.wip.hits(), 0);
}

/// With `[token] dpop_nonce = "required"` the first proof, without a nonce, is refused before
/// the entry and the workload are counted: the round trip counts them once.
#[tokio::test]
async fn the_nonce_round_trip_counts_once() {
    let h = Harness::start(|_, cfg| {
        cfg.token.dpop_nonce = attenuo_server::config::DpopNonceMode::Required;
        cfg.limits.token_requests_per_minute = 1;
        cfg.wag_issuers[0].requests_per_minute = 1;
    })
    .await;
    let key = DpopKey::generate().unwrap();
    let wag = h.wip.wag("a");
    let send = |proof: String| {
        let (h, wag) = (&h, wag.clone());
        async move {
            h.post_with_headers(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                ],
                &[("DPoP", proof)],
            )
            .await
        }
    };
    let url = format!("{BASE}/token");
    let (status, headers, body) =
        send(key.proof("POST", &url, None, OffsetDateTime::now_utc())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "use_dpop_nonce", "{body}");
    let nonce = headers["dpop-nonce"].to_str().unwrap().to_owned();
    let proof = key.proof_with_nonce("POST", &url, None, Some(&nonce), OffsetDateTime::now_utc());
    let (status, _, body) = send(proof).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A malformed or doubled `DPoP` header is refused, and uses nothing up: the same grant works
/// with one good header. In "platform" mode a used client assertion sent with it is answered
/// as a replay.
#[tokio::test]
async fn a_bad_dpop_header_uses_nothing_up() {
    let h = Harness::start(|_, _| {}).await;
    let key = DpopKey::generate().unwrap();
    let url = format!("{BASE}/token");
    let wag = h.wip.wag("a");
    let pairs = [
        ("grant_type", JWT_BEARER),
        ("assertion", wag.as_str()),
        ("scope", "tickets:read_ticket"),
    ];
    let now = OffsetDateTime::now_utc;
    for headers in [
        vec![
            ("DPoP", key.proof("POST", &url, None, now())),
            ("DPoP", key.proof("POST", &url, None, now())),
        ],
        vec![("DPoP", "not-a-proof".to_string())],
    ] {
        let got = h.post(&pairs, &headers).await;
        assert_eq!(
            code(&got),
            (401, "invalid_dpop_proof", "invalid_dpop_proof")
        );
    }
    let got = h
        .post(&pairs, &[("DPoP", key.proof("POST", &url, None, now()))])
        .await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);

    let pkey = Key::new("platform-key");
    let pjwks = json!({"keys": [pkey.jwk()]}).to_string();
    let h = Harness::start(|_, cfg| {
        cfg.agents
            .push(AgentConfig::with_jwks("platform-jwt", pjwks.clone()));
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform-jwt".into());
    })
    .await;
    let used = client_assertion(&pkey, "platform-jwt");
    let send = |wag: String, headers: Vec<(&'static str, String)>| {
        let (h, used) = (&h, used.clone());
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", &used),
                ],
                &headers,
            )
            .await
        }
    };
    assert_eq!(send(h.wip.wag("a"), vec![]).await.0, StatusCode::OK);
    let doubled = vec![
        ("DPoP", key.proof("POST", &url, None, now())),
        ("DPoP", key.proof("POST", &url, None, now())),
    ];
    let got = send(h.wip.wag("b"), doubled).await;
    assert_eq!(
        code(&got),
        (401, "invalid_client", "client_assertion_replayed")
    );
}

/// A DPoP proof that will be refused, sent with an unused platform assertion, is refused before
/// the assertion is recorded or the platform counted: the same assertion then works.
#[tokio::test]
async fn a_refused_proof_spends_no_platform_assertion() {
    let pkey = Key::new("platform-key");
    let pjwks = json!({"keys": [pkey.jwk()]}).to_string();
    let h = Harness::start(|_, cfg| {
        cfg.limits.token_requests_per_minute = 1;
        cfg.agents
            .push(AgentConfig::with_jwks("platform-jwt", pjwks.clone()));
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform-jwt".into());
    })
    .await;
    let assertion = client_assertion(&pkey, "platform-jwt");
    let wag = h.wip.wag("a");
    let send = |headers: Vec<(&'static str, String)>| {
        let (h, assertion, wag) = (&h, assertion.clone(), wag.clone());
        async move {
            h.post(
                &[
                    ("grant_type", JWT_BEARER),
                    ("assertion", &wag),
                    ("scope", "tickets:read_ticket"),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", &assertion),
                ],
                &headers,
            )
            .await
        }
    };
    let key = DpopKey::generate().unwrap();
    for _ in 0..2 {
        let elsewhere = key.proof(
            "POST",
            &format!("{BASE}/other"),
            None,
            OffsetDateTime::now_utc(),
        );
        let got = send(vec![("DPoP", elsewhere)]).await;
        assert_eq!(
            code(&got),
            (401, "invalid_dpop_proof", "invalid_dpop_proof")
        );
    }
    let got = send(vec![]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.1);
}

/// R27 and draft -02 §8: with an entry, the RFC 8414 document lists the WAG grant profile and
/// the JWT bearer grant, and `none` as a client authentication method for an entry in
/// `"none"` mode; without one it lists none of them (no ID-JAG issuer here either).
#[tokio::test]
async fn the_metadata_lists_the_profile_only_with_an_entry_r27() {
    let doc = |h: &Harness| {
        let url = h.server.url("/.well-known/oauth-authorization-server");
        let client = h.client.clone();
        async move {
            client
                .get(url)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let h = Harness::start(|_, _| {}).await;
    let d = doc(&h).await;
    assert_eq!(
        d["authorization_grant_profiles_supported"],
        json!(["urn:ietf:params:oauth:grant-profile:wag"]),
        "{d}"
    );
    assert!(
        d["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!(JWT_BEARER)),
        "{d}"
    );
    // An entry in "none" mode takes a grant with no client credential.
    let none = json!("none");
    assert!(
        d["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&none),
        "{d}"
    );
    let h = Harness::start(|_, cfg| {
        let e = &mut cfg.wag_issuers[0];
        e.client_auth = WagClientAuth::Platform;
        e.platform_client = Some("platform".into());
    })
    .await;
    let d = doc(&h).await;
    assert!(
        !d["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&none),
        "{d}"
    );
    let h = Harness::start(|_, cfg| cfg.wag_issuers.clear()).await;
    let d = doc(&h).await;
    assert!(
        d.get("authorization_grant_profiles_supported").is_none(),
        "{d}"
    );
    assert_eq!(d["grant_types_supported"], json!([EXCHANGE]), "{d}");
    assert!(
        !d["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&none),
        "{d}"
    );
    // With an ID-JAG issuer as well, both profiles.
    let h = Harness::start(|_, cfg| {
        let mut idp = idp_entry("https://idp.example", None);
        idp.credentials = vec![attenuo_server::config::IdpCredential::IdJag];
        cfg.idps = vec![idp];
    })
    .await;
    let d = doc(&h).await;
    assert_eq!(
        d["authorization_grant_profiles_supported"],
        json!([
            "urn:ietf:params:oauth:grant-profile:id-jag",
            "urn:ietf:params:oauth:grant-profile:wag"
        ]),
        "{d}"
    );
    let grants = d["grant_types_supported"].as_array().unwrap();
    assert_eq!(
        grants.iter().filter(|g| **g == json!(JWT_BEARER)).count(),
        1,
        "{d}"
    );
}
