//! A JWT of one kind is not taken as another (RFC 8725 section 3.11): an approval token, a
//! delegation token and every other type attenuo signs are refused for their header `typ` as an
//! actor token, a client assertion, an ID token, an ID-JAG and a Workload Authorization Grant.
//! A second issuer ([`common::second_issuer`]) signs them. Each test also sends the same claims
//! under a `typ` that fits, so that `typ` alone decides.
//!
//! An approver's ID token is in `approvals.rs`, a console sign-in in
//! `src/console_oidc/flow_tests.rs`.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::{
    ActorTrustConfig, AgentConfig, CapSpec, IdpConfig, RootGrant, SubjectToAgent, WagClientAuth,
    WagIssuerConfig, DEFAULT_IDP_CREDENTIALS,
};
use attenuo_server::Config;
use attenuo_token::client_assertion::{CLIENT_ASSERTION_TYP, CLIENT_ASSERTION_TYPE};
use attenuo_token::jose::SIGNED_TYPES;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::StatusCode;
use serde_json::{json, Value};

use common::second_issuer::{claims, spellings, SecondIssuer};
use common::sha256_hex;

/// `[issuer] issuer` of the server under test.
const ISSUER: &str = "https://attenuo.test";
/// The `iss` of the second issuer, in the role the test gives it.
const WORKLOAD: &str = "https://workload.second.test";
const IDP: &str = "https://idp.second.test";
const WIP: &str = "https://wip.second.test";
const ACTOR_AUD: &str = "attenuo";
const CLIENT_AUD: &str = "attenuo-client";
const ADMIN: &str = "test-admin-token";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

struct Harness {
    second: SecondIssuer,
    server: Spawned,
    _keys: Spawned,
    client: reqwest::Client,
}

impl Harness {
    /// A server that trusts the second issuer's key as an `[[actor_trust]]` issuer, as the key
    /// of the agent `planner`, as an identity provider and as a `[[wag_issuers]]` platform.
    async fn start() -> Self {
        let second = SecondIssuer::new();
        let jwks = json!({ "keys": [second.jwk()] });
        let served = jwks.clone();
        let keys = spawn_router(Router::new().route(
            "/jwks",
            get(move || {
                let k = served.clone();
                async move { Json(k) }
            }),
        ))
        .await
        .unwrap();
        let algs = vec!["EdDSA".to_string()];
        let mut cfg = Config::default();
        cfg.issuer.issuer = ISSUER.into();
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = vec![
            AgentConfig::with_jwks("planner", jwks.to_string()),
            AgentConfig::with_secret_sha256("desk", sha256_hex("desk-secret")),
        ];
        cfg.actor_trust = vec![ActorTrustConfig {
            issuer: Some(WORKLOAD.into()),
            jwks_url: Some(keys.url("/jwks")),
            spiffe_trust_domain: None,
            spiffe_bundle_url: None,
            ca_pem_path: None,
            audience: ACTOR_AUD.into(),
            subject_to_agent: SubjectToAgent::Sub,
            allowed_algs: algs.clone(),
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 0,
            token_types: None,
        }];
        cfg.idps = vec![IdpConfig {
            issuer: IDP.into(),
            audience: String::new(),
            jwks_url: Some(keys.url("/jwks")),
            allowed_algs: algs.clone(),
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            client_ids: [("desk".to_string(), CLIENT_AUD.to_string())].into(),
            tenant: None,
            id_jag_ceiling: None,
            credentials: DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
            ca_pem_path: None,
        }];
        cfg.root_grants = ["planner", "desk"]
            .map(|agent| RootGrant {
                subject: None,
                issuer: IDP.into(),
                agent: agent.into(),
                capabilities: vec![CapSpec::Short("github:*".into())],
                attributes: Default::default(),
                may_act: None,
            })
            .into();
        cfg.wag_issuers = vec![WagIssuerConfig {
            profile: "draft-carleton-workload-authz-grant-02".into(),
            issuer: WIP.into(),
            jwks: None,
            jwks_url: Some(keys.url("/jwks")),
            ca_pem_path: None,
            allowed_algs: algs,
            subject_prefix: "wip/".into(),
            client_auth: WagClientAuth::None,
            platform_client: None,
            tenant_claim: None,
            tenant_value: None,
            capabilities: vec![CapSpec::Short("github:*".into())],
            attribute_claims: vec![],
            max_assertion_lifetime_seconds: 300,
            max_token_ttl_seconds: 300,
            clock_skew_seconds: 60,
            jwks_ttl_seconds: 300,
            scopes: None,
            require_dpop: false,
            requests_per_minute: 0,
        }];
        let (router, _) = attenuo_server::build(&cfg).unwrap();
        Self {
            second,
            server: spawn_router(router).await.unwrap(),
            _keys: keys,
            client: reqwest::Client::new(),
        }
    }

    /// `POST /token` with `body` for `github:read_file`: the status and `error_description`.
    async fn token(&self, mut body: Value) -> (StatusCode, String) {
        body["authorization_details"] = json!([{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}]);
        let resp = self
            .client
            .post(self.server.url("/token"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let v: Value = resp.json().await.unwrap();
        let code = v["error_description"].as_str().unwrap_or_default();
        (status, code.to_owned())
    }

    async fn root(&self) -> String {
        let resp = self
            .client
            .post(self.server.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({"subject": "alice", "issuer": IDP, "agent": "desk",
                          "capabilities": ["github:*"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        v["access_token"].as_str().unwrap().to_owned()
    }

    /// An exchange whose actor `coder` proves itself with `actor_token`.
    async fn as_actor(&self, actor_token: &str) -> (StatusCode, String) {
        self.token(json!({
            "grant_type": EXCHANGE, "subject_token": self.root().await,
            "subject_token_type": JWT, "actor": "coder",
            "actor_token": actor_token, "actor_token_type": JWT,
        }))
        .await
    }

    /// An exchange whose actor `planner` proves itself with `assertion`.
    async fn as_client(&self, assertion: &str) -> (StatusCode, String) {
        self.token(json!({
            "grant_type": EXCHANGE, "subject_token": self.root().await,
            "subject_token_type": JWT, "actor": "planner",
            "client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": assertion,
        }))
        .await
    }

    /// Hop 0 for the agent `desk` with `credential` as a token of the type `kind`.
    async fn as_subject(&self, credential: &str, kind: &str) -> (StatusCode, String) {
        self.token(json!({
            "grant_type": EXCHANGE, "subject_token": credential, "subject_token_type": kind,
            "client_id": "desk", "client_secret": "desk-secret",
        }))
        .await
    }

    /// Hop 0 with `assertion` in a JWT bearer grant, from the agent `desk` when `desk`.
    async fn as_grant(&self, assertion: &str, desk: bool) -> (StatusCode, String) {
        let mut body = json!({"grant_type": JWT_BEARER, "assertion": assertion});
        if desk {
            body["client_id"] = "desk".into();
            body["client_secret"] = "desk-secret".into();
        }
        self.token(body).await
    }

    /// A real approval token and a real delegation token of the second issuer.
    fn real(&self, iss: &str, aud: &str, sub: &str) -> [String; 2] {
        [
            self.second.approval(iss, aud, sub),
            self.second.delegation(iss, aud, sub),
        ]
    }
}

fn refused(code: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, code.to_owned())
}

fn accepted() -> (StatusCode, String) {
    (StatusCode::OK, String::new())
}

#[tokio::test]
async fn no_type_attenuo_signs_is_an_actor_token() {
    let h = Harness::start().await;
    let want = refused("actor_token_typ_mismatch");
    for token in h.real(WORKLOAD, ACTOR_AUD, "coder") {
        assert_eq!(h.as_actor(&token).await, want);
        for typ in SIGNED_TYPES.iter().flat_map(|t| spellings(t)) {
            let token = h.second.retyped(&token, Some(&typ));
            assert_eq!(h.as_actor(&token).await, want, "{typ}");
        }
        // `JWT`, or no `typ`, is accepted. Each token is used once.
        let ok = h.second.retyped(&token, Some("JWT"));
        assert_eq!(h.as_actor(&ok).await, accepted());
    }
    let token = h.second.approval(WORKLOAD, ACTOR_AUD, "coder");
    let ok = h.second.retyped(&token, None);
    assert_eq!(h.as_actor(&ok).await, accepted());
}

#[tokio::test]
async fn no_other_type_attenuo_signs_is_a_client_assertion() {
    let h = Harness::start().await;
    let want = (
        StatusCode::UNAUTHORIZED,
        "client_assertion_malformed".to_owned(),
    );
    // `iss` and `sub` are both the client id, as in an assertion.
    for token in h.real("planner", ISSUER, "planner") {
        assert_eq!(h.as_client(&token).await, want);
        for typ in SIGNED_TYPES.iter().filter(|t| **t != CLIENT_ASSERTION_TYP) {
            for typ in spellings(typ) {
                let token = h.second.retyped(&token, Some(&typ));
                assert_eq!(h.as_client(&token).await, want, "{typ}");
            }
        }
        let ok = h.second.retyped(&token, Some(CLIENT_ASSERTION_TYP));
        assert_eq!(h.as_client(&ok).await, accepted());
    }
    for typ in [
        Some("JWT"),
        Some("application/Client-Authentication+JWT"),
        None,
    ] {
        let token = h.second.approval("planner", ISSUER, "planner");
        let ok = h.second.retyped(&token, typ);
        assert_eq!(h.as_client(&ok).await, accepted(), "{typ:?}");
    }
}

#[tokio::test]
async fn no_type_attenuo_signs_is_an_id_token() {
    let h = Harness::start().await;
    let want = refused("typ_mismatch");
    for token in h.real(IDP, CLIENT_AUD, "alice") {
        assert_eq!(h.as_subject(&token, ID_TOKEN).await, want);
        let unknown = ["vendor+jwt".to_owned()];
        for typ in SIGNED_TYPES
            .iter()
            .flat_map(|t| spellings(t))
            .chain(unknown)
        {
            let token = h.second.retyped(&token, Some(&typ));
            assert_eq!(h.as_subject(&token, ID_TOKEN).await, want, "{typ}");
        }
        let ok = h.second.retyped(&token, Some("JWT"));
        assert_eq!(h.as_subject(&ok, ID_TOKEN).await, accepted());
    }
}

/// The claims an ID-JAG needs, beyond those of an approval token.
fn id_jag_claims(h: &Harness) -> Value {
    let mut c = claims(&h.second.approval(IDP, ISSUER, "alice"));
    c["client_id"] = "desk".into();
    c
}

#[tokio::test]
async fn no_type_attenuo_signs_is_an_id_jag() {
    let h = Harness::start().await;
    let want = refused("typ_mismatch");
    for token in h.real(IDP, ISSUER, "alice") {
        assert_eq!(h.as_subject(&token, ID_JAG).await, want);
        assert_eq!(h.as_grant(&token, true).await, want);
    }
    for typ in SIGNED_TYPES.iter().flat_map(|t| spellings(t)) {
        let token = h.second.sign(Some(&typ), &id_jag_claims(&h));
        assert_eq!(h.as_subject(&token, ID_JAG).await, want, "{typ}");
        assert_eq!(h.as_grant(&token, true).await, want, "{typ}");
    }
    let untyped = h.second.sign(None, &id_jag_claims(&h));
    assert_eq!(h.as_subject(&untyped, ID_JAG).await, want);
    let ok = h.second.sign(Some("oauth-id-jag+jwt"), &id_jag_claims(&h));
    assert_eq!(h.as_subject(&ok, ID_JAG).await, accepted());
}

#[tokio::test]
async fn no_type_attenuo_signs_is_a_workload_authorization_grant() {
    let h = Harness::start().await;
    let want = refused("typ_mismatch");
    let sub = "wip-agent";
    for token in h.real(WIP, ISSUER, sub) {
        assert_eq!(h.as_grant(&token, true).await, want);
        for typ in SIGNED_TYPES.iter().flat_map(|t| spellings(t)) {
            let token = h.second.retyped(&token, Some(&typ));
            assert_eq!(h.as_grant(&token, true).await, want, "{typ}");
        }
        // What is not typed as such a grant is read as an ID-JAG, which needs the agent.
        let missing = (StatusCode::UNAUTHORIZED, "client_auth_missing".to_owned());
        assert_eq!(h.as_grant(&token, false).await, missing);
        let ok = h.second.retyped(&token, Some("oauth-wag+jwt"));
        assert_eq!(h.as_grant(&ok, false).await, accepted());
    }
}
