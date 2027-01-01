//! Actor authentication with an RFC 8693 `actor_token` (`[[actor_trust]]`): a fake SPIRE bundle
//! endpoint (ES256 JWT-SVID keys, `use` = `jwt-svid`) and a fake generic workload issuer
//! (EdDSA, plain JWKS), both on ephemeral ports, in front of the whole server.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::{
    ActorAuth, ActorTrustConfig, AgentConfig, SubjectToAgent, DEFAULT_IDP_ALGS,
};
use attenuo_server::{AppState, Config};
use attenuo_token::jose::SIGNED_TYPES;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey};
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use common::sha256_hex;

const ADMIN: &str = "test-admin-token";
const TRUST_DOMAIN: &str = "example.org";
/// The `aud` actor tokens must carry.
const ACTOR_AUD: &str = "https://attenuo.test";
const WL_ISSUER: &str = "https://workload.test";
/// A second issuer, for the tests of `token_types`, which signs with the same key.
const OTHER_ISSUER: &str = "https://other-workload.test";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const CODER_ID: &str = "spiffe://example.org/ns/agents/sa/coder";

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// A signing key and its public JWK.
struct Key {
    alg: Algorithm,
    kid: String,
    encoding: EncodingKey,
    jwk: Value,
}

impl Key {
    fn es256(kid: &str, usage: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        Self {
            alg: Algorithm::ES256,
            kid: kid.into(),
            encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
            // As a SPIRE bundle publishes it: no `alg`, `use` = `jwt-svid`.
            jwk: json!({
                "kty": "EC", "crv": "P-256", "use": usage, "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..]),
            }),
        }
    }

    fn ed25519(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self {
            alg: Algorithm::EdDSA,
            kid: kid.into(),
            encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
            jwk: json!({
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            }),
        }
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_typed(Some(json!("JWT")), claims)
    }

    /// `claims` signed under the header `typ`, which may be any JSON value, or under none.
    fn sign_typed(&self, typ: Option<Value>, claims: &Value) -> String {
        let mut header = json!({"alg": self.alg, "kid": self.kid});
        if let Some(typ) = typ {
            header["typ"] = typ;
        }
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let input = format!("{}.{}", part(&header), part(claims));
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &self.encoding, self.alg).unwrap();
        format!("{input}.{sig}")
    }
}

/// Serves a SPIFFE bundle at `/bundle` and a plain JWKS at `/jwks`.
struct KeyServer {
    svid: Key,
    workload: Key,
    server: Spawned,
    /// How many times the bundle and the JWKS were fetched, together.
    fetches: Arc<AtomicUsize>,
}

impl KeyServer {
    async fn start() -> Self {
        let svid = Key::es256("svid-1", "jwt-svid");
        // An X.509 root in the same bundle must be ignored for JWT verification.
        let x509 = Key::es256("x509-1", "x509-svid");
        let workload = Key::ed25519("wl-1");
        let bundle = json!({
            "spiffe_sequence": 7, "spiffe_refresh_hint": 300,
            "keys": [x509.jwk, svid.jwk],
        });
        let jwks = json!({ "keys": [workload.jwk] });
        let fetches = Arc::new(AtomicUsize::new(0));
        let serve = |keys: Value| {
            let fetches = fetches.clone();
            get(move || {
                fetches.fetch_add(1, Ordering::SeqCst);
                let keys = keys.clone();
                async move { Json(keys) }
            })
        };
        let app = Router::new()
            .route("/bundle", serve(bundle))
            .route("/jwks", serve(jwks));
        Self {
            svid,
            workload,
            server: spawn_router(app).await.unwrap(),
            fetches,
        }
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    /// A JWT-SVID for `spiffe_id` (no `iss`, as SPIRE issues them by default).
    fn svid(&self, spiffe_id: &str) -> String {
        self.svid.sign(&self.svid_claims(spiffe_id))
    }

    fn svid_claims(&self, spiffe_id: &str) -> Value {
        json!({
            "sub": spiffe_id, "aud": [ACTOR_AUD], "exp": now() + 300, "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
        })
    }

    fn workload_token(&self, sub: &str) -> String {
        self.workload.sign(&self.workload_claims(sub))
    }

    fn workload_claims(&self, sub: &str) -> Value {
        json!({
            "iss": WL_ISSUER, "sub": sub, "aud": ACTOR_AUD, "exp": now() + 300, "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
        })
    }
}

struct Harness {
    keys: KeyServer,
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Harness {
    async fn start(tweak: impl FnOnce(&mut Config)) -> Self {
        let keys = KeyServer::start().await;
        let mut cfg = Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = vec![AgentConfig::with_secret_sha256(
            "reviewer",
            sha256_hex("reviewer-secret"),
        )];
        cfg.actor_trust = vec![
            ActorTrustConfig {
                issuer: None,
                jwks_url: None,
                spiffe_trust_domain: Some(TRUST_DOMAIN.into()),
                spiffe_bundle_url: Some(keys.server.url("/bundle")),
                ca_pem_path: None,
                audience: ACTOR_AUD.into(),
                subject_to_agent: SubjectToAgent::Map(BTreeMap::from([
                    (CODER_ID.to_string(), "coder".to_string()),
                    (
                        "spiffe://example.org/ns/agents/sa/reviewer".to_string(),
                        "reviewer".to_string(),
                    ),
                ])),
                allowed_algs: vec!["ES256".into()],
                jwks_ttl_seconds: 300,
                clock_skew_seconds: 0,
                token_types: None,
            },
            ActorTrustConfig {
                issuer: Some(WL_ISSUER.into()),
                jwks_url: Some(keys.server.url("/jwks")),
                spiffe_trust_domain: None,
                spiffe_bundle_url: None,
                ca_pem_path: None,
                audience: ACTOR_AUD.into(),
                subject_to_agent: SubjectToAgent::Sub,
                allowed_algs: DEFAULT_IDP_ALGS.iter().map(|s| s.to_string()).collect(),
                jwks_ttl_seconds: 300,
                clock_skew_seconds: 0,
                token_types: None,
            },
        ];
        tweak(&mut cfg);
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            keys,
            server: spawn_router(router).await.unwrap(),
            state,
            client: reqwest::Client::new(),
        }
    }

    async fn root(&self, body: Value) -> Value {
        let resp = self
            .client
            .post(self.server.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }

    async fn root_token(&self) -> String {
        let v = self
            .root(json!({
                "subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                "capabilities": ["github:*"],
            }))
            .await;
        v["access_token"].as_str().unwrap().to_owned()
    }

    /// Exchange `parent` for `actor`, with `extra` merged into the JSON body.
    async fn exchange(&self, parent: &str, actor: &str, extra: Value) -> (StatusCode, Value) {
        let mut body = json!({
            "grant_type": EXCHANGE,
            "subject_token": parent,
            "subject_token_type": JWT,
            "actor": actor,
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_file"}]}],
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let resp = self
            .client
            .post(self.server.url("/token"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn with_actor_token(
        &self,
        parent: &str,
        actor: &str,
        token: &str,
    ) -> (StatusCode, Value) {
        self.exchange(
            parent,
            actor,
            json!({"actor_token": token, "actor_token_type": JWT}),
        )
        .await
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
}

fn code(v: &Value) -> (&str, &str) {
    (
        v["error"].as_str().unwrap_or_default(),
        v["error_description"].as_str().unwrap_or_default(),
    )
}

#[tokio::test]
async fn spiffe_jwt_svid_authenticates_the_actor() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid(CODER_ID))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let child = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(
            v["access_token"].as_str().unwrap(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    assert_eq!(child.claims.act.sub, "coder");

    // The issuance is audited under the authenticated agent.
    let entries = h.audit().await;
    let rec = entries
        .iter()
        .find(|e| e["record"]["tool"] == "token.exchange")
        .expect("exchange audited");
    assert_eq!(rec["record"]["agents"], json!(["planner", "coder"]));

    // A generic JWT issuer with a JWKS works the same way (`subject_to_agent = "sub"`).
    let (status, v) = h
        .with_actor_token(&root, "wl:reviewer", &h.keys.workload_token("wl:reviewer"))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// A refused actor token's body carries only the stable sub-code: the verifier's text, which
/// names the expected audience, the issuer and the `kid`, stays in the server log (SR-17).
#[tokio::test]
async fn actor_token_refusals_do_not_echo_the_verifier() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let assert_opaque = |v: &Value, want: &str, secrets: &[&str]| {
        assert_eq!(code(v), ("invalid_request", want), "{v}");
        assert_eq!(v["detail"], want, "{v}");
        let text = v.to_string();
        for s in secrets {
            assert!(!text.contains(s), "body leaks {s:?}: {text}");
        }
    };

    // A JWT-SVID for another audience.
    let mut c = h.keys.svid_claims(CODER_ID);
    c["aud"] = json!("https://elsewhere.example");
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid.sign(&c))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_opaque(
        &v,
        "actor_token_audience_mismatch",
        &["elsewhere.example", ACTOR_AUD, TRUST_DOMAIN],
    );

    // A key the bundle does not hold.
    let stranger =
        Key::es256("never-published-kid", "jwt-svid").sign(&h.keys.svid_claims(CODER_ID));
    let (status, v) = h.with_actor_token(&root, "coder", &stranger).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_opaque(
        &v,
        "actor_token_unknown_kid",
        &["never-published-kid", ACTOR_AUD, TRUST_DOMAIN, "kid "],
    );

    // A workload token from an issuer that is not trusted.
    let foreign = h.keys.workload.sign(&json!({
        "iss": "https://evil.example", "sub": "wl:reviewer", "aud": ACTOR_AUD,
        "exp": now() + 300, "iat": now(), "jti": uuid::Uuid::new_v4().to_string(),
    }));
    let (status, v) = h.with_actor_token(&root, "wl:reviewer", &foreign).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_opaque(
        &v,
        "actor_token_untrusted_issuer",
        &["evil.example", ACTOR_AUD],
    );
}

#[tokio::test]
async fn bad_actor_tokens_are_refused_with_stable_codes() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let svid_with = |patch: Value| {
        let mut c = h.keys.svid_claims(CODER_ID);
        for (k, v) in patch.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        h.keys.svid.sign(&c)
    };
    let cases = [
        // Names another agent than the token proves.
        ("reviewer", h.keys.svid(CODER_ID), "actor_mismatch"),
        (
            "coder",
            svid_with(json!({"aud": "someone-else"})),
            "actor_token_audience_mismatch",
        ),
        (
            "coder",
            svid_with(json!({"exp": now() - 10})),
            "actor_token_expired",
        ),
        (
            "coder",
            svid_with(json!({"exp": null})),
            "actor_token_missing_claim",
        ),
        // `nbf` and `iat` are optional. One that is present must be a number.
        (
            "coder",
            svid_with(json!({"nbf": (now() - 10).to_string()})),
            "actor_token_missing_claim",
        ),
        (
            "coder",
            svid_with(json!({"iat": {"seconds": now() - 10}})),
            "actor_token_missing_claim",
        ),
        (
            "coder",
            svid_with(json!({"nbf": {}})),
            "actor_token_missing_claim",
        ),
        // The JWT library does not decode claims whose `nbf` is an object or an array with a
        // member: the token is refused where its signature is checked.
        (
            "coder",
            svid_with(json!({"nbf": {"seconds": now() - 10}})),
            "actor_token_bad_signature",
        ),
        (
            "coder",
            h.keys.svid("spiffe://example.org/ns/agents/sa/unknown"),
            "actor_token_unmapped_subject",
        ),
        // Another trust domain: no [[actor_trust]] entry vouches for it.
        (
            "coder",
            h.keys.svid("spiffe://evil.org/ns/agents/sa/coder"),
            "actor_token_untrusted_issuer",
        ),
        // Signed by a key that is not in the bundle (same kid).
        (
            "coder",
            Key::es256("svid-1", "jwt-svid").sign(&h.keys.svid_claims(CODER_ID)),
            "actor_token_bad_signature",
        ),
        // The X.509 key in the bundle does not verify JWTs.
        (
            "coder",
            Key::es256("x509-1", "x509-svid").sign(&h.keys.svid_claims(CODER_ID)),
            "actor_token_unknown_kid",
        ),
        ("coder", "not-a-jwt".to_string(), "actor_token_malformed"),
    ];
    for (actor, token, want) in cases {
        let (status, v) = h.with_actor_token(&root, actor, &token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{want}: {v}");
        assert_eq!(code(&v), ("invalid_request", want), "{v}");
    }
    // A delegation token is not an actor token, even if someone trusted its issuer.
    let (status, v) = h.with_actor_token(&root, "coder", &root).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&v).1, "actor_token_typ_mismatch", "{v}");
    // actor_token_type is required and must be the JWT URN.
    let (_, v) = h
        .exchange(
            &root,
            "coder",
            json!({"actor_token": h.keys.svid(CODER_ID)}),
        )
        .await;
    assert_eq!(code(&v).1, "malformed_request", "{v}");
    let (_, v) = h
        .exchange(
            &root,
            "coder",
            json!({"actor_token": h.keys.svid(CODER_ID),
                   "actor_token_type": "urn:ietf:params:oauth:token-type:access_token"}),
        )
        .await;
    assert_eq!(code(&v).1, "actor_token_type_unsupported", "{v}");
    // Nothing was issued. The one refusal by a verified actor token naming another agent is
    // audited as a denial; the actor tokens that did not verify left no record.
    let exchanges: Vec<Value> = h
        .audit()
        .await
        .into_iter()
        .filter(|e| e["record"]["tool"] == "token.exchange")
        .collect();
    assert_eq!(exchanges.len(), 1, "{exchanges:?}");
    assert_eq!(exchanges[0]["record"]["decision"], "deny");
    assert_eq!(exchanges[0]["record"]["reason"], "exchange_actor_mismatch");
}

#[tokio::test]
async fn either_mode_keeps_client_secrets_working() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    // Client secret alone.
    let (status, v) = h
        .exchange(
            &root,
            "reviewer",
            json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // Nothing at all is still 401 invalid_client.
    let (status, v) = h.exchange(&root, "coder", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&v), ("invalid_client", "client_auth_missing"));
    // Both: both are checked, and both must name the actor.
    let svid = h.keys.svid("spiffe://example.org/ns/agents/sa/reviewer");
    let root2 = h.root_token().await;
    let (status, v) = h
        .exchange(
            &root2,
            "reviewer",
            json!({"actor_token": svid, "actor_token_type": JWT,
                   "client_id": "reviewer", "client_secret": "wrong"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    let (status, v) = h
        .exchange(
            &root2,
            "reviewer",
            json!({"actor_token": h.keys.svid("spiffe://example.org/ns/agents/sa/reviewer"),
                   "actor_token_type": JWT,
                   "client_id": "reviewer", "client_secret": "reviewer-secret"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn actor_auth_secret_refuses_actor_tokens() {
    let h = Harness::start(|cfg| cfg.token.actor_auth = ActorAuth::Secret).await;
    let root = h.root_token().await;
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid(CODER_ID))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&v), ("invalid_request", "actor_token_not_accepted"));
}

#[tokio::test]
async fn actor_auth_actor_token_refuses_client_secrets() {
    let h = Harness::start(|cfg| cfg.token.actor_auth = ActorAuth::ActorToken).await;
    let root = h.root_token().await;
    let (status, v) = h
        .exchange(
            &root,
            "reviewer",
            json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&v), ("invalid_request", "client_auth_not_accepted"));
    let (status, v) = h.exchange(&root, "coder", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&v), ("invalid_client", "actor_token_required"));
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid(CODER_ID))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// With `require_actor_auth = false` an exchange without credentials still works, but an
/// actor token that is sent is still verified.
#[tokio::test]
async fn presented_actor_tokens_are_checked_even_when_not_required() {
    let h = Harness::start(|cfg| cfg.token.require_actor_auth = false).await;
    let root = h.root_token().await;
    let (status, _) = h.exchange(&root, "anyone", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid("spiffe://evil.org/a"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&v).1, "actor_token_untrusted_issuer");
}

/// RFC 8693 form encoding carries the actor token like any other field.
#[tokio::test]
async fn actor_token_in_form_encoding() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let svid = h.keys.svid(CODER_ID);
    let body = serde_urlencoded::to_string([
        ("grant_type", EXCHANGE),
        ("subject_token", root.as_str()),
        ("subject_token_type", JWT),
        ("actor", "coder"),
        ("scope", "github:read_file"),
        ("actor_token", svid.as_str()),
        ("actor_token_type", JWT),
    ])
    .unwrap();
    let resp = h
        .client
        .post(h.server.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

/// An actor token authenticates one exchange, and the child never outlives it.
#[tokio::test]
async fn actor_tokens_are_single_use_and_cap_the_child_ttl() {
    let h = Harness::start(|_| {}).await;
    let svid = h.keys.svid(CODER_ID);
    let (status, _) = h
        .with_actor_token(&h.root_token().await, "coder", &svid)
        .await;
    assert_eq!(status, StatusCode::OK);
    // Same token, another parent: refused.
    let (status, v) = h
        .with_actor_token(&h.root_token().await, "coder", &svid)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&v), ("invalid_grant", "replayed"), "{v}");

    // Without a jti the signed content is the key.
    let mut claims = h.keys.svid_claims(CODER_ID);
    claims.as_object_mut().unwrap().remove("jti");
    let no_jti = h.keys.svid.sign(&claims);
    let (status, _) = h
        .with_actor_token(&h.root_token().await, "coder", &no_jti)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = h
        .with_actor_token(&h.root_token().await, "coder", &no_jti)
        .await;
    assert_eq!(code(&v).1, "replayed", "{v}");

    // A short-lived actor token caps the child's expiry (the parent lives 900 s).
    let exp = now() + 45;
    let mut claims = h.keys.svid_claims(CODER_ID);
    claims["exp"] = exp.into();
    let (status, v) = h
        .with_actor_token(&h.root_token().await, "coder", &h.keys.svid.sign(&claims))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let child = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(
            v["access_token"].as_str().unwrap(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    assert_eq!(child.claims.exp, exp);
    assert!(v["expires_in"].as_u64().unwrap() <= 45, "{v}");
}

/// A refused exchange (say, too wide) does not use up the actor token.
#[tokio::test]
async fn refused_exchange_does_not_consume_the_actor_token() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let svid = h.keys.svid(CODER_ID);
    let (status, v) = h
        .exchange(
            &root,
            "coder",
            json!({"actor_token": svid, "actor_token_type": JWT,
                   "authorization_details": [{"type": "attenuo_capabilities",
                       "capabilities": [{"server": "gitlab", "tool": "read_file"}]}]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let (status, v) = h.with_actor_token(&root, "coder", &svid).await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// SR-44 (security review pass 4): an exchange refused because the parent already delegated
/// to this actor does not use up the actor token either. The two are recorded together, as
/// at hop 0.
#[tokio::test]
async fn exchange_refused_as_a_replay_does_not_consume_the_actor_token_sr44() {
    let h = Harness::start(|_| {}).await;
    let root = h.root_token().await;
    let (status, v) = h
        .with_actor_token(&root, "coder", &h.keys.svid(CODER_ID))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The same parent to the same actor again: refused as a replay of the parent...
    let fresh = h.keys.svid(CODER_ID);
    let (status, v) = h.with_actor_token(&root, "coder", &fresh).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(code(&v), ("invalid_grant", "replayed"), "{v}");
    // ...and the fresh actor token is still good for an exchange of another parent.
    let (status, v) = h
        .with_actor_token(&h.root_token().await, "coder", &fresh)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// SR-45 (security review pass 4): the agent id `attenuo`, reserved for the server's own
/// audit records (SR-34), cannot receive a delegation, even when an `[[actor_trust]]` mapping
/// yields it.
#[tokio::test]
async fn an_actor_token_mapped_to_the_reserved_agent_id_is_refused_sr45() {
    let h = Harness::start(|cfg| {
        if let SubjectToAgent::Map(m) = &mut cfg.actor_trust[0].subject_to_agent {
            m.insert(
                "spiffe://example.org/ns/agents/sa/attenuo".into(),
                "attenuo".into(),
            );
        }
    })
    .await;
    let svid = h.keys.svid("spiffe://example.org/ns/agents/sa/attenuo");
    let (status, v) = h
        .with_actor_token(&h.root_token().await, "attenuo", &svid)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(code(&v), ("invalid_request", "reserved_agent"), "{v}");
}

/// `actor_auth = "either"` with a `private_key_jwt` client assertion and an actor token sent
/// together: both are checked and must name the same agent, as with a client secret.
#[tokio::test]
async fn either_mode_checks_an_assertion_and_an_actor_token_together() {
    let key = attenuo_token::DpopKey::generate().unwrap();
    let jwks = json!({ "keys": [key.public_jwk()] }).to_string();
    let h = Harness::start(|cfg| {
        cfg.agents
            .push(AgentConfig::with_jwks("coder", jwks.clone()));
        cfg.agents
            .push(AgentConfig::with_jwks("wl:reviewer", jwks.clone()));
    })
    .await;
    let assertion = |client: &str| {
        attenuo_token::client_assertion::sign(
            &key,
            None,
            client,
            "https://attenuo.test",
            attenuo_token::client_assertion::DEFAULT_LIFETIME,
            OffsetDateTime::now_utc(),
        )
    };
    let fields = |svid: String, a: String| {
        json!({"actor_token": svid, "actor_token_type": JWT,
               "client_assertion_type": attenuo_token::client_assertion::CLIENT_ASSERTION_TYPE,
               "client_assertion": a})
    };
    let root = h.root_token().await;
    let (status, v) = h
        .exchange(
            &root,
            "coder",
            fields(h.keys.svid(CODER_ID), assertion("coder")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The assertion names another agent than the actor token.
    let root = h.root_token().await;
    let (status, v) = h
        .exchange(
            &root,
            "coder",
            fields(h.keys.svid(CODER_ID), assertion("wl:reviewer")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(code(&v), ("invalid_request", "actor_mismatch"));
    // A bad assertion fails the request even with a good actor token.
    let root = h.root_token().await;
    let (status, v) = h
        .exchange(
            &root,
            "coder",
            fields(h.keys.svid(CODER_ID), "not.a.jwt".into()),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(code(&v), ("invalid_client", "client_assertion_malformed"));
}

/// An exchange that sends no credential at all is 401 `invalid_client` in every
/// `[token] actor_auth` mode (RFC 6749 §5.2), with a `WWW-Authenticate` challenge, and the
/// whole answer is the same for an `actor` that is a configured agent and one that is not
/// (SR-110).
#[tokio::test]
async fn exchange_without_any_credential_is_invalid_client_in_every_mode() {
    for (mode, expected) in [
        (ActorAuth::Either, "client_auth_missing"),
        (ActorAuth::Secret, "client_auth_missing"),
        (ActorAuth::ActorToken, "actor_token_required"),
    ] {
        let h = Harness::start(|cfg| cfg.token.actor_auth = mode).await;
        let root = h.root_token().await;
        let mut answers = Vec::new();
        for (actor, client_id) in [
            ("reviewer", None),
            ("nobody", None),
            ("reviewer", Some("reviewer")),
            ("nobody", Some("nobody")),
        ] {
            let mut body = json!({
                "grant_type": EXCHANGE,
                "subject_token": root,
                "subject_token_type": JWT,
                "actor": actor,
                "authorization_details": [{"type": "attenuo_capabilities",
                    "capabilities": [{"server": "github", "tool": "read_file"}]}],
            });
            if let Some(id) = client_id {
                body["client_id"] = json!(id);
            }
            let resp = h
                .client
                .post(h.server.url("/token"))
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let challenge = resp
                .headers()
                .get("www-authenticate")
                .map(|v| v.to_str().unwrap().to_owned());
            let v: Value = resp.json().await.unwrap();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{mode:?} {actor}: {v}");
            assert_eq!(code(&v), ("invalid_client", expected), "{mode:?} {actor}");
            assert_eq!(v["code"], expected, "{mode:?} {actor}");
            assert!(challenge.is_some(), "{mode:?} {actor}: no WWW-Authenticate");
            answers.push((status, challenge, v));
        }
        assert_eq!(
            answers[0], answers[1],
            "{mode:?}: known and unknown actor differ"
        );
        assert_eq!(
            answers[2], answers[3],
            "{mode:?}: known and unknown client_id differ"
        );
    }
}

/// Entries whose `[[actor_trust]]` issuers set a `typ` of their own: [`WL_ISSUER`] and
/// [`OTHER_ISSUER`], each with its own `token_types`, next to the SPIFFE trust domain.
fn two_issuers_with_types(cfg: &mut Config) {
    let mut other = cfg.actor_trust[1].clone();
    other.issuer = Some(OTHER_ISSUER.into());
    other.token_types = Some(vec!["other+jwt".into(), "ticket+jwt".into()]);
    cfg.actor_trust[1].token_types = Some(vec!["Vendor+jwt".into(), "vendor-id".into()]);
    cfg.actor_trust.push(other);
}

/// Where an actor token of a `typ` test comes from.
#[derive(Debug, Clone, Copy)]
enum From {
    /// [`WL_ISSUER`], [`OTHER_ISSUER`] or an issuer with no entry.
    Issuer(&'static str),
    /// The SPIFFE trust domain.
    Spiffe,
}

impl Harness {
    /// A good actor token but for its header `typ`, sent on an exchange: the answer's status
    /// and `error_description`.
    async fn typed(&self, from: From, typ: Option<Value>) -> (StatusCode, String) {
        let (actor, token) = match from {
            From::Issuer(iss) => {
                let mut claims = self.keys.workload_claims("wl:reviewer");
                claims["iss"] = iss.into();
                ("wl:reviewer", self.keys.workload.sign_typed(typ, &claims))
            }
            From::Spiffe => {
                let claims = self.keys.svid_claims(CODER_ID);
                ("coder", self.keys.svid.sign_typed(typ, &claims))
            }
        };
        let root = self.root_token().await;
        let (status, v) = self.with_actor_token(&root, actor, &token).await;
        (status, code(&v).1.to_owned())
    }

    async fn takes(&self, from: From, typ: Option<Value>) {
        let got = self.typed(from, typ.clone()).await;
        assert_eq!(got, (StatusCode::OK, String::new()), "{from:?} {typ:?}");
    }

    async fn refuses(&self, from: From, typ: Value, want: &str) {
        let got = self.typed(from, Some(typ.clone())).await;
        assert_eq!(
            got,
            (StatusCode::BAD_REQUEST, want.to_owned()),
            "{from:?} {typ}"
        );
    }
}

const MISMATCH: &str = "actor_token_typ_mismatch";

/// Header `typ` values that are there and are no string.
fn not_strings() -> [Value; 6] {
    [
        Value::Null,
        json!(1),
        json!(true),
        json!([]),
        json!(["JWT"]),
        json!({"typ": "JWT"}),
    ]
}

/// An entry takes a token with no `typ`, with `JWT` or `JOSE`, and with one of its own
/// `token_types`, each in every spelling of RFC 7515 section 4.1.9.
#[tokio::test]
async fn an_entry_takes_no_typ_jwt_jose_and_its_own_token_types() {
    let h = Harness::start(two_issuers_with_types).await;
    let wl = From::Issuer(WL_ISSUER);
    let other = From::Issuer(OTHER_ISSUER);
    let plain = [
        "JWT",
        "jwt",
        "application/jwt",
        "APPLICATION/JWT",
        "JOSE",
        "jose",
        "application/jose",
    ];
    for from in [wl, other, From::Spiffe] {
        h.takes(from, None).await;
        for typ in plain {
            h.takes(from, Some(typ.into())).await;
        }
    }
    for typ in [
        "Vendor+jwt",
        "vendor+jwt",
        "VENDOR+JWT",
        "application/vendor+jwt",
        "Application/Vendor+Jwt",
        "vendor-id",
        "application/vendor-id",
    ] {
        h.takes(wl, Some(typ.into())).await;
    }
    h.takes(other, Some("other+jwt".into())).await;
}

/// Any other `typ` is `actor_token_typ_mismatch`, before a key is fetched: one no entry lists,
/// with `+jwt` or not, one that only another entry lists, and a value that is not a string.
#[tokio::test]
async fn any_other_typ_is_refused_before_a_key_is_fetched() {
    let h = Harness::start(two_issuers_with_types).await;
    let wl = From::Issuer(WL_ISSUER);
    let other = From::Issuer(OTHER_ISSUER);
    for from in [wl, other, From::Spiffe] {
        for typ in [
            "",
            " ",
            "JWT ",
            "unlisted",
            "unlisted+jwt",
            "logout+jwt",
            "secevent+jwt",
            "wit+jwt",
            "application/",
            "text/jwt",
            "text/vendor+jwt",
            "application/application/jwt",
            "vendor",
            "vendor+jwt+jwt",
            "jose+json",
            "application/jwt; x=1",
            "vendor+jwt;v=1",
        ] {
            h.refuses(from, typ.into(), MISMATCH).await;
        }
        for typ in not_strings() {
            h.refuses(from, typ, MISMATCH).await;
        }
    }
    // Letter case is that of ASCII: in Unicode, U+212A is a capital `k`.
    h.refuses(other, "tic\u{212a}et+jwt".into(), MISMATCH).await;
    for typ in ["vendor+jwt", "vendor-id", "application/vendor-id"] {
        h.refuses(other, typ.into(), MISMATCH).await;
        h.refuses(From::Spiffe, typ.into(), MISMATCH).await;
    }
    for typ in ["other+jwt", "application/other+jwt"] {
        h.refuses(wl, typ.into(), MISMATCH).await;
        h.refuses(From::Spiffe, typ.into(), MISMATCH).await;
    }
    assert_eq!(h.keys.fetches(), 0, "a key was fetched for a refused token");
    // The same tokens with a `typ` that fits do fetch: each entry has its own key cache.
    for from in [wl, other, From::Spiffe] {
        h.takes(from, Some("JWT".into())).await;
    }
    assert_eq!(h.keys.fetches(), 3);
}

/// An entry without `token_types` takes none beyond the plain ones.
#[tokio::test]
async fn an_entry_without_token_types_takes_no_other_typ() {
    let h = Harness::start(|_| {}).await;
    let wl = From::Issuer(WL_ISSUER);
    for typ in ["vendor-id", "vendor+jwt", "logout+jwt", "wit+jwt"] {
        h.refuses(wl, typ.into(), MISMATCH).await;
    }
    assert_eq!(h.keys.fetches(), 0);
    h.takes(wl, None).await;
}

/// A token of an issuer with no entry has a stable code whatever its `typ`:
/// `actor_token_typ_mismatch` for a kind of token that is never an actor token and for a value
/// that is not a string, which no entry could change, and `actor_token_untrusted_issuer` for
/// every other, also one that some entry lists.
#[tokio::test]
async fn the_typ_of_a_token_of_an_unknown_issuer_has_a_stable_code() {
    let h = Harness::start(two_issuers_with_types).await;
    let unknown = From::Issuer("https://unknown.test");
    for typ in SIGNED_TYPES
        .iter()
        .chain(&["at+jwt", "oauth-id-jag+jwt", "oauth-wag+jwt"])
    {
        h.refuses(unknown, (*typ).into(), MISMATCH).await;
    }
    for typ in not_strings() {
        h.refuses(unknown, typ, MISMATCH).await;
    }
    for typ in ["JWT", "", "unlisted", "logout+jwt", "vendor+jwt"] {
        h.refuses(unknown, typ.into(), "actor_token_untrusted_issuer")
            .await;
    }
    assert_eq!(h.keys.fetches(), 0);
}

/// The server does not start with a `token_types` that names a kind of token that is never an
/// actor token (each type attenuo signs, so also one added later), that lists what every entry
/// takes, that is malformed, or that stands on a SPIFFE entry.
#[test]
fn token_types_are_checked_at_start() {
    let issuer = "issuer = \"https://workload.test\"\njwks_url = \"https://workload.test/jwks\"\n";
    let spiffe = "spiffe_trust_domain = \"example.org\"\n\
                  spiffe_bundle_url = \"https://spire.example.org/bundle\"\n";
    let start = |source: &str, types: &str| -> Result<(), String> {
        let toml = format!(
            "[admin]\ntoken = \"{ADMIN}\"\n[[actor_trust]]\n{source}audience = \"attenuo\"\n\
             token_types = {types}\n"
        );
        let cfg = Config::from_toml(&toml).map_err(|e| format!("{e:#}"))?;
        attenuo_server::build(&cfg)
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    };
    let refused = |source: &str, types: &str, why: &str| {
        let e = start(source, types).expect_err(types);
        assert!(e.contains("token_types") && e.contains(why), "{types}: {e}");
    };
    let long = |n: usize| format!("[\"{}\"]", "a".repeat(n));
    start(issuer, r#"["vendor+jwt", "Vendor-Id", "x"]"#).unwrap();
    start(issuer, &long(127)).unwrap();
    start(issuer, r#"["vnd.example.id+jwt", "a!#$&-^_.+b"]"#).unwrap();

    let never = "never an actor token";
    let foreign = ["oauth-id-jag+jwt", "at+jwt", "oauth-wag+jwt"];
    for kind in SIGNED_TYPES.iter().chain(&foreign) {
        for typ in common::second_issuer::spellings(kind) {
            refused(issuer, &format!("[{typ:?}]"), never);
            refused(issuer, &format!("[\"vendor+jwt\", {typ:?}]"), never);
        }
    }
    for typ in ["JWT", "jwt", "application/jwt", "JOSE", "application/JOSE"] {
        refused(issuer, &format!("[{typ:?}]"), "every entry accepts");
    }
    refused(issuer, "[]", "is empty");
    for typ in [
        "",
        " ",
        " vendor+jwt",
        "vendor jwt",
        "vendor\tjwt",
        "application/vendor+jwt",
        "text/vendor",
        "application/",
        "+jwt",
        "vendor;v=1",
        "a,b",
        "a%b",
        "a=b",
        "*",
        "vend\u{f6}r",
    ] {
        refused(issuer, &format!("[{typ:?}]"), "not a media type name");
    }
    refused(issuer, &long(128), "not a media type name");
    refused(issuer, r#"["vendor", "x", "vendor"]"#, "twice");
    refused(issuer, r#"["vendor", "VENDOR"]"#, "twice");
    for not_a_list in [r#""vendor+jwt""#, "[1]", "true"] {
        assert!(start(issuer, not_a_list).is_err(), "{not_a_list}");
    }

    for types in [r#"["vendor+jwt"]"#, r#"["wit+jwt"]"#, "[]", r#"["JWT"]"#] {
        refused(spiffe, types, "spiffe_trust_domain");
        let with_iss = format!("issuer = \"https://spire.example.org\"\n{spiffe}");
        refused(&with_iss, types, "spiffe_trust_domain");
    }
}
