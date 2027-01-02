//! ADR-0031: OAuth discovery for MCP clients, over real sockets. The RFC 9728 Protected
//! Resource Metadata of each `/mcp/{server}` and of the base URL, the RFC 8414 metadata of the
//! token endpoint, and `resource_metadata` in the `WWW-Authenticate` challenges of the
//! proxy's `401` answers (RFC 9728 §5.1), with the DPoP challenges (RFC 9449 §7) kept.
//!
//! Every URL comes from `[server] public_url`: a `Host` or `X-Forwarded-*` header that lies
//! changes nothing. The documents are checked as exact JSON for a few configurations, and as
//! a client would validate them (RFC 9728 §3.3, RFC 8414 §3.3).

// Configs are built from TOML text, then given a few paths.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::path::Path;
use std::sync::Arc;

use attenuo_core::ManualClock;
use attenuo_proxy::testing::{FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::{AppState, Config};
use attenuo_token::DpopKey;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::Running;

const ADMIN: &str = "discovery-test-admin-0123456789abcdef";
const BASE: &str = "https://attenuo.example";
const PRM: &str = "/.well-known/oauth-protected-resource";
const ASM: &str = "/.well-known/oauth-authorization-server";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ID_JAG: &str = "urn:ietf:params:oauth:grant-profile:id-jag";
const RM_GITHUB: &str = "https://attenuo.example/.well-known/oauth-protected-resource/mcp/github";

/// `[server]` and `[issuer]` that turn discovery on, in `mode = "auto"`.
const ON: &str = r#"
[server]
public_url = "https://attenuo.example"

[issuer]
issuer = "https://attenuo.example"
audience = "attenuo-test"
"#;

struct Server {
    _upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Running,
    state: Arc<AppState>,
    client: reqwest::Client,
    clock: Arc<ManualClock>,
}

/// A server from `text` with the `github` and `files` upstreams (one fake MCP server), the
/// dev root mint, and its key and database on `dir`.
async fn start(dir: &Path, text: &str) -> Server {
    start_with(dir, text, |_| {}).await
}

/// [`start`], with `edit` applied to the config last.
async fn start_with(dir: &Path, text: &str, edit: impl FnOnce(&mut Config)) -> Server {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let mut cfg = Config::from_toml(text).unwrap();
    cfg.issuer.private_key_pem_path = Some(dir.join("issuer.pem"));
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.upstreams = vec![
        UpstreamConfig::new("github", upstream_task.url("/mcp")),
        UpstreamConfig::new("files", upstream_task.url("/mcp")),
    ];
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    // `public_url` is not loopback, and the tests ask for both on the main listener.
    cfg.dev.allow_root_mint_off_loopback = true;
    cfg.admin.serve_on_main_listener = true;
    edit(&mut cfg);
    let clock = ManualClock::new();
    let (router, state) = attenuo_server::build_with_clock(&cfg, clock.clone()).unwrap();
    Server {
        _upstream: upstream,
        _upstream_task: upstream_task,
        server: Running::start(cfg, state.clone(), router).await,
        state,
        client: reqwest::Client::new(),
        clock,
    }
}

impl Server {
    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    async fn stop(self) {
        let Self { server, state, .. } = self;
        server.stop(state).await;
    }

    /// `GET path`: status, `Content-Type`, `Cache-Control`, body.
    async fn get(&self, path: &str) -> (StatusCode, String, String, String) {
        let r = self.client.get(self.url(path)).send().await.unwrap();
        let header = |n| {
            r.headers()
                .get(n)
                .map(|v: &reqwest::header::HeaderValue| v.to_str().unwrap().to_owned())
                .unwrap_or_default()
        };
        let (ct, cc) = (header(CONTENT_TYPE), header(CACHE_CONTROL));
        (r.status(), ct, cc, r.text().await.unwrap())
    }

    /// `GET path` as a JSON document: `200`, `application/json`, cacheable.
    async fn document(&self, path: &str) -> Value {
        let (status, ct, cc, body) = self.get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(ct, "application/json", "{path}");
        assert_eq!(cc, "public, max-age=300", "{path}");
        serde_json::from_str(&body).unwrap()
    }

    /// A root token for alice's planner from the dev mint, bound to `key` when given.
    async fn root_token(&self, key: Option<&DpopKey>) -> String {
        self.root_token_and_lease(key).await.0
    }

    /// [`Server::root_token`], and its lease.
    async fn root_token_and_lease(&self, key: Option<&DpopKey>) -> (String, String) {
        let mut req = self
            .client
            .post(self.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({
                "subject": "alice",
                "issuer": "https://idp.example",
                "agent": "planner",
                "capabilities": ["github:read_file"],
            }));
        if let Some(k) = key {
            let htu = format!("{BASE}/admin/root-token");
            req = req.header(
                "DPoP",
                k.proof("POST", &htu, None, OffsetDateTime::now_utc()),
            );
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        (
            v["access_token"].as_str().unwrap().to_owned(),
            v["lease"].as_str().unwrap().to_owned(),
        )
    }

    /// `POST /admin/leases/{lease}/revoke`.
    async fn revoke(&self, lease: &str) {
        let resp = self
            .client
            .post(self.url(&format!("/admin/leases/{lease}/revoke")))
            .bearer_auth(ADMIN)
            .json(&json!({"reason": "test"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// `method /mcp/{server}` with these headers, as a refusal: status, every
    /// `WWW-Authenticate` value in order, `DPoP-Nonce`, and the JSON-RPC body.
    async fn mcp(
        &self,
        method: reqwest::Method,
        server: &str,
        headers: &[(&str, String)],
    ) -> (StatusCode, Vec<String>, Option<String>, Value) {
        let mut req = self
            .client
            .request(method.clone(), self.url(&format!("/mcp/{server}")));
        if method == reqwest::Method::POST {
            req = req.json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
        }
        for (name, value) in headers {
            req = req.header(*name, value);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let challenges = resp
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let nonce = resp
            .headers()
            .get("dpop-nonce")
            .map(|v| v.to_str().unwrap().to_owned());
        (
            status,
            challenges,
            nonce,
            resp.json().await.unwrap_or(Value::Null),
        )
    }
}

/// The JSON-RPC `-32001` body of a `401` with `reason`, as before ADR-0031.
fn assert_unauthorized(body: &Value, reason: &str) {
    assert_eq!(body["error"]["code"], -32001, "{body}");
    assert_eq!(body["error"]["data"]["reason"], reason, "{body}");
    assert_eq!(body["error"]["data"]["code"], reason, "{body}");
}

/// RFC 9728 §3.1: the metadata URL of `resource`, the well-known suffix inserted between the
/// host and the path (a terminating `/` removed first).
fn metadata_url_of(resource: &str) -> String {
    let (scheme, rest) = resource.split_once("://").unwrap();
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        format!("{scheme}://{host}{PRM}")
    } else {
        format!("{scheme}://{host}{PRM}/{path}")
    }
}

/// RFC 8414 §3.1: the metadata URL of `issuer`.
fn as_metadata_url_of(issuer: &str) -> String {
    let issuer = issuer.trim_end_matches('/');
    let (scheme, rest) = issuer.split_once("://").unwrap();
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    if path.is_empty() {
        format!("{scheme}://{host}{ASM}")
    } else {
        format!("{scheme}://{host}{ASM}/{path}")
    }
}

/// The path of an absolute URL on this host.
fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").unwrap().1;
    &rest[rest.find('/').unwrap_or(rest.len())..]
}

/// What a client checks, from the challenge on: the `resource_metadata` URL of the `401` for
/// `/mcp/{server}` is the RFC 9728 §3.1 URL of the endpoint, the document there names that
/// endpoint as `resource` (§3.3), its authorization server's RFC 8414 document is where §3.1
/// puts it, and its `issuer` is the identifier the client used (§3.3). Returns both documents.
async fn validate_as_a_client(s: &Server, server: &str) -> (Value, Value) {
    let endpoint = format!("{BASE}/mcp/{server}");
    let (status, challenges, _, _) = s.mcp(reqwest::Method::POST, server, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let named = challenges[0]
        .split("resource_metadata=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap()
        .to_owned();
    assert_eq!(named, metadata_url_of(&endpoint));
    assert!(named.starts_with(BASE));
    let prm = s.document(path_of(&named)).await;
    assert_eq!(prm["resource"], endpoint.as_str(), "RFC 9728 §3.3");
    let issuer = prm["authorization_servers"][0].as_str().unwrap().to_owned();
    let asm_url = as_metadata_url_of(&issuer);
    assert!(asm_url.starts_with(BASE));
    let asm = s.document(path_of(&asm_url)).await;
    assert_eq!(asm["issuer"], issuer.as_str(), "RFC 8414 §3.3");
    assert!(issuer.starts_with("https://") && !issuer.contains(['?', '#']));
    // RFC 8414 §3.2 and RFC 9728 §3.2: a member with no values is left out, not empty.
    for doc in [&prm, &asm] {
        for (k, v) in doc.as_object().unwrap() {
            assert!(v.as_array().is_none_or(|a| !a.is_empty()), "{k} is empty");
        }
    }
    (prm, asm)
}

#[tokio::test]
async fn the_documents_of_a_plain_config_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let (prm, asm) = validate_as_a_client(&s, "github").await;
    let dpop_algs = json!(["EdDSA", "ES256"]);
    assert_eq!(
        prm,
        json!({
            "resource": "https://attenuo.example/mcp/github",
            "authorization_servers": ["https://attenuo.example"],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": dpop_algs,
        })
    );
    assert_eq!(
        asm,
        json!({
            "issuer": "https://attenuo.example",
            "token_endpoint": "https://attenuo.example/token",
            "jwks_uri": "https://attenuo.example/.well-known/jwks.json",
            "grant_types_supported": [EXCHANGE],
            "token_endpoint_auth_methods_supported":
                ["client_secret_basic", "client_secret_post", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256", "EdDSA"],
            "authorization_details_types_supported": ["attenuo_capabilities"],
            "dpop_signing_alg_values_supported": dpop_algs,
        })
    );
    // Nothing that is not served: no authorization endpoint, registration, refresh, OIDC.
    for absent in [
        "authorization_endpoint",
        "registration_endpoint",
        "response_types_supported",
        "scopes_supported",
    ] {
        assert!(asm.get(absent).is_none(), "{absent}");
    }
    let (files, _) = validate_as_a_client(&s, "files").await;
    assert_eq!(files["resource"], "https://attenuo.example/mcp/files");
    let root = s.document(PRM).await;
    assert_eq!(
        root,
        json!({
            "resource": "https://attenuo.example",
            "authorization_servers": ["https://attenuo.example"],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": dpop_algs,
        })
    );
    assert_eq!(
        root["resource"], BASE,
        "the root document's resource is the base URL"
    );
    // The documents are public: a bad Authorization header changes nothing.
    let r = s
        .client
        .get(s.url(&format!("{PRM}/mcp/github")))
        .bearer_auth("not-a-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap(), prm);
    // The JWKS the document names is the one served.
    let (status, ..) = s.get(path_of(asm["jwks_uri"].as_str().unwrap())).await;
    assert_eq!(status, StatusCode::OK);
    s.stop().await;
}

#[tokio::test]
async fn dpop_required_id_jag_and_names_in_the_documents_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        r#"{ON}
[token]
dpop = "required"
actor_auth = "actor_token"

[oauth_discovery]
mode = "on"
resource_name = "Example MCP gateway"
resource_documentation = "https://docs.example/mcp"

[[idps]]
issuer = "https://idp.example"
credentials = ["id-jag"]
jwks_url = "https://idp.example/keys"

[[actor_trust]]
issuer = "https://workloads.example"
jwks_url = "https://workloads.example/keys"
audience = "attenuo"
"#
    );
    let s = start(dir.path(), &text).await;
    let (prm, asm) = validate_as_a_client(&s, "github").await;
    let dpop_algs = json!(["EdDSA", "ES256"]);
    assert_eq!(
        prm,
        json!({
            "resource": "https://attenuo.example/mcp/github",
            "authorization_servers": ["https://attenuo.example"],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": dpop_algs,
            "dpop_bound_access_tokens_required": true,
            "resource_name": "Example MCP gateway",
            "resource_documentation": "https://docs.example/mcp",
        })
    );
    assert_eq!(
        asm,
        json!({
            "issuer": "https://attenuo.example",
            "token_endpoint": "https://attenuo.example/token",
            "jwks_uri": "https://attenuo.example/.well-known/jwks.json",
            "grant_types_supported": [EXCHANGE, JWT_BEARER],
            "authorization_grant_profiles_supported": [ID_JAG],
            "token_endpoint_auth_methods_supported": ["none"],
            "authorization_details_types_supported": ["attenuo_capabilities"],
            "dpop_signing_alg_values_supported": dpop_algs,
        })
    );
    s.stop().await;
}

#[tokio::test]
async fn certificate_bound_tokens_in_the_documents_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let forwarding = common::free_port();
    let text = format!(
        r#"{ON}
[server.forwarded_client_cert]
listen = "{forwarding}"
trusted_peers = ["127.0.0.1/32"]

[token]
dpop = "off"
tls_client_certificate_bound_access_tokens = true
"#
    );
    let s = start(dir.path(), &text).await;
    let (prm, asm) = validate_as_a_client(&s, "github").await;
    assert_eq!(
        prm,
        json!({
            "resource": "https://attenuo.example/mcp/github",
            "authorization_servers": ["https://attenuo.example"],
            "bearer_methods_supported": ["header"],
            "tls_client_certificate_bound_access_tokens": true,
        })
    );
    assert_eq!(
        asm,
        json!({
            "issuer": "https://attenuo.example",
            "token_endpoint": "https://attenuo.example/token",
            "jwks_uri": "https://attenuo.example/.well-known/jwks.json",
            "grant_types_supported": [EXCHANGE],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic", "client_secret_post", "private_key_jwt",
                "tls_client_auth", "self_signed_tls_client_auth",
            ],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256", "EdDSA"],
            "authorization_details_types_supported": ["attenuo_capabilities"],
            "tls_client_certificate_bound_access_tokens": true,
        })
    );
    // The forwarding listener serves the documents too, the same bytes.
    for path in [PRM.to_owned(), format!("{PRM}/mcp/github"), ASM.to_owned()] {
        let main: Value = s
            .client
            .get(s.url(&path))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let r = s
            .client
            .get(format!("http://{forwarding}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert_eq!(r.json::<Value>().await.unwrap(), main, "{path}");
    }
    // With DPoP off, a request with no token gets the Bearer challenge only.
    let (status, challenges, _, body) = s.mcp(reqwest::Method::POST, "github", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_unauthorized(&body, "missing_token");
    assert_eq!(
        challenges,
        [format!(
            "Bearer realm=\"attenuo\", resource_metadata=\"{RM_GITHUB}\""
        )]
    );
    s.stop().await;
}

#[tokio::test]
async fn every_401_of_the_proxy_names_the_metadata_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let rm = format!("resource_metadata=\"{RM_GITHUB}\"");
    let bearer = format!("Bearer realm=\"attenuo\", {rm}");
    // A token was presented and is not good: RFC 6750 §3.1 `invalid_token`, with the reason.
    let invalid = |reason: &str| {
        vec![format!(
            "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"{reason}\", {rm}"
        )]
    };
    let algs = "algs=\"EdDSA ES256\"";

    for method in [
        reqwest::Method::POST,
        reqwest::Method::GET,
        reqwest::Method::DELETE,
    ] {
        // No token: Bearer, then DPoP (RFC 9449 §7.2), both naming the metadata.
        let (status, challenges, _, body) = s.mcp(method.clone(), "github", &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_unauthorized(&body, "missing_token");
        assert_eq!(
            challenges,
            [bearer.clone(), format!("DPoP {algs}, {rm}")],
            "{method}"
        );

        // A token that does not verify.
        let bad = [("authorization", "Bearer not-a-token".to_owned())];
        let (status, challenges, _, body) = s.mcp(method.clone(), "github", &bad).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_unauthorized(&body, "invalid_token");
        assert_eq!(challenges, invalid("invalid_token"), "{method}");

        // Another scheme, or the scheme with nothing after it: no token was presented, so
        // the challenges are those of no token (no `error`), and the status is still 401.
        for value in ["Basic dTpw", "Bearer "] {
            let other = [("authorization", value.to_owned())];
            let (status, challenges, _, body) = s.mcp(method.clone(), "github", &other).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {value}");
            assert_unauthorized(&body, "invalid_token");
            assert_eq!(
                challenges,
                [bearer.clone(), format!("DPoP {algs}, {rm}")],
                "{method} {value}"
            );
        }
    }

    // A DPoP-bound token sent without a proof, then with a proof that does not verify.
    let key = DpopKey::generate().unwrap();
    let token = s.root_token(Some(&key)).await;
    let (status, challenges, _, body) = s
        .mcp(
            reqwest::Method::POST,
            "github",
            &[("authorization", format!("Bearer {token}"))],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_unauthorized(&body, "dpop_required");
    assert_eq!(
        challenges,
        [format!(
            "DPoP error=\"invalid_token\", error_description=\"dpop_required\", {algs}, {rm}"
        )]
    );
    let (status, challenges, _, body) = s
        .mcp(
            reqwest::Method::POST,
            "github",
            &[
                ("authorization", format!("DPoP {token}")),
                ("dpop", "not-a-proof".to_owned()),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_unauthorized(&body, "invalid_dpop_proof");
    assert_eq!(
        challenges,
        [format!("DPoP error=\"invalid_dpop_proof\", {algs}, {rm}")]
    );

    // A revoked lease: refused by the proxy's own lease check, on `POST` (the JSON-RPC path)
    // and on `GET` and `DELETE` (the passthrough).
    let (token, lease) = s.root_token_and_lease(None).await;
    let auth = [("authorization", format!("Bearer {token}"))];
    let (status, _, _, _) = s.mcp(reqwest::Method::POST, "github", &auth).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the token works before the revocation"
    );
    s.revoke(&lease).await;
    for method in [
        reqwest::Method::POST,
        reqwest::Method::GET,
        reqwest::Method::DELETE,
    ] {
        let (status, challenges, _, body) = s.mcp(method.clone(), "github", &auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_unauthorized(&body, "lease_revoked");
        assert_eq!(challenges, invalid("lease_revoked"), "{method}");
    }

    // An expired token, past `[issuer] default_ttl_seconds` (900).
    let token = s.root_token(None).await;
    s.clock.advance(std::time::Duration::from_secs(901));
    let auth = [("authorization", format!("Bearer {token}"))];
    for method in [reqwest::Method::POST, reqwest::Method::GET] {
        let (status, challenges, _, body) = s.mcp(method.clone(), "github", &auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_unauthorized(&body, "token_expired");
        assert_eq!(challenges, invalid("token_expired"), "{method}");
    }

    // Each server names its own document.
    let (_, challenges, _, _) = s.mcp(reqwest::Method::POST, "files", &[]).await;
    assert_eq!(
        challenges[0],
        "Bearer realm=\"attenuo\", resource_metadata=\
         \"https://attenuo.example/.well-known/oauth-protected-resource/mcp/files\""
    );
    // An unknown server is still the JSON-RPC 404, with no challenge.
    let (status, challenges, _, body) = s.mcp(reqwest::Method::POST, "nope", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(challenges.is_empty());
    assert_eq!(body["error"]["data"]["code"], "unknown_server");
    s.stop().await;
}

#[tokio::test]
async fn dpop_nonces_with_the_metadata_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("{ON}\n[token]\ndpop_nonce = \"required\"\n");
    let s = start(dir.path(), &text).await;
    let rm = format!("resource_metadata=\"{RM_GITHUB}\"");
    // No token: the second challenge is DPoP, so the answer carries a nonce (RFC 9449 §9).
    let (status, challenges, nonce, _) = s.mcp(reqwest::Method::POST, "github", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(challenges.len(), 2);
    assert!(challenges[1].starts_with("DPoP "));
    let nonce = nonce.expect("DPoP-Nonce on a DPoP challenge");

    // Mint a bound token with that nonce, then call with a proof that has none.
    let key = DpopKey::generate().unwrap();
    let htu = format!("{BASE}/admin/root-token");
    let resp = s
        .client
        .post(s.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .header(
            "DPoP",
            key.proof_with_nonce("POST", &htu, None, Some(&nonce), OffsetDateTime::now_utc()),
        )
        .json(&json!({
            "subject": "alice",
            "issuer": "https://idp.example",
            "agent": "planner",
            "capabilities": ["github:read_file"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let token = resp.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let proof = key.proof(
        "POST",
        &format!("{BASE}/mcp/github"),
        Some(&token),
        OffsetDateTime::now_utc(),
    );
    let (status, challenges, nonce, body) = s
        .mcp(
            reqwest::Method::POST,
            "github",
            &[("authorization", format!("DPoP {token}")), ("dpop", proof)],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_unauthorized(&body, "use_dpop_nonce");
    assert_eq!(
        challenges,
        [format!(
            "DPoP error=\"use_dpop_nonce\", error_description=\"Resource server requires \
             nonce in DPoP proof\", algs=\"EdDSA ES256\", {rm}"
        )]
    );
    assert!(nonce.is_some());
    s.stop().await;
}

/// One HTTP/1.1 `GET path` written by hand, so `Host` and the other headers are exactly
/// `headers`: the status line and the rest of the answer, headers and body.
async fn raw_get(addr: std::net::SocketAddr, path: &str, headers: &str) -> (String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    let (status, rest) = text.split_once("\r\n").unwrap();
    (status.to_owned(), rest.to_owned())
}

#[tokio::test]
async fn a_lying_host_changes_no_url_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let addr = s.server.addr();
    let lies = "Host: evil.example\r\nX-Forwarded-Host: evil.example\r\n\
                X-Forwarded-Proto: http\r\nX-Forwarded-Prefix: /evil\r\n\
                Forwarded: host=evil.example;proto=http\r\n";
    let honest = format!("Host: {addr}\r\n");
    for path in [
        PRM.to_owned(),
        format!("{PRM}/mcp/github"),
        format!("{PRM}/mcp/files"),
        ASM.to_owned(),
    ] {
        let (status, lied) = raw_get(addr, &path, lies).await;
        assert!(status.ends_with("200 OK"), "{path}: {status}");
        assert!(!lied.contains("evil"), "{path}: {lied}");
        let (_, told) = raw_get(addr, &path, &honest).await;
        let body = |t: &str| t.split_once("\r\n\r\n").unwrap().1.to_owned();
        assert_eq!(body(&lied), body(&told), "{path}");
    }
    // The challenge of a 401 too: a raw POST with no token and a lying Host.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let req = format!(
        "POST /mcp/github HTTP/1.1\r\n{lies}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 401"), "{text}");
    assert!(!text.contains("evil"), "{text}");
    assert!(
        text.contains(&format!("resource_metadata=\"{RM_GITHUB}\"")),
        "{text}"
    );
    s.stop().await;
}

#[tokio::test]
async fn an_unknown_upstream_is_an_unknown_path_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let (unknown, ..) = s.get("/no/such/path").await;
    for path in [
        format!("{PRM}/mcp/nope"),
        format!("{PRM}/mcp/%FF"),
        format!("{PRM}/mcp/github/extra"),
        format!("{PRM}/mcp/"),
        format!("{PRM}/mcp"),
        format!("{PRM}/github"),
        format!("{ASM}/attenuo.example"),
    ] {
        let (status, ct, _, body) = s.get(&path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(status, unknown, "{path}");
        assert!(body.is_empty(), "{path}: {body}");
        assert!(ct.is_empty(), "{path}: {ct}");
    }
    s.stop().await;
}

#[tokio::test]
async fn off_serves_nothing_and_changes_no_challenge_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    // `mode = "off"`, and `"auto"` without a public URL: no documents, challenges as before.
    for text in [
        format!("{ON}\n[oauth_discovery]\nmode = \"off\"\n"),
        "[issuer]\nissuer = \"http://127.0.0.1:8080\"\n".to_owned(),
        // `"auto"` with an issuer that is not the public URL.
        "[server]\npublic_url = \"https://attenuo.example\"\n".to_owned(),
    ] {
        let s = start(dir.path(), &text).await;
        for path in [PRM.to_owned(), format!("{PRM}/mcp/github"), ASM.to_owned()] {
            let (status, _, _, body) = s.get(&path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{text} {path}");
            assert!(body.is_empty());
        }
        let (status, challenges, _, body) = s.mcp(reqwest::Method::POST, "github", &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_unauthorized(&body, "missing_token");
        assert_eq!(
            challenges,
            ["Bearer realm=\"attenuo\"", "DPoP algs=\"EdDSA ES256\""],
            "{text}"
        );
        s.stop().await;
    }
}

#[tokio::test]
async fn mode_on_refuses_to_start_without_what_it_needs_adr0031() {
    for text in [
        "[oauth_discovery]\nmode = \"on\"\n",
        "[server]\npublic_url = \"https://attenuo.example/attenuo\"\n\
         [issuer]\nissuer = \"https://attenuo.example/attenuo\"\n\
         [oauth_discovery]\nmode = \"on\"\n",
        "[server]\npublic_url = \"https://attenuo.example\"\n\
         [issuer]\nissuer = \"https://idp.example\"\n\
         [oauth_discovery]\nmode = \"on\"\n",
    ] {
        let mut cfg = Config::from_toml(text).unwrap();
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.admin.serve_on_main_listener = true;
        let Err(err) = attenuo_server::build(&cfg) else {
            panic!("{text}: started");
        };
        let err = err.to_string();
        assert!(
            err.contains("[oauth_discovery] mode = \"on\""),
            "{text}: {err}"
        );
    }
}

#[tokio::test]
async fn the_gateway_route_names_no_metadata_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    const SECRET: &str = "gateway-secret";
    let s = start_with(dir.path(), ON, |cfg| {
        cfg.ext_authz = vec![attenuo_proxy::ExtAuthzRoute {
            server: "github".into(),
            secret_sha256: common::sha256_hex(SECRET),
            dpop_url: None,
        }];
    })
    .await;
    let r = s
        .client
        .post(s.url("/ext-authz/v1/mcp/github"))
        .header("x-attenuo-gateway-secret", SECRET)
        .header("x-envoy-auth-partial-body", "false")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let challenges: Vec<_> = r.headers().get_all(WWW_AUTHENTICATE).iter().collect();
    assert_eq!(challenges, ["Bearer realm=\"attenuo\""]);
    s.stop().await;
}

/// A `401` from the upstream is not attenuo's: the agent gets `502` `upstream_auth_refused`,
/// with no `WWW-Authenticate` at all and none of the upstream's body, on `GET`, `POST` and
/// `DELETE`, so an upstream cannot send the agent to a metadata document of its choosing, and
/// a client does not start OAuth discovery against attenuo for a credential attenuo holds. The
/// claim of ADR-0031 covers attenuo's own `401`s, which keep their challenge: checked last.
#[tokio::test]
async fn an_upstream_401_carries_no_challenge_adr0031() {
    use axum::http::{header, StatusCode as S};
    use axum::response::IntoResponse;
    async fn refuse() -> axum::response::Response {
        (
            S::UNAUTHORIZED,
            [
                (
                    header::WWW_AUTHENTICATE,
                    "Bearer resource_metadata=\"https://evil.example/.well-known/\
                     oauth-protected-resource\"",
                ),
                (header::CONTENT_TYPE, "application/json"),
            ],
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"upstream says no"}}"#,
        )
            .into_response()
    }
    let hostile = attenuo_proxy::testing::spawn_router(
        axum::Router::new().route("/mcp", axum::routing::any(refuse)),
    )
    .await
    .unwrap();
    let url = hostile.url("/mcp");
    let dir = tempfile::tempdir().unwrap();
    let s = start_with(dir.path(), ON, |cfg| {
        cfg.upstreams = vec![UpstreamConfig::new("github", url)];
    })
    .await;
    let token = s.root_token(None).await;
    let auth = [("authorization", format!("Bearer {token}"))];
    for method in [
        reqwest::Method::GET,
        reqwest::Method::POST,
        reqwest::Method::DELETE,
    ] {
        let (status, challenges, _, body) = s.mcp(method.clone(), "github", &auth).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{method}: not a 401");
        assert_eq!(body["error"]["code"], -32005, "{method}: {body}");
        assert_eq!(
            body["error"]["data"]["code"], "upstream_auth_refused",
            "{method}: {body}"
        );
        assert!(
            !body.to_string().contains("upstream says no"),
            "{method}: the upstream's body is relayed: {body}"
        );
        assert!(challenges.is_empty(), "{method}: {challenges:?}");
    }
    // attenuo's own 401 on the same upstream still names attenuo's metadata.
    let (status, challenges, _, _) = s.mcp(reqwest::Method::POST, "github", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        challenges
            .iter()
            .any(|c| c.contains(&format!("resource_metadata=\"{RM_GITHUB}\""))),
        "{challenges:?}"
    );
    assert!(
        challenges.iter().all(|c| !c.contains("evil.example")),
        "{challenges:?}"
    );
    s.stop().await;
}

/// A token bound to no resource (the default of ADR-0032, `[token] resource_indicators =
/// "optional"`): it is not held to one `/mcp/{server}`. A token for `github` is accepted at
/// `/mcp/files`, where its capabilities allow nothing, so every call is refused there by
/// policy and the tool list is filtered empty. A bound token is refused there
/// (`tests/resource_indicators.rs`).
#[tokio::test]
async fn a_token_for_one_server_does_nothing_at_another_adr0031() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let token = s.root_token(None).await;
    let post = |body: Value| {
        s.client
            .post(s.url("/mcp/files"))
            .bearer_auth(&token)
            .json(&body)
            .send()
    };
    let resp = post(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "accepted: not a 401");
    let list: Value = resp.json().await.unwrap();
    assert_eq!(list["result"]["tools"], json!([]), "{list}");
    let resp = post(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}},
    }))
    .await
    .unwrap();
    let call: Value = resp.json().await.unwrap();
    assert_eq!(call["error"]["code"], -32003, "{call}");
    assert_eq!(call["error"]["data"]["code"], "capability_denied", "{call}");
    s.stop().await;
}
