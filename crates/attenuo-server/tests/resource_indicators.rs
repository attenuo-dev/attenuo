//! ADR-0032: RFC 8707 resource indicators, over real sockets. `POST /token` takes `resource`
//! (the canonical URL of an MCP endpoint, the `resource` of its RFC 9728 metadata), puts it in
//! the token's `aud` after the audience, and the proxy, the gateway route and AuthZEN hold a
//! bound token to its resources. A token without resources works as before.

// Configs are built from TOML text, then given a few paths.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::path::Path;
use std::sync::Arc;

use attenuo_proxy::testing::{FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::{AppState, Config};
use attenuo_token::DpopKey;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::header::WWW_AUTHENTICATE;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use common::Running;

const ADMIN: &str = "resource-test-admin";
const BASE: &str = "https://attenuo.example";
const GITHUB: &str = "https://attenuo.example/mcp/github";
const FILES: &str = "https://attenuo.example/mcp/files";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const GATEWAY_SECRET: &str = "gateway-secret-for-tests";

/// Discovery on (ADR-0031), so each endpoint has its canonical URL.
const ON: &str = r#"
[server]
public_url = "https://attenuo.example"

[issuer]
issuer = "https://attenuo.example"
audience = "attenuo-test"
"#;

fn secret(agent: &str) -> String {
    format!("{agent}-secret-for-tests")
}

struct Server {
    _upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Running,
    state: Arc<AppState>,
    client: reqwest::Client,
}

/// A server from `text` with the `github` and `files` upstreams, the dev root mint, agents
/// `coder`, `reviewer` and `tester`, and a gateway route for each server.
async fn start(dir: &Path, text: &str) -> Server {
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
    cfg.agents = common::agent_configs(&["coder", "reviewer", "tester"], secret);
    cfg.ext_authz = ["github", "files"]
        .iter()
        .map(|s| attenuo_proxy::ExtAuthzRoute {
            server: (*s).into(),
            secret_sha256: common::sha256_hex(GATEWAY_SECRET),
            dpop_url: None,
        })
        .collect();
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    Server {
        _upstream: upstream,
        _upstream_task: upstream_task,
        server: Running::start(cfg, state.clone(), router).await,
        state,
        client: reqwest::Client::new(),
    }
}

/// The payload of a JWT, unverified.
fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// The `code` of a REST error body, and the body.
async fn refusal(resp: reqwest::Response, status: StatusCode) -> (String, Value) {
    assert_eq!(resp.status(), status);
    let b: Value = resp.json().await.unwrap();
    (b["code"].as_str().unwrap_or_default().to_owned(), b)
}

impl Server {
    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    async fn stop(self) {
        let Self { server, state, .. } = self;
        server.stop(state).await;
    }

    /// An unbound root token for alice's planner with `github:*` and `files:*`.
    async fn root(&self) -> String {
        let resp = self
            .client
            .post(self.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({
                "subject": "alice",
                "issuer": "https://idp.example",
                "agent": "planner",
                "capabilities": ["github:*", "files:*"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// `POST /token`: exchange `parent` for `actor` with `caps`, `resource` as given (left
    /// out for `Value::Null`), and `dpop` as the `DPoP` header.
    async fn exchange_raw(
        &self,
        parent: &str,
        actor: &str,
        caps: &[&str],
        resource: Value,
        dpop: Option<String>,
    ) -> reqwest::Response {
        let caps: Vec<Value> = caps
            .iter()
            .map(|c| {
                let (s, t) = c.split_once(':').unwrap();
                json!({"server": s, "tool": t})
            })
            .collect();
        let mut body = json!({
            "grant_type": EXCHANGE,
            "subject_token": parent,
            "subject_token_type": JWT,
            "actor": actor,
            "authorization_details": [{"type": "attenuo_capabilities", "capabilities": caps}],
            "client_id": actor,
            "client_secret": secret(actor),
        });
        if !resource.is_null() {
            body["resource"] = resource;
        }
        let mut req = self.client.post(self.url("/token")).json(&body);
        if let Some(p) = dpop {
            req = req.header("DPoP", p);
        }
        req.send().await.unwrap()
    }

    /// [`Server::exchange_raw`] that must succeed: the new token.
    async fn exchange(&self, parent: &str, actor: &str, caps: &[&str], resource: Value) -> String {
        let resp = self.exchange_raw(parent, actor, caps, resource, None).await;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    /// `method /mcp/{server}` with `token` (and a DPoP proof when given): status, every
    /// `WWW-Authenticate` value, the `X-Attenuo-Decision-Id`, and the body.
    async fn mcp(
        &self,
        method: reqwest::Method,
        server: &str,
        token: &str,
        dpop: Option<String>,
    ) -> (StatusCode, Vec<String>, Option<String>, Value) {
        let mut req = self
            .client
            .request(method.clone(), self.url(&format!("/mcp/{server}")));
        if method == reqwest::Method::POST {
            req = req.json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
        }
        req = match dpop {
            Some(p) => req
                .header("authorization", format!("DPoP {token}"))
                .header("DPoP", p),
            None => req.bearer_auth(token),
        };
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let challenges = resp
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let id = resp
            .headers()
            .get("x-attenuo-decision-id")
            .map(|v| v.to_str().unwrap().to_owned());
        (
            status,
            challenges,
            id,
            resp.json().await.unwrap_or(Value::Null),
        )
    }

    /// The audit record with this id.
    async fn record(&self, id: &str) -> Value {
        let resp = self
            .client
            .get(self.url(&format!("/admin/audit/records/{id}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.unwrap()["entry"]["record"].clone()
    }

    /// `POST /access/v1/evaluation` with `token` as the bearer for `server/read_file`.
    async fn authzen(&self, token: &str, server: &str) -> Value {
        let resp = self
            .client
            .post(self.url("/access/v1/evaluation"))
            .bearer_auth(token)
            .json(&json!({
                "subject": {"type": "agent", "id": ""},
                "action": {"name": "read_file"},
                "resource": {"type": "tool", "id": format!("{server}/read_file")},
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }

    /// `POST /ext-authz/v1/mcp/{server}` for a `tools/list`, with the gateway secret.
    async fn gateway(&self, token: &str, server: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.url(&format!("/ext-authz/v1/mcp/{server}")))
            .header("x-attenuo-gateway-secret", GATEWAY_SECRET)
            .header("x-envoy-auth-partial-body", "false")
            .bearer_auth(token)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

/// The JSON-RPC `-32001` body of a `401` with `reason`, and the challenge of the endpoint.
fn assert_refused(challenges: &[String], body: &Value, reason: &str, server: &str) {
    assert_eq!(body["error"]["code"], -32001, "{body}");
    assert_eq!(body["error"]["data"]["reason"], reason, "{body}");
    assert_eq!(body["error"]["data"]["code"], reason, "{body}");
    assert!(body["error"]["data"]["decision_id"].is_string(), "{body}");
    assert_eq!(
        challenges,
        [format!(
            "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"{reason}\", \
             resource_metadata=\"{BASE}/.well-known/oauth-protected-resource/mcp/{server}\""
        )]
    );
}

/// ADR-0031 showed a token for `github` accepted at `/mcp/files`
/// (`a_token_for_one_server_does_nothing_at_another_adr0031`, the unbound case, unchanged).
/// Bound to `github`'s URL, the same token is refused at `/mcp/files` with a `401` that names
/// the metadata to start over from, and the refusal is recorded; at `/mcp/github` it works.
#[tokio::test]
async fn a_bound_token_for_one_server_is_refused_at_another_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    // Capabilities for both servers, bound to one: the binding alone refuses `files`.
    let token = s
        .exchange(
            &root,
            "coder",
            &["github:read_file", "files:read_file"],
            json!(GITHUB),
        )
        .await;
    assert_eq!(payload(&token)["aud"], json!(["attenuo-test", GITHUB]));

    let (status, _, _, list) = s.mcp(reqwest::Method::POST, "github", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert!(list["result"]["tools"].is_array(), "{list}");

    for method in [
        reqwest::Method::POST,
        reqwest::Method::GET,
        reqwest::Method::DELETE,
    ] {
        let (status, challenges, id, body) = s.mcp(method.clone(), "files", &token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_refused(&challenges, &body, "resource_mismatch", "files");
        let id = id.expect("X-Attenuo-Decision-Id");
        assert_eq!(body["error"]["data"]["decision_id"], id.as_str());
        let record = s.record(&id).await;
        assert_eq!(record["decision"], "deny");
        assert_eq!(record["reason"], "resource_mismatch");
        assert_eq!(record["server"], "files");
        assert_eq!(record["tool"], format!("http.{method}"));
    }
    s.stop().await;
}

/// A token bound to two endpoints works at both; one bound to none works everywhere, as before
/// resource indicators (its `aud` is the audience string). Form encoding repeats `resource`.
#[tokio::test]
async fn several_resources_and_unbound_tokens_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    assert_eq!(payload(&root)["aud"], json!("attenuo-test"));
    let both = s
        .exchange(
            &root,
            "coder",
            &["github:read_file", "files:read_file"],
            json!([GITHUB, FILES]),
        )
        .await;
    assert_eq!(
        payload(&both)["aud"],
        json!(["attenuo-test", FILES, GITHUB])
    );
    let unbound = s
        .exchange(&root, "reviewer", &["github:read_file"], Value::Null)
        .await;
    assert_eq!(payload(&unbound)["aud"], json!("attenuo-test"));
    for server in ["github", "files"] {
        for token in [&both, &unbound] {
            let (status, _, _, body) = s.mcp(reqwest::Method::POST, server, token, None).await;
            assert_eq!(status, StatusCode::OK, "{server}: {body}");
        }
    }
    // Renewing extends the lease and is no use at an endpoint: a bound token renews.
    let resp = s
        .client
        .post(s.url("/token/renew"))
        .bearer_auth(&both)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // RFC 8707 §2 in form encoding: `resource` once per value.
    let body = serde_urlencoded::to_string([
        ("grant_type", EXCHANGE),
        ("subject_token", root.as_str()),
        ("subject_token_type", JWT),
        ("actor", "tester"),
        ("client_id", "tester"),
        ("client_secret", secret("tester").as_str()),
        ("scope", "github:read_file files:read_file"),
        ("resource", FILES),
        ("resource", GITHUB),
    ])
    .unwrap();
    let resp = s
        .client
        .post(s.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(
        payload(v["access_token"].as_str().unwrap())["aud"],
        json!(["attenuo-test", FILES, GITHUB])
    );
    s.stop().await;
}

/// `400 invalid_target` (RFC 8707 §2) with a specific `code` for each kind of refused
/// `resource`; none of them uses up the parent's one delegation to the actor.
#[tokio::test]
async fn refused_resources_at_the_token_endpoint_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    for bad in [
        json!(BASE),
        json!(format!("{BASE}/")),
        json!(format!("{GITHUB}/")),
        json!("https://ATTENUO.example/mcp/github"),
        json!(format!("{GITHUB}#x")),
        json!(format!("{BASE}/mcp/other")),
        json!("https://elsewhere.example/mcp/github"),
        json!([GITHUB, "mcp/files"]),
    ] {
        let (code, b) = refusal(
            s.exchange_raw(&root, "coder", &["github:read_file"], bad.clone(), None)
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(code, "resource_unknown", "{bad}: {b}");
        assert_eq!(b["error"], "invalid_target", "{b}");
        assert_eq!(b["error_description"], "resource_unknown", "{b}");
        assert!(b.get("decision_id").is_none(), "not audited: {b}");
    }
    let (code, b) = refusal(
        s.exchange_raw(&root, "coder", &["github:read_file"], json!(FILES), None)
            .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(code, "resource_without_capability", "{b}");
    assert_eq!(b["error"], "invalid_target", "{b}");
    let (code, _) = refusal(
        s.exchange_raw(&root, "coder", &["github:read_file"], json!(3), None)
            .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(code, "malformed_request");
    // None of those used up the delegation to `coder`.
    s.exchange(&root, "coder", &["github:read_file"], json!(GITHUB))
        .await;
    s.stop().await;
}

/// An exchange keeps the parent's resources when it names none, narrows them when it names
/// some of them, and is refused (audited as `exchange_widening`) when it names another one.
#[tokio::test]
async fn an_exchange_keeps_or_narrows_and_never_widens_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    let both = s
        .exchange(
            &root,
            "coder",
            &["github:*", "files:*"],
            json!([GITHUB, FILES]),
        )
        .await;
    let kept = s
        .exchange(
            &both,
            "reviewer",
            &["github:read_file", "files:read_file"],
            Value::Null,
        )
        .await;
    assert_eq!(
        payload(&kept)["aud"],
        json!(["attenuo-test", FILES, GITHUB])
    );
    let narrowed = s
        .exchange(
            &both,
            "tester",
            &["github:read_file", "files:read_file"],
            json!(GITHUB),
        )
        .await;
    assert_eq!(payload(&narrowed)["aud"], json!(["attenuo-test", GITHUB]));
    let (status, challenges, _, body) =
        s.mcp(reqwest::Method::POST, "files", &narrowed, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_refused(&challenges, &body, "resource_mismatch", "files");

    // A child of a token bound to both may name one of them.
    let resp = s
        .exchange_raw(&kept, "tester", &["files:read_file"], json!(FILES), None)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // From a token bound to `github` only, `files` is a widening.
    let only_github = s
        .exchange(&root, "reviewer", &["github:*", "files:*"], json!(GITHUB))
        .await;
    let (code, b) = refusal(
        s.exchange_raw(
            &only_github,
            "tester",
            &["files:read_file"],
            json!(FILES),
            None,
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(code, "resource_exceeds_parent", "{b}");
    assert_eq!(b["error"], "invalid_target", "{b}");
    let id = b["decision_id"].as_str().expect("audited").to_owned();
    let record = s.record(&id).await;
    assert_eq!(record["reason"], "exchange_widening");
    assert_eq!(record["tool"], "token.exchange");
    // And with both, one of which the parent lacks.
    let (code, _) = refusal(
        s.exchange_raw(
            &only_github,
            "tester",
            &["github:read_file", "files:read_file"],
            json!([GITHUB, FILES]),
            None,
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(code, "resource_exceeds_parent");
    s.stop().await;
}

/// `[token] resource_indicators = "required"`: a token bound to no resource is refused at the
/// proxy, the gateway route and AuthZEN; a bound one works at its endpoint.
#[tokio::test]
async fn required_refuses_unbound_tokens_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("{ON}\n[token]\nresource_indicators = \"required\"\n");
    let s = start(dir.path(), &text).await;
    let root = s.root().await;
    let (status, challenges, _, body) = s.mcp(reqwest::Method::POST, "github", &root, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_refused(&challenges, &body, "resource_required", "github");
    let (status, body) = s.gateway(&root, "github").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["data"]["code"], "resource_required", "{body}");
    let a = s.authzen(&root, "github").await;
    assert_eq!(a["decision"], false);
    assert_eq!(a["context"]["reason"], "resource_required", "{a}");

    // An unbound root still exchanges: the binding is checked where a token is used.
    let bound = s
        .exchange(&root, "coder", &["github:read_file"], json!(GITHUB))
        .await;
    let (status, _, _, body) = s.mcp(reqwest::Method::POST, "github", &bound, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    s.stop().await;
}

/// `"required"` with discovery off would refuse every token: the server does not start.
#[tokio::test]
async fn required_without_discovery_does_not_start_adr0032() {
    for text in [
        "[token]\nresource_indicators = \"required\"\n".to_string(),
        format!("{ON}\n[oauth_discovery]\nmode = \"off\"\n[token]\nresource_indicators = \"required\"\n"),
    ] {
        let mut cfg = Config::from_toml(&text).unwrap();
        cfg.audit.sqlite_path = ":memory:".into();
        let Err(err) = attenuo_server::build(&cfg) else {
            panic!("{text}: started");
        };
        assert!(
            err.to_string().contains("resource_indicators = \"required\""),
            "{err}"
        );
    }
    // An audience that is an endpoint's URL could not be told from a resource.
    let mut cfg = Config::from_toml(&ON.replace("attenuo-test", GITHUB)).unwrap();
    cfg.audit.sqlite_path = ":memory:".into();
    cfg.upstreams = vec![UpstreamConfig::new("github", "http://127.0.0.1:9/mcp")];
    let Err(err) = attenuo_server::build(&cfg) else {
        panic!("started");
    };
    assert!(err.to_string().contains("[issuer] audience"), "{err}");
}

/// Discovery off (no `public_url`), or `resource_indicators = "off"`: `resource` is refused
/// with `resource_unavailable`, and tokens without one work as before.
#[tokio::test]
async fn no_canonical_url_or_off_refuses_resource_adr0032() {
    let no_discovery = r#"
[issuer]
issuer = "https://attenuo.example"
audience = "attenuo-test"
"#;
    let off = format!("{ON}\n[token]\nresource_indicators = \"off\"\n");
    for text in [no_discovery, off.as_str()] {
        let dir = tempfile::tempdir().unwrap();
        let s = start(dir.path(), text).await;
        let root = s.root().await;
        let (code, b) = refusal(
            s.exchange_raw(&root, "coder", &["github:read_file"], json!(GITHUB), None)
                .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(code, "resource_unavailable", "{b}");
        assert_eq!(b["error"], "invalid_target", "{b}");
        let token = s
            .exchange(&root, "coder", &["github:read_file"], Value::Null)
            .await;
        for server in ["github", "files"] {
            let (status, _, _, body) = s.mcp(reqwest::Method::POST, server, &token, None).await;
            assert_eq!(status, StatusCode::OK, "{text} {server}: {body}");
        }
        s.stop().await;
    }
}

/// A DPoP-bound token with a resource: the proof and the binding are both checked.
#[tokio::test]
async fn dpop_bound_tokens_with_resources_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    let key = DpopKey::generate().unwrap();
    let now = OffsetDateTime::now_utc;
    let proof = key.proof("POST", &format!("{BASE}/token"), None, now());
    let resp = s
        .exchange_raw(
            &root,
            "coder",
            &["github:read_file", "files:read_file"],
            json!(GITHUB),
            Some(proof),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["token_type"], "DPoP");
    let token = v["access_token"].as_str().unwrap().to_owned();
    let p = payload(&token);
    assert!(p["cnf"]["jkt"].is_string(), "{p}");
    assert_eq!(p["aud"], json!(["attenuo-test", GITHUB]));
    let proof_for =
        |server: &str| key.proof("POST", &format!("{BASE}/mcp/{server}"), Some(&token), now());
    let (status, _, _, body) = s
        .mcp(
            reqwest::Method::POST,
            "github",
            &token,
            Some(proof_for("github")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, challenges, _, body) = s
        .mcp(
            reqwest::Method::POST,
            "files",
            &token,
            Some(proof_for("files")),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_refused(&challenges, &body, "resource_mismatch", "files");
    // Without a proof the DPoP refusal comes first: the token is not verified for anyone.
    let (status, _, _, body) = s.mcp(reqwest::Method::POST, "files", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["data"]["reason"], "dpop_required", "{body}");
    s.stop().await;
}

/// AuthZEN and the gateway route hold a bearer to its resources, as the proxy does: a
/// `decision: false` with a record for AuthZEN, a `401` for the gateway. Action search finds
/// nothing for a server the bearer is not bound to.
#[tokio::test]
async fn authzen_and_the_gateway_route_check_resources_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let root = s.root().await;
    let token = s
        .exchange(
            &root,
            "coder",
            &["github:read_file", "files:read_file"],
            json!(GITHUB),
        )
        .await;
    let a = s.authzen(&token, "files").await;
    assert_eq!(a["decision"], false, "{a}");
    assert_eq!(a["context"]["reason"], "resource_mismatch", "{a}");
    let record = s
        .record(a["context"]["decision_id"].as_str().unwrap())
        .await;
    assert_eq!(record["reason"], "resource_mismatch");
    assert_eq!(record["server"], "files");
    let a = s.authzen(&token, "github").await;
    assert_ne!(a["context"]["reason"], "resource_mismatch", "{a}");
    // Unbound tokens are decided as before.
    let a = s.authzen(&root, "files").await;
    assert_ne!(a["context"]["reason"], "resource_mismatch", "{a}");

    let (status, body) = s.gateway(&token, "files").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["data"]["code"], "resource_mismatch", "{body}");
    let (status, body) = s.gateway(&token, "github").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let search = |server: &str| {
        s.client
            .post(s.url("/access/v1/search/action"))
            .bearer_auth(&token)
            .json(&json!({
                "subject": {"type": "agent", "id": ""},
                "resource": {"type": "mcp_server", "id": server},
            }))
            .send()
    };
    let r: Value = search("files").await.unwrap().json().await.unwrap();
    assert_eq!(r["results"], json!([]), "{r}");
    s.stop().await;
}

/// The protected resource metadata advertises nothing new: RFC 8707 defines no metadata
/// member, and the `resource` a client sends is the one already there.
#[tokio::test]
async fn the_metadata_is_unchanged_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start(dir.path(), ON).await;
    let prm: Value = s
        .client
        .get(s.url("/.well-known/oauth-protected-resource/mcp/github"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], GITHUB);
    let mut keys: Vec<&str> = prm
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "authorization_servers",
            "bearer_methods_supported",
            "dpop_signing_alg_values_supported",
            "resource"
        ]
    );
    s.stop().await;
}
