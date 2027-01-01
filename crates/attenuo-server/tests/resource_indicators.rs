//! ADR-0032: RFC 8707 resource indicators, over real sockets. `POST /token` takes `resource`
//! (the canonical URL of an MCP endpoint, the `resource` of its RFC 9728 metadata), puts it in
//! the token's `aud` after the audience, and the proxy, the gateway route and AuthZEN hold a
//! bound token to its resources. A token without resources works as before.

// Configs are built from TOML text, then given a few paths.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::path::Path;
use std::sync::Arc;

use attenuo_policy::authzen;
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

const ADMIN: &str = "resource-test-admin-0123456789abcdef";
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
    start_tweaked(dir, text, |_| {}).await
}

/// [`start`], with `tweak` applied to the config last.
async fn start_tweaked(dir: &Path, text: &str, tweak: impl FnOnce(&mut Config)) -> Server {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let mut cfg = Config::from_toml(text).unwrap();
    cfg.issuer.private_key_pem_path = Some(dir.join("issuer.pem"));
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.upstreams = vec![
        UpstreamConfig::new("github", upstream_task.url("/mcp")),
        UpstreamConfig::new("files", upstream_task.url("/mcp")),
        // A third endpoint, for a token refused at two servers (no capability needed).
        UpstreamConfig::new("notes", upstream_task.url("/mcp")),
    ];
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    // `public_url` is not loopback, and the tests ask for both on the main listener.
    cfg.dev.allow_root_mint_off_loopback = true;
    cfg.admin.serve_on_main_listener = true;
    cfg.agents = common::agent_configs(&["coder", "reviewer", "tester"], secret);
    cfg.ext_authz = ["github", "files", "notes"]
        .iter()
        .map(|s| attenuo_proxy::ExtAuthzRoute {
            server: (*s).into(),
            secret_sha256: common::sha256_hex(GATEWAY_SECRET),
            dpop_url: None,
        })
        .collect();
    // `read_file` on both servers in the catalog,
    let read = || attenuo_policy::ToolAttrs::new().readonly(true);
    cfg.policy.catalog = ["github", "files"]
        .iter()
        .map(|s| ((*s).to_string(), [("read_file".to_string(), read())].into()))
        .collect();
    // And a policy that permits it: what is left to refuse is the binding.
    let policies = dir.join("policies.cedar");
    std::fs::write(&policies, "permit(principal, action, resource);\n").unwrap();
    cfg.policy.policies_path = Some(policies);
    tweak(&mut cfg);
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

    /// Every audit record with `reason`.
    async fn records_with(&self, reason: &str) -> Vec<Value> {
        let resp = self
            .client
            .get(self.url("/admin/audit?from=1&limit=1000"))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["record"].clone())
            .filter(|r| r["reason"] == reason)
            .collect()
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
    // The refusals below are attenuo's own: none of them reaches an upstream.
    let forwarded = s._upstream.recorded_requests().len();
    assert!(forwarded > 0, "the upstream records what reaches it");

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
    assert_eq!(s._upstream.recorded_requests().len(), forwarded);
    s.stop().await;
}

/// Resource refusals are bounded as lease refusals are: within `[proxy] record_window_seconds`
/// one record per delegation chain, tool and reason. Every repeat is still refused with a
/// `401`, and names the window's record. Another tool, or another token's chain, is recorded
/// on its own.
#[tokio::test]
async fn resource_refusals_are_recorded_once_per_window_adr0032() {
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
    let mut ids = Vec::new();
    for _ in 0..4 {
        let (status, challenges, id, body) =
            s.mcp(reqwest::Method::POST, "files", &token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_refused(&challenges, &body, "resource_mismatch", "files");
        ids.push(id.expect("X-Attenuo-Decision-Id"));
    }
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
    let records = s.records_with("resource_mismatch").await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["tool"], "http.POST");

    // Another tool, and another chain, each get their own record.
    let (status, _, _, _) = s.mcp(reqwest::Method::GET, "files", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let other = s
        .exchange(&root, "reviewer", &["github:read_file"], json!(GITHUB))
        .await;
    let (status, _, id, _) = s.mcp(reqwest::Method::POST, "files", &other, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(id.unwrap(), ids[0]);
    assert_eq!(s.records_with("resource_mismatch").await.len(), 3);

    // Another server in the same window: its own record, naming that server, and the repeat
    // at `files` still names the `files` record.
    let (status, _, notes_id, _) = s.mcp(reqwest::Method::POST, "notes", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let notes_id = notes_id.unwrap();
    assert_ne!(notes_id, ids[0]);
    assert_eq!(s.record(&notes_id).await["server"], "notes");
    let (_, _, again, _) = s.mcp(reqwest::Method::POST, "files", &token, None).await;
    assert_eq!(again.as_deref(), Some(ids[0].as_str()));
    assert_eq!(s.record(&ids[0]).await["server"], "files");
    let (_, _, again, _) = s.mcp(reqwest::Method::POST, "notes", &token, None).await;
    assert_eq!(again.as_deref(), Some(notes_id.as_str()));
    assert_eq!(s.records_with("resource_mismatch").await.len(), 4);

    // The gateway route keeps its own window: its first refusal is recorded, and repeats
    // there name that record, never one of `/mcp/files`.
    let gateway_id = |body: &Value| {
        body["error"]["data"]["decision_id"]
            .as_str()
            .map(str::to_owned)
    };
    let (status, first) = s.gateway(&token, "files").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{first}");
    let first = gateway_id(&first).expect("decision_id");
    assert_ne!(first, ids[0]);
    let (_, again) = s.gateway(&token, "files").await;
    assert_eq!(gateway_id(&again), Some(first));
    assert_eq!(s.records_with("resource_mismatch").await.len(), 5);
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
}

/// An `[issuer] audience` that is the URL of any endpoint could not be told from a resource:
/// the server does not start, and the error names the upstream. The URL of an upstream that
/// is not configured, or a URL near one, is an ordinary audience.
#[test]
fn an_audience_that_is_an_endpoint_url_does_not_start_adr0032() {
    let build = |audience: &str| {
        let mut cfg = Config::from_toml(&ON.replace("attenuo-test", audience)).unwrap();
        cfg.admin.token = Some(ADMIN.into());
        cfg.admin.serve_on_main_listener = true;
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.upstreams = vec![
            UpstreamConfig::new("files", "http://127.0.0.1:9/mcp"),
            UpstreamConfig::new("github", "http://127.0.0.1:9/mcp"),
        ];
        attenuo_server::build(&cfg).map(|_| ())
    };
    for (audience, server) in [(GITHUB, "github"), (FILES, "files")] {
        let Err(err) = build(audience) else {
            panic!("{audience}: started");
        };
        let text = err.to_string();
        assert!(text.contains("[issuer] audience"), "{text}");
        assert!(text.contains(&format!("{server:?}")), "{text}");
    }
    for audience in [
        "https://attenuo.example/mcp/other".to_string(),
        format!("{GITHUB}/"),
        BASE.to_string(),
    ] {
        build(&audience).unwrap_or_else(|e| panic!("{audience}: {e}"));
    }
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
    // A DPoP-bound token gets a `DPoP` challenge (RFC 9449 §7.1), as its other refusals do.
    assert_eq!(
        body["error"]["data"]["reason"], "resource_mismatch",
        "{body}"
    );
    assert_eq!(
        challenges,
        [format!(
            "DPoP error=\"invalid_token\", error_description=\"resource_mismatch\", \
             algs=\"EdDSA ES256\", \
             resource_metadata=\"{BASE}/.well-known/oauth-protected-resource/mcp/files\""
        )]
    );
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

    // The dry run answers what the evaluation would, without a record.
    let dry = |server: &str| {
        s.client
            .post(s.url("/admin/policies/evaluate"))
            .bearer_auth(ADMIN)
            .json(&json!({
                "token": token,
                "subject": {"type": "agent", "id": ""},
                "action": {"name": "read_file"},
                "resource": {"type": "tool", "id": format!("{server}/read_file")},
            }))
            .send()
    };
    let d: Value = dry("files").await.unwrap().json().await.unwrap();
    assert_eq!(d["decision"], "deny", "{d}");
    assert_eq!(d["reason"], "resource_mismatch", "{d}");
    let d: Value = dry("github").await.unwrap().json().await.unwrap();
    assert_eq!(d["decision"], "allow", "{d}");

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
    // The server it is bound to answers with its capability there.
    let r: Value = search("github").await.unwrap().json().await.unwrap();
    assert_eq!(
        r["results"],
        json!([{"name": "read_file", "properties": {"server": "github"}}]),
        "{r}"
    );
    s.stop().await;
}

const PEP_SECRET: &str = "pep-secret-for-tests";

/// A server from `text` that takes unsigned chains from the `[[peps]]` entry `gateway`.
async fn start_with_pep(dir: &Path, text: &str) -> Server {
    start_tweaked(dir, text, |cfg| {
        cfg.authzen.allow_unsigned_chain = true;
        cfg.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            common::sha256_hex(PEP_SECRET),
        )];
    })
    .await
}

impl Server {
    /// The delegation chain of `token`, as a PEP that verified it would send it.
    fn chain_of(&self, token: &str) -> attenuo_core::DelegationChain {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify_ignoring_resources(token, OffsetDateTime::now_utc())
            .unwrap()
            .chain
    }

    /// `POST /access/v1/{path}` from the PEP `gateway` with `chain` in the body and no bearer:
    /// an evaluation of `server/read_file`, or (`search`) an action search on `server`.
    async fn pep(
        &self,
        chain: &attenuo_core::DelegationChain,
        server: &str,
        search: bool,
    ) -> Value {
        let call = attenuo_core::ToolCall::new(server, "read_file", json!({}));
        let mut body = serde_json::to_value(authzen::to_request(chain, &call)).unwrap();
        let obj = body.as_object_mut().unwrap();
        obj.insert("pep_id".into(), json!("gateway"));
        obj.insert("pep_secret".into(), json!(PEP_SECRET));
        let path = if search {
            obj.remove("action");
            obj.insert(
                "resource".into(),
                json!({"type": "mcp_server", "id": server}),
            );
            "/access/v1/search/action"
        } else {
            "/access/v1/evaluation"
        };
        let resp = self
            .client
            .post(self.url(path))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let v: Value = resp.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }
}

/// An unsigned chain from a `[[peps]]` entry is held to the resources of the token it came
/// from, read from its last hop's lease (recorded when the token was issued), as a bearer is:
/// a token bound to `github` that also holds a `files` capability gets `decision: false` with
/// a deny record for `files`, and its search for `files` finds nothing. Without this, a PEP
/// could send the chain of a bound token for a server the token is not bound to.
#[tokio::test]
async fn unsigned_pep_chains_are_held_to_their_resources_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let s = start_with_pep(dir.path(), ON).await;
    let root = s.root().await;
    let token = s
        .exchange(
            &root,
            "coder",
            &["github:read_file", "files:read_file"],
            json!(GITHUB),
        )
        .await;
    let chain = s.chain_of(&token);
    let a = s.pep(&chain, "files", false).await;
    assert_eq!(a["decision"], false, "{a}");
    assert_eq!(a["context"]["reason"], "resource_mismatch", "{a}");
    let record = s
        .record(a["context"]["decision_id"].as_str().unwrap())
        .await;
    assert_eq!(record["decision"], "deny");
    assert_eq!(record["reason"], "resource_mismatch");
    assert_eq!(record["server"], "files");
    let a = s.pep(&chain, "github", false).await;
    assert_eq!(a["decision"], true, "{a}");

    let r = s.pep(&chain, "files", true).await;
    assert_eq!(r["results"], json!([]), "{r}");
    let r = s.pep(&chain, "github", true).await;
    assert_eq!(
        r["results"],
        json!([{"name": "read_file", "properties": {"server": "github"}}]),
        "{r}"
    );

    // The chain of an unbound token is decided as before, for either server.
    let unbound = s
        .exchange(&root, "reviewer", &["files:read_file"], Value::Null)
        .await;
    let a = s.pep(&s.chain_of(&unbound), "files", false).await;
    assert_eq!(a["decision"], true, "{a}");
    s.stop().await;
}

/// What the binding of a child does not cover against a PEP (ADR-0032). A PEP that sends
/// unsigned chains may send any prefix of a chain this server issued, an ancestor's chain, and
/// that prefix is held to the ancestor's resources. So the chain of an unbound root, whose
/// child is bound to `github`, is decided for `files` under `"optional"`, as the root's wider
/// capabilities are. Under `"required"` the same prefix is refused, `resource_required`.
#[tokio::test]
async fn an_ancestors_chain_from_a_pep_has_the_ancestors_binding_adr0032() {
    for (mode, decision, reason) in [
        ("optional", true, None),
        ("required", false, Some("resource_required")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let text = format!("{ON}\n[token]\nresource_indicators = \"{mode}\"\n");
        let s = start_with_pep(dir.path(), &text).await;
        let root = s.root().await;
        let child = s
            .exchange(
                &root,
                "coder",
                &["github:read_file", "files:read_file"],
                json!(GITHUB),
            )
            .await;
        let chain = s.chain_of(&child);
        // The child's own chain is held to `github`.
        let a = s.pep(&chain, "files", false).await;
        assert_eq!(a["context"]["reason"], "resource_mismatch", "{mode}: {a}");
        // Its one-hop prefix is the root's chain, which this server issued too.
        let prefix = attenuo_core::DelegationChain {
            originating_user: chain.originating_user.clone(),
            hops: chain.hops[..1].to_vec(),
        };
        assert_eq!(prefix, s.chain_of(&root));
        let a = s.pep(&prefix, "files", false).await;
        assert_eq!(a["decision"], decision, "{mode}: {a}");
        if let Some(reason) = reason {
            assert_eq!(a["context"]["reason"], reason, "{mode}: {a}");
        }
        s.stop().await;
    }
}

/// `"required"`: an unsigned chain whose last lease is bound to no resource is refused with
/// `resource_required`, as an unbound bearer is; the chain of a bound token works at its server.
#[tokio::test]
async fn required_refuses_unbound_pep_chains_adr0032() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("{ON}\n[token]\nresource_indicators = \"required\"\n");
    let s = start_with_pep(dir.path(), &text).await;
    let root = s.root().await;
    let a = s.pep(&s.chain_of(&root), "github", false).await;
    assert_eq!(a["decision"], false, "{a}");
    assert_eq!(a["context"]["reason"], "resource_required", "{a}");
    let unbound = s
        .exchange(&root, "reviewer", &["github:read_file"], Value::Null)
        .await;
    let a = s.pep(&s.chain_of(&unbound), "github", false).await;
    assert_eq!(a["context"]["reason"], "resource_required", "{a}");
    let r = s.pep(&s.chain_of(&unbound), "github", true).await;
    assert_eq!(r["results"], json!([]), "{r}");

    let bound = s
        .exchange(&root, "coder", &["github:read_file"], json!(GITHUB))
        .await;
    let a = s.pep(&s.chain_of(&bound), "github", false).await;
    assert_eq!(a["decision"], true, "{a}");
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
