//! The server's self-fence (ADR-0037 section 2; plan PR 7b), on SQLite with a leadership the
//! test sets (`Leadership::manual`): what a node that does not lead answers on every route of
//! every listener, `/leaderz` and `/readyz`, and its open streams. The Postgres half (two nodes
//! on one database, a takeover, a node deposed before it noticed) is in `cluster_postgres.rs`.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_policy::ToolAttrs;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::{ExtAuthzRoute, UpstreamConfig};
use attenuo_server::cluster::{Leadership, ANY_NODE_ROUTES, LEADER_ONLY_ROUTES};
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};

const ADMIN: &str = "leadership-admin";

const CONFIG: &str = r#"
[server]
public_url = "https://attenuo.example"

[issuer]
issuer = "https://attenuo.example"
audience = "attenuo-test"
"#;

struct Harness {
    main: Spawned,
    admin: Spawned,
    console: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
    _upstream: Spawned,
    _dir: tempfile::TempDir,
}

impl Harness {
    /// A server with every optional route mounted (discovery, `[[ext_authz]]`, the root mint,
    /// the console), whose leadership serves at `serving`.
    async fn start(serving: Option<u64>, recheck_seconds: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, "permit(principal, action, resource);").unwrap();
        let upstream = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
        let upstream_task = upstream.spawn().await.unwrap();
        let mut cfg = Config::from_toml(CONFIG).unwrap();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
        cfg.audit.sqlite_path = dir
            .path()
            .join("audit.sqlite")
            .to_string_lossy()
            .into_owned();
        cfg.policy.policies_path = Some(policy);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([("read_file".to_string(), ToolAttrs::new())]),
        )]);
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream_task.url("/mcp"))];
        cfg.ext_authz = vec![ExtAuthzRoute {
            server: "github".into(),
            secret_sha256: {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(b"gateway"))
            },
            dpop_url: None,
        }];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.proxy.stream_recheck_seconds = recheck_seconds;
        let state = Arc::new(
            AppState::from_config_with_leadership(
                &cfg,
                attenuo_core::clock::system_clock(),
                Leadership::manual(serving),
            )
            .unwrap(),
        );
        let main = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
        let admin = attenuo_server::admin_router(state.clone());
        let console = attenuo_server::admin_ui::router(state.clone(), &cfg);
        Self {
            main: spawn_router(main).await.unwrap(),
            admin: spawn_router(admin).await.unwrap(),
            console: spawn_router(console).await.unwrap(),
            state,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            _upstream: upstream_task,
            _dir: dir,
        }
    }

    /// `method path` on `on`, as the admin, with a JSON body `{}` for a `POST`: the status and
    /// the JSON body (`Null` when it is not JSON).
    async fn send(&self, on: &Spawned, method: &str, path: &str) -> (StatusCode, Value) {
        let url = on.url(path);
        let req = match method {
            "GET" => self.client.get(url),
            _ => self.client.post(url).json(&json!({})),
        };
        let resp = req
            .bearer_auth(ADMIN)
            .header("accept", "application/json, text/event-stream")
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.json().await.unwrap_or(Value::Null);
        (status, body)
    }

    async fn mint_root(&self) -> String {
        let (status, v) = self
            .send_json(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example",
                       "agent": "planner", "capabilities": ["github:*"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn send_json(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.main.url(path))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }
}

/// The stable code of an answer: REST `code`, or JSON-RPC `error.data.code`.
fn code_of(v: &Value) -> Option<&str> {
    v["code"].as_str().or(v["error"]["data"]["code"].as_str())
}

/// A route template with its parameters filled in.
fn concrete(route: &str) -> String {
    route
        .replace("{server}", "github")
        .replace("{lease_id}", "lease-1")
        .replace("{id}", "00000000-0000-0000-0000-000000000001")
        .replace("{seq}", "1")
        .replace("{file}", "app.js")
}

/// Which listener mounts a route: the console's own, the admin listener's, or the main one.
fn listener_of<'h>(h: &'h Harness, route: &str) -> Option<&'h Spawned> {
    match route {
        "/" | "/admin/ui" | "/favicon.svg" | "/admin/ui/" | "/admin/ui/{file}" => Some(&h.console),
        // The metrics listener's router and the proxy crate's test fake: not wrapped.
        "/metrics" | "/mcp" => None,
        _ => Some(&h.main),
    }
}

/// On a node that does not lead, every leader-only route answers `503 not_leader` on every
/// listener that mounts it, for `GET` and `POST`, with the admin's credentials, before the
/// route runs; every route served on any node answers something else. A node that leads
/// answers no route `not_leader`.
#[tokio::test]
async fn a_standby_answers_not_leader_on_every_leader_only_route() {
    let h = Harness::start(None, 2).await;
    for (route, why) in LEADER_ONLY_ROUTES {
        let path = concrete(route);
        for method in ["GET", "POST"] {
            let mut listeners = vec![&h.main];
            if route.starts_with("/admin/") {
                listeners.push(&h.admin);
                listeners.push(&h.console);
            }
            for on in listeners {
                let (status, body) = h.send(on, method, &path).await;
                assert_eq!(
                    status,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{method} {path} ({why}): {body}"
                );
                assert_eq!(
                    code_of(&body),
                    Some("not_leader"),
                    "{method} {path}: {body}"
                );
            }
        }
    }
    // A path nothing mounts is leader-only too.
    let (status, body) = h.send(&h.main, "GET", "/nowhere").await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader"))
    );
    // The allowlist, spelled out: a route added to it must be added here too, after checking
    // that it reads no store and changes nothing (a write on a standby is refused by the
    // database anyway, but the route should not get that far).
    let allowed: Vec<&str> = ANY_NODE_ROUTES.iter().map(|(r, _)| *r).collect();
    assert_eq!(
        allowed,
        [
            "/healthz",
            "/readyz",
            "/leaderz",
            "/.well-known/jwks.json",
            "/.well-known/authzen-configuration",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp/{server}",
            "/.well-known/oauth-authorization-server",
            "/admin/whoami",
            "/",
            "/admin/ui",
            "/favicon.svg",
            "/admin/ui/",
            "/admin/ui/{file}",
            "/metrics",
            "/mcp",
        ]
    );
    let records = h.state.audit.len().unwrap();
    for (route, _) in ANY_NODE_ROUTES {
        let Some(on) = listener_of(&h, route) else {
            continue;
        };
        let (status, body) = h.send(on, "GET", &concrete(route)).await;
        assert_ne!(code_of(&body), Some("not_leader"), "GET {route}: {body}");
        let expected_503 = *route == "/leaderz";
        assert_eq!(
            status == StatusCode::SERVICE_UNAVAILABLE,
            expected_503,
            "GET {route}: {status} {body}"
        );
        // A POST to a route served on any node is no write either.
        let (status, body) = h.send(on, "POST", &concrete(route)).await;
        assert!(!status.is_success(), "POST {route}: {status} {body}");
    }
    assert_eq!(
        h.state.audit.len().unwrap(),
        records,
        "a standby wrote a record"
    );
    let (status, body) = h.send(&h.main, "GET", "/leaderz").await;
    assert_eq!(
        (status, body),
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    // Healthy all the same: readiness is not leadership.
    let (status, body) = h.send(&h.main, "GET", "/readyz").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["checks"]["leader"], "standby");

    // The same server once it leads: nothing answers `not_leader`.
    h.state.leadership.set_serving(Some(1));
    for (route, _) in LEADER_ONLY_ROUTES.iter().chain(ANY_NODE_ROUTES) {
        let Some(on) = listener_of(&h, route) else {
            continue;
        };
        for method in ["GET", "POST"] {
            let (_, body) = h.send(on, method, &concrete(route)).await;
            assert_ne!(
                code_of(&body),
                Some("not_leader"),
                "{method} {route}: {body}"
            );
        }
    }
    let (status, body) = h.send(&h.main, "GET", "/leaderz").await;
    assert_eq!((status, body), (StatusCode::OK, json!({"leader": true})));
}

/// On SQLite the server is the only node: `/leaderz` is 200 and `/readyz` keeps its body.
#[tokio::test]
async fn the_only_node_leads_and_its_readiness_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    assert!(state.leadership.is_single());
    let server = spawn_router(router).await.unwrap();
    let get = |p: &str| reqwest::get(server.url(p));
    let r = get("/leaderz").await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap(), json!({"leader": true}));
    let r = get("/readyz").await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.json::<Value>().await.unwrap(),
        json!({"ready": true, "checks": {"audit": "ok", "audit_append": "ok", "leases": "ok"}})
    );
}

/// A node that stops leading ends its open MCP streams at their next re-check, with
/// `not_leader`, and writes no record for it (it could not: it does not lead).
#[tokio::test]
async fn a_node_that_stops_leading_ends_its_streams() {
    use futures_util::StreamExt;
    let h = Harness::start(Some(1), 1).await;
    let token = h.mint_root().await;
    let init = h
        .client
        .post(h.main.url("/mcp/github"))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(&token)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let sid = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let resp = h
        .client
        .get(h.main.url("/mcp/github"))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &sid)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let mut text = String::new();
    while !text.contains("\n\n") {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(10), stream.next())
            .await
            .expect("first event")
            .expect("stream open")
            .unwrap();
        text.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    let records = h.state.audit.len().unwrap();
    h.state.leadership.set_serving(None);
    // The re-check is a tokio interval of `stream_recheck_seconds`: on paused time the
    // runtime jumps to its next tick once every task waits.
    tokio::time::pause();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Some(Ok(chunk)) = stream.next().await {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream ends once the node no longer leads");
    tokio::time::resume();
    let last: Value = serde_json::from_str(
        text.split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["error"]["data"]["code"], "not_leader", "{last}");
    assert_eq!(h.state.audit.len().unwrap(), records);
}
