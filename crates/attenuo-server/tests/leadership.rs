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
use attenuo_server::cluster::{Leadership, Listener, ANY_NODE_ROUTES, LEADER_ONLY_ROUTES};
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
        hang_watchdog();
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
        // A config file for the operators and agents reloads: the same server, the same
        // admin.
        let file = dir.path().join("attenuo.toml");
        let key = dir.path().join("issuer.pem");
        std::fs::write(
            &file,
            format!(
                "{CONFIG}private_key_pem_path = {:?}\n\n[audit]\nsqlite_path = {:?}\n\n\
                 [admin]\ntoken = \"{ADMIN}\"\n",
                key.to_string_lossy(),
                cfg.audit.sqlite_path,
            ),
        )
        .unwrap();
        cfg.source_path = Some(file);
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

/// The spawned router of a listener.
fn spawned(h: &Harness, on: Listener) -> &Spawned {
    match on {
        Listener::Main => &h.main,
        Listener::Admin => &h.admin,
        Listener::Console => &h.console,
        // Its routes are all leader-only, and this server has no such section.
        Listener::Scim => panic!("no route of the identity provider's listener is on any node"),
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
    use Listener::{Admin, Console, Main};
    let allowed: Vec<(&[Listener], &str)> =
        ANY_NODE_ROUTES.iter().map(|(on, r, _)| (*on, *r)).collect();
    let expected: Vec<(&[Listener], &str)> = vec![
        (&[Main], "/healthz"),
        (&[Main], "/readyz"),
        (&[Main], "/leaderz"),
        (&[Main, Admin], "/admin/cluster"),
        (&[Console], "/"),
        (&[Console], "/admin/ui"),
        (&[Console], "/favicon.svg"),
        (&[Console], "/admin/ui/"),
        (&[Console], "/admin/ui/{file}"),
    ];
    assert_eq!(allowed, expected);
    let records = h.state.unscoped_audit().len().unwrap();
    // Each entry on each router it names: mounted there (a path the router does not mount
    // is leader-only, so it would answer `not_leader`), and served.
    for (listeners, route, _) in ANY_NODE_ROUTES {
        for on in *listeners {
            let on = spawned(&h, *on);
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
    }
    // A template served on any node by one router is leader-only on the others.
    for (on, route) in [
        (&h.admin, "/healthz"),
        (&h.console, "/leaderz"),
        (&h.main, "/favicon.svg"),
    ] {
        let (status, body) = h.send(on, "GET", route).await;
        assert_eq!(
            (status, code_of(&body)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
            "GET {route}: {body}"
        );
    }
    assert_eq!(
        h.state.unscoped_audit().len().unwrap(),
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
    let leader_only = LEADER_ONLY_ROUTES.iter().map(|(r, _)| {
        let on: &[Listener] = if r.starts_with("/admin/") {
            &[Main, Admin, Console]
        } else {
            &[Main]
        };
        (on, *r)
    });
    let any = ANY_NODE_ROUTES.iter().map(|(on, r, _)| (*on, *r));
    for (listeners, route) in leader_only.chain(any) {
        for on in listeners {
            for method in ["GET", "POST"] {
                let (_, body) = h.send(spawned(&h, *on), method, &concrete(route)).await;
                assert_ne!(
                    code_of(&body),
                    Some("not_leader"),
                    "{method} {route}: {body}"
                );
            }
        }
    }
    let (status, body) = h.send(&h.main, "GET", "/leaderz").await;
    assert_eq!((status, body), (StatusCode::OK, json!({"leader": true})));
}

/// `GET /admin/cluster` on SQLite: the one node, leading, with the digests of its files and
/// of what it holds (the same), and no lease, record of the digests in force, other node or
/// stored key ceiling. It needs the `admin` role.
#[tokio::test]
async fn the_only_node_shows_itself_in_the_cluster_view() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policies.cedar");
    std::fs::write(&policy, "permit(principal, action, resource);").unwrap();
    let mut cfg = Config::from_toml(CONFIG).unwrap();
    cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
    cfg.policy.policies_path = Some(policy.clone());
    cfg.admin.token = Some(ADMIN.into());
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    assert!(state.leadership.is_single());
    let server = spawn_router(router).await.unwrap();
    let client = reqwest::Client::new();
    let view = || async {
        let r = client
            .get(server.url("/admin/cluster"))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let (status, v) = view().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["single_node"], true, "{v}");
    assert_eq!(v["node"]["role"], "leader", "{v}");
    assert_eq!(v["node"]["serving"], true, "{v}");
    assert_eq!(v["files"]["combined"], v["in_memory"]["combined"], "{v}");
    for set in ["keys", "policies", "operators", "agents", "tls"] {
        assert!(v["in_memory"]["digests"][set].is_string(), "{set}: {v}");
    }
    assert_eq!(v["in_memory"]["digests"]["tls"], "none", "{v}");
    for empty in ["lease", "clock", "in_force"] {
        assert_eq!(v[empty], Value::Null, "{empty}: {v}");
    }
    // Only with tenancy on.
    assert!(!v.to_string().contains("import_pins"), "{v}");
    for list in ["drift", "nodes", "key_ceilings"] {
        assert_eq!(v[list], json!([]), "{list}: {v}");
    }
    // The files change: the view shows it, the digests in memory stay.
    std::fs::write(&policy, "forbid(principal, action, resource);").unwrap();
    let (_, w) = view().await;
    assert_ne!(
        w["files"]["digests"]["policies"],
        v["files"]["digests"]["policies"]
    );
    assert_eq!(w["in_memory"], v["in_memory"]);
    assert_eq!(
        attenuo_server::operators::required_role(&reqwest::Method::GET, Some("/admin/cluster")),
        attenuo_server::operators::AdminRole::Admin
    );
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
    let records = h.state.unscoped_audit().len().unwrap();
    h.state.leadership.set_serving(None);
    // The re-check is a tokio interval of `stream_recheck_seconds` (1 here): tokio time is
    // moved past its next tick, and runs again before the wait for the stream's end. Paused
    // for that wait, the runtime could jump to the wait's own deadline while the end is still
    // on the socket, when no other timer is pending.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    tokio::time::resume();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Some(Ok(chunk)) = stream.next().await {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream ends once the node no longer leads");
    let last: Value = serde_json::from_str(
        text.split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["error"]["data"]["code"], "not_leader", "{last}");
    assert_eq!(h.state.unscoped_audit().len().unwrap(), records);
}

/// Send `method target` as raw HTTP/1.1 (so the target reaches the server as spelled), with
/// the admin's credential and a `{}` body for the methods that carry one: the status and the
/// whole answer.
async fn raw(on: &Spawned, method: &str, target: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let url = on.url("/");
    let addr = url
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_owned();
    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let body = if matches!(method, "POST" | "PUT" | "PATCH") {
        "{}"
    } else {
        ""
    };
    let req = format!(
        "{method} {target} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {ADMIN}\r\n\
         content-type: application/json\r\naccept: application/json, text/event-stream\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .expect("the server answers and closes")
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

/// On a standby, no spelling of a leader-only path (dot segments, encoded characters, doubled
/// slashes, case, a query or fragment that looks like a path) and no method gets past the gate:
/// the only answers below 400 are the any-node routes the spelling really names, and nothing
/// is recorded.
#[tokio::test]
async fn no_path_spelling_or_method_passes_the_gate_on_a_standby() {
    let h = Harness::start(None, 2).await;
    let records = h.state.unscoped_audit().len().unwrap();
    let targets = [
        "/admin/audit",
        "//admin/audit",
        "/admin//audit",
        "/admin/audit/",
        "/ADMIN/AUDIT",
        "/admin/%61udit",
        "/admin/whoami/../audit",
        "/admin/whoami/%2e%2e/audit",
        "/admin/whoami/..%2faudit",
        "/admin/whoami;x/../audit",
        "/healthz/../admin/audit",
        "/healthz/../token",
        "/healthz/%2e%2e/token",
        "/healthz?x=/../token",
        "/admin/ui/../audit",
        "/admin/ui/%2e%2e/audit",
        "/admin/ui/..%2faudit",
        "/admin/ui/..%2f..%2fadmin%2faudit",
        "/admin/ui/audit",
        "/admin/ui/whoami",
        "/mcp",
        "/mcp/",
        "/mcp/github",
        "/mcp/github/",
        "/Mcp/github",
        "/.well-known/oauth-protected-resource/mcp/github/../../../../token",
        "/.well-known/oauth-protected-resource/mcp/..%2f..%2f..%2ftoken",
        "/token",
        "/token/",
        "/token/renew",
        "//token",
        "/%74oken",
        "/admin/root-token",
        "/admin/whoami/",
        "http://x/admin/audit",
        "/admin/policies",
        "/admin/policies/evaluate",
        "/",
        "/admin/whoami#/../audit",
        "/access/v1/evaluation",
        "/ext-authz/v1/mcp/github",
        "/approvals/00000000-0000-0000-0000-000000000001",
    ];
    // The answers below 400 the spelling earns from an any-node route: `/healthz` (its query
    // is not part of the path) and the console's `/`, which redirects to the console.
    let allowed = |on: Listener, method: &str, target: &str| {
        matches!(method, "GET" | "HEAD")
            && (target == "/healthz?x=/../token" || (on == Listener::Console && target == "/"))
    };
    let mut passed = Vec::new();
    for on in [Listener::Main, Listener::Admin, Listener::Console] {
        for target in targets {
            for method in ["GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS"] {
                let (status, text) = raw(spawned(&h, on), method, target).await;
                if (200..400).contains(&status) && !allowed(on, method, target) {
                    let head = text.lines().next().unwrap_or("").to_owned();
                    passed.push(format!("{on:?} {method} {target}: {head}"));
                }
            }
        }
    }
    assert!(passed.is_empty(), "past the gate on a standby: {passed:#?}");
    assert_eq!(
        h.state.unscoped_audit().len().unwrap(),
        records,
        "a standby wrote a record"
    );
}

/// `[limits] request_body_timeout_seconds` holds on the `[admin] listen` and console
/// listeners too: a request whose body trickles is answered `408` and does not stay open.
#[tokio::test]
async fn a_slow_body_times_out_on_the_admin_and_console_listeners() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    cfg.limits.request_body_timeout_seconds = 1;
    let (_, state) = attenuo_server::build(&cfg).unwrap();
    let admin = spawn_router(attenuo_server::admin_router(state.clone()))
        .await
        .unwrap();
    let console = spawn_router(attenuo_server::admin_ui::router(state.clone(), &cfg))
        .await
        .unwrap();
    for (name, on) in [("admin", &admin), ("console", &console)] {
        let url = on.url("/admin/policies/evaluate");
        let addr = url
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap()
            .to_owned();
        let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
        slow.write_all(
            format!(
                "POST /admin/policies/evaluate HTTP/1.1\r\nHost: {addr}\r\n\
                 Authorization: Bearer {ADMIN}\r\nContent-Type: application/json\r\n\
                 Content-Length: 100\r\n\r\n{{\"server"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            slow.read_to_end(&mut buf),
        )
        .await
        .unwrap_or_else(|_| panic!("{name}: the slow request was never answered"))
        .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 408"), "{name}: {text}");
    }
}

/// No run of this test binary hangs forever: the first test that starts a node (or a
/// schema) starts a thread that aborts the process past 15 minutes, a deadlock in the
/// code under test included (a lock that never comes back cannot be timed out from inside
/// the test). A run on a loaded machine takes about a minute.
fn hang_watchdog() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("hang-watchdog".into())
            .spawn(|| {
                let (_never, wait) = std::sync::mpsc::channel::<()>();
                let _ = wait.recv_timeout(std::time::Duration::from_secs(15 * 60));
                eprintln!(
                    "{}: still running after 15 minutes: aborting",
                    module_path!()
                );
                std::process::abort();
            });
    });
}

/// A reload admitted in one term that reaches its record after the node stopped serving that
/// term writes no record and changes nothing (round five of the PR 7b-1 review, mutants S5,
/// S5b). On SQLite nothing else refuses the record: the check before it is the only one.
/// Each reload waits at its lock, held here, while the term ends.
#[tokio::test]
async fn a_reload_admitted_in_a_term_that_ended_writes_no_record() {
    let h = Harness::start(Some(1), 2).await;
    let locks = [
        (
            "/admin/policies/reload",
            "admin.policies.reload",
            &h.state.tenants().default_tenant().policy_reload,
        ),
        (
            "/admin/operators/reload",
            "admin.operators.reload",
            &h.state.operators_reload,
        ),
        (
            "/admin/agents/reload",
            "admin.agents.reload",
            &h.state.tenants().default_tenant().agents_reload,
        ),
    ];
    let records = |tool: &str| {
        h.state
            .unscoped_audit()
            .range(1, 10_000)
            .unwrap()
            .iter()
            .filter(|e| e.record.tool == tool)
            .count()
    };
    let admitted = || {
        h.state
            .leadership
            .counters()
            .admitted
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    for ended in [false, true] {
        for (path, tool, lock) in locks {
            // The takeover reload of the term first: it takes the same locks.
            h.state.leadership.ensure_ready().await;
            let before = records(tool);
            let held = Arc::clone(lock).lock_owned().await;
            let was = admitted();
            let req = h
                .client
                .post(h.admin.url(path))
                .bearer_auth(ADMIN)
                .json(&json!({}))
                .send();
            let answer = tokio::spawn(req);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while admitted() == was {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{path} never admitted"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            if ended {
                h.state.leadership.set_serving(None);
            }
            drop(held);
            let resp = answer.await.unwrap().unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            if ended {
                assert_eq!(
                    (status, code_of(&body)),
                    (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
                    "{path}: {body}"
                );
                assert_eq!(records(tool), before, "{path}: a record of another term");
                h.state.leadership.set_serving(Some(1));
            } else {
                assert_eq!(status, StatusCode::OK, "{path}: {body}");
                assert_eq!(records(tool), before + 1, "{path}");
            }
        }
    }
}
