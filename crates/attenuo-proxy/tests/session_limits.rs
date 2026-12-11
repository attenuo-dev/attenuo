//! SR-49 (`docs/research/security-review-2026-10-23-pass4.md`): a per-principal session cap,
//! and refused session bindings are deleted at the upstream.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::{Capability, ManualClock};
use attenuo_proxy::jsonrpc::{CODE_TOO_MANY, CODE_UNAVAILABLE};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router_with_clock, ProxyConfig, UpstreamConfig, REASON_SESSION_REGISTRY_FULL,
    REASON_TOO_MANY_SESSIONS,
};
use serde_json::{json, Value};

const SERVER: &str = "github";

/// A proxy in front of a [`FakeMcpServer`] that opens a new session per `initialize`. Bearer
/// `alice` and `bob` are different principals (different root leases).
struct Harness {
    upstream: FakeMcpServer,
    proxy: Spawned,
    _up: Spawned,
    /// The proxy's clock: [`ManualClock::advance`] steps past the session TTL.
    clock: Arc<ManualClock>,
}

/// Status, `Retry-After`, `Mcp-Session-Id` and body of a proxied response.
type Reply = (u16, Option<String>, Option<String>, Value);

fn initialize_msg() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                      "clientInfo": {"name": "t", "version": "0"}}})
}

impl Harness {
    async fn start(config: impl FnOnce(ProxyConfig) -> ProxyConfig) -> anyhow::Result<Self> {
        let upstream = FakeMcpServer::new(&["read_file"])
            .with_session_id("up")
            .with_fresh_session_ids(true);
        let up = upstream.spawn().await?;
        let authorizer = Arc::new(
            StaticAuthorizer::new()
                .with_chain(
                    "alice",
                    test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
                )
                .with_chain(
                    "bob",
                    test_chain("user:bob", "agent:b", [Capability::new(SERVER, "*")]),
                ),
        );
        let cfg = config(ProxyConfig::new(
            "127.0.0.1:0".parse()?,
            vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
        ));
        let clock = ManualClock::new();
        let proxy = spawn_router(router_with_clock(cfg, authorizer, clock.clone())).await?;
        Ok(Self {
            upstream,
            proxy,
            _up: up,
            clock,
        })
    }

    async fn post(
        &self,
        bearer: &str,
        session: Option<&str>,
        msg: &Value,
    ) -> anyhow::Result<Reply> {
        let mut req = reqwest::Client::new()
            .post(self.proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(bearer)
            .json(msg);
        if let Some(s) = session {
            req = req.header("mcp-session-id", s);
        }
        let resp = req.send().await?;
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let (retry, sid) = (header("retry-after"), header("mcp-session-id"));
        let status = resp.status().as_u16();
        let body = resp.json().await.unwrap_or(Value::Null);
        Ok((status, retry, sid, body))
    }

    /// `initialize` as `bearer`: status, assigned session id, body.
    async fn initialize(&self, bearer: &str) -> anyhow::Result<(u16, Option<String>, Value)> {
        let (status, _, sid, body) = self.post(bearer, None, &initialize_msg()).await?;
        Ok((status, sid, body))
    }

    async fn ping(&self, bearer: &str, session: &str) -> anyhow::Result<u16> {
        let msg = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
        Ok(self.post(bearer, Some(session), &msg).await?.0)
    }

    async fn delete(&self, bearer: &str, session: &str) -> anyhow::Result<u16> {
        Ok(reqwest::Client::new()
            .delete(self.proxy.url(&format!("/mcp/{SERVER}")))
            .bearer_auth(bearer)
            .header("mcp-session-id", session)
            .send()
            .await?
            .status()
            .as_u16())
    }
}

/// SR-49: one principal opening sessions in a loop hits its own cap (429 `too_many_sessions`,
/// `-32007`, `Retry-After`), keeps the sessions it has, and does not lock anyone else out.
#[tokio::test]
async fn one_principal_cannot_starve_another_sr49() -> anyhow::Result<()> {
    let h = Harness::start(|c| c.with_max_sessions_per_principal(2)).await?;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (status, sid, body) = h.initialize("alice").await?;
        assert_eq!(status, 200, "{body}");
        held.push(sid.expect("session id assigned"));
    }
    for _ in 0..3 {
        let (status, retry, sid, body) = h.post("alice", None, &initialize_msg()).await?;
        assert_eq!(status, 429, "{body}");
        assert_eq!(retry.as_deref(), Some("30"));
        assert_eq!(sid, None, "the refused session id is not handed out");
        assert_eq!(body["error"]["code"], CODE_TOO_MANY);
        assert_eq!(body["error"]["data"]["reason"], REASON_TOO_MANY_SESSIONS);
    }
    // Bob is unaffected.
    let (status, sid, body) = h.initialize("bob").await?;
    assert_eq!(status, 200, "{body}");
    let bob = sid.expect("bob's session id");
    assert_eq!(h.ping("bob", &bob).await?, 200);
    // Alice's sessions still work.
    for sid in &held {
        assert_eq!(h.ping("alice", sid).await?, 200, "{sid}");
    }
    Ok(())
}

/// SR-49: a session the proxy refuses to bind is deleted at the upstream, both when the
/// principal is at its cap (429) and when the registry is full (503), so refused attempts do
/// not leak upstream sessions. Bound sessions are not touched.
#[tokio::test]
async fn refused_binds_delete_the_upstream_session_sr49() -> anyhow::Result<()> {
    // Principal cap.
    let h = Harness::start(|c| c.with_max_sessions_per_principal(1)).await?;
    let (status, kept, _) = h.initialize("alice").await?;
    assert_eq!((status, kept.as_deref()), (200, Some("up-1")));
    for _ in 0..2 {
        let (status, _, body) = h.initialize("alice").await?;
        assert_eq!(status, 429, "{body}");
    }
    assert_eq!(h.upstream.sessions_opened(), 3);
    assert_eq!(h.upstream.deleted_sessions(), vec!["up-2", "up-3"]);
    assert_eq!(h.ping("alice", "up-1").await?, 200);

    // Full registry.
    let h = Harness::start(|c| c.with_sessions(Duration::from_secs(3600), 1)).await?;
    let (status, _, _) = h.initialize("alice").await?;
    assert_eq!(status, 200);
    let (status, _, body) = h.initialize("bob").await?;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"]["code"], CODE_UNAVAILABLE);
    assert_eq!(
        body["error"]["data"]["reason"],
        REASON_SESSION_REGISTRY_FULL
    );
    assert_eq!(h.upstream.deleted_sessions(), vec!["up-2"]);
    assert_eq!(h.ping("alice", "up-1").await?, 200);
    Ok(())
}

/// What the upstream that loses every session saw: requests that carried a session id, by
/// method, and the sessions it opened.
#[derive(Default)]
struct Losing {
    with_session: std::sync::Mutex<Vec<String>>,
    opened: std::sync::atomic::AtomicUsize,
}

/// An upstream that opens a new session for each `initialize` and answers `404` (the MCP
/// signal that the session is gone) to every request that carries one: `POST`, `GET` and
/// `DELETE`. A hostile upstream, or a broken one that forgets its sessions at once.
async fn losing_upstream(seen: Arc<Losing>) -> anyhow::Result<Spawned> {
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::IntoResponse;
    let handler = move |method: Method, headers: HeaderMap, body: axum::body::Bytes| {
        let seen = seen.clone();
        async move {
            if headers.contains_key("mcp-session-id") {
                seen.with_session.lock().unwrap().push(method.to_string());
                return (
                    StatusCode::NOT_FOUND,
                    [("content-type", "application/json")],
                    json!({"jsonrpc": "2.0", "id": null,
                           "error": {"code": -32600, "message": "session not found"}})
                    .to_string(),
                )
                    .into_response();
            }
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let n = seen
                .opened
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            let mut r = (
                StatusCode::OK,
                [("content-type", "application/json")],
                json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "serverInfo": {"name": "losing", "version": "0"}}})
                .to_string(),
            )
                .into_response();
            r.headers_mut()
                .insert("mcp-session-id", format!("lost-{n}").parse().unwrap());
            r
        }
    };
    spawn_router(axum::Router::new().route("/mcp", axum::routing::any(handler))).await
}

/// Finding A of the outside audit: an upstream that answers `404` to every request with a
/// session made a client that opens a new session on `404` (as `attenuo connect` does) use up
/// the principal's session bindings, so every upstream then answered `429`
/// `too_many_sessions` for up to the TTL. The upstream's `404` now ends the binding at the
/// proxy, for `POST`, `GET` and `DELETE`: the principal's count stays at what it really holds,
/// and its other upstreams keep working. The id is then unknown to the proxy, which answers
/// the next use itself without sending it to the upstream.
#[tokio::test]
async fn an_upstream_404_ends_the_binding_so_a_lost_session_loop_cannot_use_up_the_principals_sessions(
) -> anyhow::Result<()> {
    let seen = Arc::new(Losing::default());
    let losing = losing_upstream(seen.clone()).await?;
    let good = FakeMcpServer::new(&["read_file"])
        .with_session_id("good")
        .with_fresh_session_ids(true);
    let good_up = good.spawn().await?;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain(
            "user:alice",
            "agent:a",
            [Capability::new(SERVER, "*"), Capability::new("losing", "*")],
        ),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![
            UpstreamConfig::new(SERVER, good_up.url("/mcp")),
            UpstreamConfig::new("losing", losing.url("/mcp")),
        ],
    )
    .with_max_sessions_per_principal(2);
    let proxy = spawn_router(router_with_clock(cfg, authorizer, ManualClock::new())).await?;
    let client = reqwest::Client::new();
    let send = |method: reqwest::Method, server: &str, session: Option<&str>, msg: &Value| {
        let mut req = client
            .request(method.clone(), proxy.url(&format!("/mcp/{server}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice");
        if method == reqwest::Method::POST {
            req = req.json(msg);
        }
        if let Some(s) = session {
            req = req.header("mcp-session-id", s);
        }
        req.send()
    };
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    // Ten rounds of what a client does on a lost session, each through another method.
    let methods = [
        reqwest::Method::POST,
        reqwest::Method::GET,
        reqwest::Method::DELETE,
    ];
    for round in 0..10 {
        let resp = send(reqwest::Method::POST, "losing", None, &initialize_msg()).await?;
        assert_eq!(resp.status(), 200, "round {round}: {}", resp.text().await?);
        let sid = resp.headers()["mcp-session-id"].to_str()?.to_owned();
        let method = methods[round % methods.len()].clone();
        let resp = send(method.clone(), "losing", Some(&sid), &ping).await?;
        assert_eq!(resp.status(), 404, "round {round}: {method}");
        // The binding is gone: the proxy answers the next use itself.
        let before = seen.with_session.lock().unwrap().len();
        let resp = send(reqwest::Method::POST, "losing", Some(&sid), &ping).await?;
        assert_eq!(resp.status(), 404, "round {round}");
        let body: Value = resp.json().await?;
        assert_eq!(body["error"]["data"]["code"], "session_unknown", "{body}");
        assert_eq!(seen.with_session.lock().unwrap().len(), before);
    }
    assert_eq!(seen.opened.load(std::sync::atomic::Ordering::SeqCst), 10);
    // The principal's other upstream is not locked out.
    let resp = send(reqwest::Method::POST, SERVER, None, &initialize_msg()).await?;
    assert_eq!(resp.status(), 200, "{}", resp.text().await?);
    let sid = resp.headers()["mcp-session-id"].to_str()?.to_owned();
    let resp = send(reqwest::Method::POST, SERVER, Some(&sid), &ping).await?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

/// An upstream that puts a session id on every answer: an `initialize` without a session
/// opens `kept` (or, with `params.fail`, answers `500` naming `failed`); every other `POST`
/// answer, and the `GET` listen stream, name a fresh id (`fresh-1`, `fresh-2`, ...), except a
/// request that sends `echo` as its method, whose answer names the session the request
/// carried. Counts the fresh ids it handed out.
async fn fresh_id_upstream(handed: Arc<std::sync::atomic::AtomicUsize>) -> anyhow::Result<Spawned> {
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::IntoResponse;
    let handler = move |method: Method, headers: HeaderMap, body: axum::body::Bytes| {
        let handed = handed.clone();
        async move {
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let sent = headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if req["method"] == "initialize" && req["params"]["fail"] == true {
                let mut r = (StatusCode::INTERNAL_SERVER_ERROR, "failed").into_response();
                r.headers_mut()
                    .insert("mcp-session-id", "failed".parse().unwrap());
                return r;
            }
            let sid = if req["method"] == "initialize" && sent.is_none() {
                "kept".to_owned()
            } else if req["method"] == "echo" {
                sent.unwrap_or_default()
            } else {
                let n = handed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                format!("fresh-{n}")
            };
            let mut r = if method == Method::GET {
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    String::new(),
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                        "protocolVersion": "2025-06-18", "capabilities": {},
                        "serverInfo": {"name": "fresh", "version": "0"}}})
                    .to_string(),
                )
                    .into_response()
            };
            r.headers_mut()
                .insert("mcp-session-id", sid.parse().unwrap());
            r
        }
    };
    spawn_router(axum::Router::new().route("/mcp", axum::routing::any(handler))).await
}

/// An upstream that names a fresh `Mcp-Session-Id` on every answer used to have each one bound
/// to the caller's principal, so a few ordinary requests on one session used up the
/// principal's share and every upstream answered `429` `too_many_sessions`, with no client
/// loop at all. In MCP a server assigns the session id on the answer to `initialize`: the proxy
/// binds a session id only from the answer to an `initialize` that carried none. On any other
/// answer a session id other than the one the request carried is removed, as an invalid one
/// is, so the agent never sees a session the proxy would not let it back into; the request's
/// own id sent back passes.
#[tokio::test]
async fn only_the_answer_to_initialize_binds_a_session_and_other_new_ids_are_removed(
) -> anyhow::Result<()> {
    let handed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fresh = fresh_id_upstream(handed.clone()).await?;
    let good = FakeMcpServer::new(&["read_file"])
        .with_session_id("good")
        .with_fresh_session_ids(true);
    let good_up = good.spawn().await?;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain(
            "user:alice",
            "agent:a",
            [Capability::new(SERVER, "*"), Capability::new("fresh", "*")],
        ),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![
            UpstreamConfig::new(SERVER, good_up.url("/mcp")),
            UpstreamConfig::new("fresh", fresh.url("/mcp")),
        ],
    )
    .with_max_sessions_per_principal(2);
    let proxy = spawn_router(router_with_clock(cfg, authorizer, ManualClock::new())).await?;
    let client = reqwest::Client::new();
    let send = |method: reqwest::Method, server: &str, session: Option<&str>, msg: &Value| {
        let mut req = client
            .request(method.clone(), proxy.url(&format!("/mcp/{server}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice");
        if method == reqwest::Method::POST {
            req = req.json(msg);
        }
        if let Some(s) = session {
            req = req.header("mcp-session-id", s);
        }
        req.send()
    };
    let sid_of = |resp: &reqwest::Response| {
        resp.headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    let resp = send(reqwest::Method::POST, "fresh", None, &initialize_msg()).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp).as_deref(), Some("kept"));
    for round in 0..6 {
        let resp = send(reqwest::Method::POST, "fresh", Some("kept"), &ping).await?;
        assert_eq!(resp.status(), 200, "round {round}: {}", resp.text().await?);
        assert_eq!(
            sid_of(&resp),
            None,
            "round {round}: a fresh id reached the agent"
        );
        let resp = send(reqwest::Method::GET, "fresh", Some("kept"), &ping).await?;
        assert_eq!(resp.status(), 200, "round {round}");
        assert_eq!(sid_of(&resp), None, "round {round}: GET");
    }
    // A `POST` without a session that is not `initialize`, a `GET` without one, and an
    // `initialize` that carries a session: their answers bind nothing either.
    let resp = send(reqwest::Method::POST, "fresh", None, &ping).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp), None);
    let resp = send(reqwest::Method::GET, "fresh", None, &ping).await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp), None, "GET without a session");
    let resp = send(
        reqwest::Method::POST,
        "fresh",
        Some("kept"),
        &initialize_msg(),
    )
    .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp), None, "initialize inside a session");
    // A failed `initialize` assigns nothing: the id on its error answer is removed too.
    let mut failing = initialize_msg();
    failing["params"]["fail"] = json!(true);
    let resp = send(reqwest::Method::POST, "fresh", None, &failing).await?;
    assert_eq!(resp.status(), 500);
    assert_eq!(sid_of(&resp), None, "failed initialize");
    // The fresh ids were never bound: the proxy answers them itself.
    let n = handed.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(n, 15);
    let resp = send(
        reqwest::Method::POST,
        "fresh",
        Some(&format!("fresh-{n}")),
        &ping,
    )
    .await?;
    assert_eq!(resp.status(), 404);
    // The request's own session id sent back passes.
    let echo = json!({"jsonrpc": "2.0", "id": 3, "method": "echo"});
    let resp = send(reqwest::Method::POST, "fresh", Some("kept"), &echo).await?;
    assert_eq!(sid_of(&resp).as_deref(), Some("kept"));
    // The principal still has room: its other upstream opens a session.
    let resp = send(reqwest::Method::POST, SERVER, None, &initialize_msg()).await?;
    assert_eq!(resp.status(), 200, "{}", resp.text().await?);
    let sid = sid_of(&resp).expect("the good upstream's session");
    let resp = send(reqwest::Method::POST, SERVER, Some(&sid), &ping).await?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

/// SR-49: only live bindings count. A session ended with `DELETE`, or idle past the TTL, frees
/// the principal's slot.
#[tokio::test]
async fn a_deleted_or_expired_binding_frees_the_slot_sr49() -> anyhow::Result<()> {
    let ttl = Duration::from_millis(1500);
    let h =
        Harness::start(|c| c.with_sessions(ttl, 100).with_max_sessions_per_principal(1)).await?;
    let (status, first, _) = h.initialize("alice").await?;
    assert_eq!(status, 200);
    let first = first.expect("session id");
    assert_eq!(h.initialize("alice").await?.0, 429);

    // Ending the session through the proxy frees the slot.
    assert_eq!(h.delete("alice", &first).await?, 200);
    let (status, second, body) = h.initialize("alice").await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(h.initialize("alice").await?.0, 429);

    // So does idling past the TTL.
    h.clock.advance(ttl + Duration::from_millis(200));
    let (status, third, body) = h.initialize("alice").await?;
    assert_eq!(status, 200, "{body}");
    assert_ne!(second, third);
    assert_eq!(h.ping("alice", &second.expect("second")).await?, 404);
    Ok(())
}
