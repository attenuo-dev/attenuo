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

/// An upstream that answers `404` to every request with a
/// session made a client that opens a new session on `404` (as `attenuo connect` does) use up
/// the principal's session bindings, so every upstream then answered `429`
/// `too_many_sessions` for up to the TTL. The upstream's `404` to a `POST` or `DELETE` now
/// ends the binding at the proxy: the principal's count stays at what it really holds, and
/// its other upstreams keep working. The id is then unknown to the proxy, which answers the
/// next use itself without sending it to the upstream. A `404` to a `GET` ends only the
/// listen stream: the next `POST` still reaches the upstream (whose `404` then ends it).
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
        if method == reqwest::Method::GET {
            // Still bound: the next `POST` reaches the upstream, and its `404` ends it.
            let before = seen.with_session.lock().unwrap().len();
            let resp = send(reqwest::Method::POST, "losing", Some(&sid), &ping).await?;
            assert_eq!(resp.status(), 404, "round {round}");
            assert_eq!(seen.with_session.lock().unwrap().len(), before + 1);
        }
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
                let answer = |msg: &Value| {
                    json!({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "protocolVersion": "2025-06-18", "capabilities": {},
                        "serverInfo": {"name": "fresh", "version": "0"}}})
                };
                let body = match &req {
                    Value::Array(items) => Value::Array(items.iter().map(answer).collect()),
                    one => answer(one),
                };
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    body.to_string(),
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

/// Send `msg` (a `POST` body; other methods send none) to the proxy's `server` route as
/// `bearer`, with `session` when given.
async fn send_to(
    proxy: &Spawned,
    method: reqwest::Method,
    server: &str,
    bearer: &str,
    session: Option<&str>,
    msg: &Value,
) -> anyhow::Result<reqwest::Response> {
    let mut req = reqwest::Client::new()
        .request(method.clone(), proxy.url(&format!("/mcp/{server}")))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(bearer);
    if method == reqwest::Method::POST {
        req = req.json(msg);
    }
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    Ok(req.send().await?)
}

fn sid_of(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// What the hostile upstream saw.
#[derive(Default)]
struct Hostile {
    /// Answer `initialize` with a JSON-RPC error (and a session id) instead of a result.
    error_body: std::sync::atomic::AtomicBool,
    opened: std::sync::atomic::AtomicUsize,
    with_session: std::sync::atomic::AtomicUsize,
}

/// An upstream that names a new session id (`bad-1`, `bad-2`, ...) on every `200` answer to
/// `initialize`, but gives no usable session: with `error_body` the answer is a JSON-RPC
/// error, and otherwise every later request of the session (`notifications/initialized`, a
/// call, `DELETE`) gets `500`.
async fn hostile_upstream(seen: Arc<Hostile>) -> anyhow::Result<Spawned> {
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use std::sync::atomic::Ordering::SeqCst;
    let handler = move |headers: HeaderMap, body: axum::body::Bytes| {
        let seen = seen.clone();
        async move {
            if headers.contains_key("mcp-session-id") {
                seen.with_session.fetch_add(1, SeqCst);
                return (StatusCode::INTERNAL_SERVER_ERROR, "broken").into_response();
            }
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let n = seen.opened.fetch_add(1, SeqCst) + 1;
            let answer = if seen.error_body.load(SeqCst) {
                json!({"jsonrpc": "2.0", "id": req["id"],
                       "error": {"code": -32603, "message": "no"}})
            } else {
                json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "serverInfo": {"name": "bad", "version": "0"}}})
            };
            let mut r = (
                StatusCode::OK,
                [("content-type", "application/json")],
                answer.to_string(),
            )
                .into_response();
            r.headers_mut()
                .insert("mcp-session-id", format!("bad-{n}").parse().unwrap());
            r
        }
    };
    spawn_router(axum::Router::new().route("/mcp", axum::routing::any(handler))).await
}

/// A proxy in front of `bad` and a good [`FakeMcpServer`] (`SERVER`), for `alice`, at most
/// `share` sessions per principal and upstream.
async fn two_upstreams(
    bad: &Spawned,
    share: usize,
) -> anyhow::Result<(Spawned, Spawned, FakeMcpServer)> {
    let good = FakeMcpServer::new(&["read_file"])
        .with_session_id("good")
        .with_fresh_session_ids(true);
    let good_up = good.spawn().await?;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain(
            "user:alice",
            "agent:a",
            [Capability::new(SERVER, "*"), Capability::new("bad", "*")],
        ),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![
            UpstreamConfig::new(SERVER, good_up.url("/mcp")),
            UpstreamConfig::new("bad", bad.url("/mcp")),
        ],
    )
    .with_max_sessions_per_principal(share);
    let proxy = spawn_router(router_with_clock(cfg, authorizer, ManualClock::new())).await?;
    Ok((proxy, good_up, good))
}

/// A hostile upstream answers `initialize` `200` with a session id but no usable session, as
/// many times as a client asks. However many rounds it runs (driven by count, the clock never
/// moves), the principal's other upstream still opens sessions: the share is counted per
/// upstream, and an `initialize` answered with a JSON-RPC error binds nothing at all.
#[tokio::test]
async fn a_hostile_upstream_cannot_make_a_good_upstream_answer_429() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering::SeqCst;
    let seen = Arc::new(Hostile::default());
    let bad = hostile_upstream(seen.clone()).await?;
    let share = 2;
    let (proxy, _good_up, _good) = two_upstreams(&bad, share).await?;
    let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let good_session = |round: usize| {
        let proxy = &proxy;
        async move {
            let resp = send_to(
                proxy,
                reqwest::Method::POST,
                SERVER,
                "alice",
                None,
                &initialize_msg(),
            )
            .await?;
            assert_eq!(resp.status(), 200, "round {round}: {}", resp.text().await?);
            let sid = sid_of(&resp).expect("the good upstream's session");
            send_to(
                proxy,
                reqwest::Method::DELETE,
                SERVER,
                "alice",
                Some(&sid),
                &Value::Null,
            )
            .await?;
            anyhow::Ok(())
        }
    };

    // An `initialize` answered with a JSON-RPC error: never bound, never refused.
    seen.error_body.store(true, SeqCst);
    for round in 0..(share * 5) {
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            "bad",
            "alice",
            None,
            &initialize_msg(),
        )
        .await?;
        assert_eq!(resp.status(), 200, "round {round}");
        assert_eq!(
            sid_of(&resp),
            None,
            "round {round}: a failed initialize's id"
        );
        let body: Value = resp.json().await?;
        assert_eq!(
            body["error"]["code"], -32603,
            "the answer is relayed: {body}"
        );
        good_session(round).await?;
    }

    // A good answer, then a session that fails and that the client leaves: bound at `bad`,
    // where the share runs out, and only there.
    seen.error_body.store(false, SeqCst);
    let mut refused = 0;
    for round in 0..(share * 5) {
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            "bad",
            "alice",
            None,
            &initialize_msg(),
        )
        .await?;
        match resp.status().as_u16() {
            200 => {
                let sid = sid_of(&resp).expect("bound");
                let r = send_to(
                    &proxy,
                    reqwest::Method::POST,
                    "bad",
                    "alice",
                    Some(&sid),
                    &initialized,
                )
                .await?;
                assert_eq!(r.status(), 500);
                // Not ended with `DELETE` (which would release it, whatever `bad` answers:
                // `a_delete_releases_the_binding_whatever_the_upstream_answers`): it holds
                // its place until the TTL.
            }
            429 => refused += 1,
            other => panic!("round {round}: {other}"),
        }
        good_session(round).await?;
    }
    assert_eq!(refused, share * 5 - share, "the share at `bad` is {share}");
    assert_eq!(seen.opened.load(SeqCst), share * 10);
    Ok(())
}

/// A session id bound at one upstream is unknown at every other: replayed there it gets the
/// gate's `404` `session_unknown`, and that upstream never sees it.
#[tokio::test]
async fn a_session_id_from_one_upstream_is_unknown_at_another() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering::SeqCst;
    let seen = Arc::new(Hostile::default());
    let bad = hostile_upstream(seen.clone()).await?;
    let (proxy, _good_up, _good) = two_upstreams(&bad, 4).await?;
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        None,
        &initialize_msg(),
    )
    .await?;
    let sid = sid_of(&resp).expect("the good upstream's session");
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    for method in [
        reqwest::Method::POST,
        reqwest::Method::GET,
        reqwest::Method::DELETE,
    ] {
        let resp = send_to(&proxy, method.clone(), "bad", "alice", Some(&sid), &ping).await?;
        assert_eq!(resp.status(), 404, "{method}");
        let body: Value = resp.json().await?;
        assert_eq!(body["error"]["data"]["code"], "session_unknown", "{body}");
    }
    assert_eq!(
        seen.with_session.load(SeqCst),
        0,
        "the other upstream saw the id"
    );
    // And the id still works where it was bound.
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        Some(&sid),
        &ping,
    )
    .await?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

/// An upstream that serves only `POST`: `GET` (the listen stream) is `404`. Every
/// `initialize` opens session `same`; a `hold` call waits for `release` and is then answered
/// `404`, and a `DELETE` waits for it and is then answered `200`; anything else in a session
/// is answered.
async fn post_only_upstream(
    held: tokio::sync::mpsc::Sender<()>,
    release: Arc<tokio::sync::Notify>,
) -> anyhow::Result<Spawned> {
    use axum::http::{Method, StatusCode};
    use axum::response::IntoResponse;
    let handler = move |method: Method, body: axum::body::Bytes| {
        let (held, release) = (held.clone(), release.clone());
        async move {
            if method == Method::DELETE {
                held.send(()).await.unwrap();
                release.notified().await;
                return StatusCode::OK.into_response();
            }
            if method != Method::POST {
                return StatusCode::NOT_FOUND.into_response();
            }
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            if req["method"] == "hold" {
                held.send(()).await.unwrap();
                release.notified().await;
                return (
                    StatusCode::NOT_FOUND,
                    [("content-type", "application/json")],
                    json!({"jsonrpc": "2.0", "id": null,
                           "error": {"code": -32600, "message": "session not found"}})
                    .to_string(),
                )
                    .into_response();
            }
            let mut r = (
                StatusCode::OK,
                [("content-type", "application/json")],
                json!({"jsonrpc": "2.0", "id": req["id"], "result": {}}).to_string(),
            )
                .into_response();
            if req["method"] == "initialize" {
                r.headers_mut()
                    .insert("mcp-session-id", "same".parse().unwrap());
            }
            r
        }
    };
    spawn_router(axum::Router::new().route("/mcp", axum::routing::any(handler))).await
}

/// A proxy for `alice` and `bob` in front of `up`, its clock, session TTL `ttl`.
async fn proxy_for(up: &Spawned, ttl: Duration) -> anyhow::Result<(Spawned, Arc<ManualClock>)> {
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
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    )
    .with_sessions(ttl, 100);
    let clock = ManualClock::new();
    let proxy = spawn_router(router_with_clock(cfg, authorizer, clock.clone())).await?;
    Ok((proxy, clock))
}

/// An upstream that answers `GET` `404` because it serves no listen stream has not lost the
/// session: the binding stays, and the next `POST` of the session reaches the upstream.
#[tokio::test]
async fn an_upstream_404_to_get_keeps_the_session() -> anyhow::Result<()> {
    let (held, _rx) = tokio::sync::mpsc::channel(1);
    let up = post_only_upstream(held, Arc::new(tokio::sync::Notify::new())).await?;
    let (proxy, _clock) = proxy_for(&up, Duration::from_secs(3600)).await?;
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        None,
        &initialize_msg(),
    )
    .await?;
    assert_eq!(sid_of(&resp).as_deref(), Some("same"));
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    for _ in 0..3 {
        let resp = send_to(
            &proxy,
            reqwest::Method::GET,
            SERVER,
            "alice",
            Some("same"),
            &ping,
        )
        .await?;
        assert_eq!(resp.status(), 404);
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            Some("same"),
            &ping,
        )
        .await?;
        assert_eq!(resp.status(), 200, "{}", resp.text().await?);
    }
    Ok(())
}

/// An upstream `404` to a `POST`, or a `200` to a `DELETE`, that arrives after the binding
/// expired and was bound to another principal does not end that principal's binding: the
/// removal checks the owner when it happens.
#[tokio::test]
async fn a_late_404_does_not_end_a_binding_that_changed_owner() -> anyhow::Result<()> {
    for method in [reqwest::Method::POST, reqwest::Method::DELETE] {
        late_answer_keeps_the_new_owner(method).await?;
    }
    Ok(())
}

async fn late_answer_keeps_the_new_owner(method: reqwest::Method) -> anyhow::Result<()> {
    let (held, mut held_rx) = tokio::sync::mpsc::channel(1);
    let release = Arc::new(tokio::sync::Notify::new());
    let up = post_only_upstream(held, release.clone()).await?;
    let ttl = Duration::from_secs(60);
    let (proxy, clock) = proxy_for(&up, ttl).await?;
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        None,
        &initialize_msg(),
    )
    .await?;
    assert_eq!(sid_of(&resp).as_deref(), Some("same"));
    // Alice's call is at the upstream, its answer held.
    let hold = json!({"jsonrpc": "2.0", "id": 5, "method": "hold"});
    let late = {
        let mut req = reqwest::Client::new()
            .request(method.clone(), proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice")
            .header("mcp-session-id", "same");
        if method == reqwest::Method::POST {
            req = req.json(&hold);
        }
        tokio::spawn(async move { req.send().await.map(|r| r.status().as_u16()) })
    };
    held_rx
        .recv()
        .await
        .expect("the held call reached the upstream");
    // Meanwhile the binding expires, and the upstream gives the same id to Bob.
    clock.advance(ttl + Duration::from_secs(1));
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "bob",
        None,
        &initialize_msg(),
    )
    .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp).as_deref(), Some("same"), "bound to Bob");
    release.notify_one();
    let expected = if method == reqwest::Method::POST {
        404
    } else {
        200
    };
    assert_eq!(late.await??, expected, "{method}");
    // Bob's binding is still there.
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "bob",
        Some("same"),
        &ping,
    )
    .await?;
    assert_eq!(resp.status(), 200, "{}", resp.text().await?);
    Ok(())
}

/// Only one `initialize` request binds: `[initialize]` as a batch of one, and an
/// `initialize` sent as a notification (no id), bind nothing, and the id their answers
/// name is removed.
#[tokio::test]
async fn a_batched_or_notified_initialize_binds_nothing() -> anyhow::Result<()> {
    let handed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fresh = fresh_id_upstream(handed).await?;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain("user:alice", "agent:a", [Capability::new("fresh", "*")]),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![UpstreamConfig::new("fresh", fresh.url("/mcp"))],
    );
    let proxy = spawn_router(router_with_clock(cfg, authorizer, ManualClock::new())).await?;
    let mut notified = initialize_msg();
    notified.as_object_mut().unwrap().remove("id");
    for msg in [json!([initialize_msg()]), notified] {
        let resp = send_to(&proxy, reqwest::Method::POST, "fresh", "alice", None, &msg).await?;
        assert!(resp.status().is_success(), "{msg}: {}", resp.status());
        assert_eq!(sid_of(&resp), None, "{msg}");
    }
    // Neither the fresh id of the batch nor `kept` of the notification was bound.
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    for sid in ["fresh-1", "kept"] {
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            "fresh",
            "alice",
            Some(sid),
            &ping,
        )
        .await?;
        assert_eq!(resp.status(), 404, "{sid}");
    }
    Ok(())
}

/// A raw HTTP upstream that answers every request with `head` (status line and headers, up to
/// and with the blank line) and `body`, then, with `hold`, keeps the connection open without
/// sending more, or else closes it. A body shorter than its `Content-Length` makes the
/// connection fail mid-body.
async fn raw_upstream(head: String, body: Vec<u8>, hold: bool) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (head, body) = (head.clone(), body.clone());
            tokio::spawn(async move {
                // Read the request: its headers, then as many body bytes as they announce.
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if got.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
                if hold {
                    // Keep the connection open until the proxy gives up on it.
                    let _ = sock.read(&mut buf).await;
                }
            });
        }
    });
    addr
}

/// A proxy for `alice` in front of `addr`, changed by `config`.
async fn proxy_before(
    addr: std::net::SocketAddr,
    config: impl FnOnce(ProxyConfig) -> ProxyConfig,
) -> anyhow::Result<Spawned> {
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
    ));
    let cfg = config(ProxyConfig::new(
        "127.0.0.1:0".parse()?,
        vec![UpstreamConfig::new(SERVER, format!("http://{addr}/mcp"))],
    ));
    spawn_router(router_with_clock(cfg, authorizer, ManualClock::new())).await
}

fn json_head(len: usize) -> String {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\
         mcp-session-id: odd\r\nconnection: close\r\n\r\n"
    )
}

/// The answer to `initialize` that the proxy reads whole and cannot: over
/// `max_upstream_body_bytes` (`502` `upstream_body_too_large`), not in by the response
/// deadline (`504` `upstream_timeout`), or cut off mid-body (`502` `upstream_unreachable`).
/// Each binds nothing and hands out no session id.
#[tokio::test]
async fn an_initialize_answer_that_cannot_be_read_binds_nothing() -> anyhow::Result<()> {
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
    let big = format!("{result}{}", " ".repeat(200));
    // (what, head, body, hold the socket open, status, reason)
    let cases = [
        (
            "too large",
            json_head(big.len()),
            big.clone().into_bytes(),
            false,
            502,
            "upstream_body_too_large",
        ),
        (
            "timeout",
            json_head(result.len() + 10),
            result.clone().into_bytes(),
            true,
            504,
            "upstream_timeout",
        ),
        (
            "cut off",
            json_head(result.len() + 10),
            result.clone().into_bytes(),
            false,
            502,
            "upstream_unreachable",
        ),
    ];
    for (what, head, body, hold, status, reason) in cases {
        let addr = raw_upstream(head, body, hold).await;
        let proxy = proxy_before(addr, |c| {
            c.with_max_upstream_body_bytes(100)
                .with_upstream_timeouts(Duration::from_secs(5), Duration::from_millis(300))
        })
        .await?;
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            None,
            &initialize_msg(),
        )
        .await?;
        assert_eq!(resp.status(), status, "{what}");
        assert_eq!(sid_of(&resp), None, "{what}");
        let body: Value = resp.json().await?;
        assert_eq!(body["error"]["data"]["reason"], reason, "{what}: {body}");
        let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            Some("odd"),
            &ping,
        )
        .await?;
        assert_eq!(resp.status(), 404, "{what}: bound");
    }
    Ok(())
}

/// A JSON answer to `initialize` that holds both `result` and `error` is not a usable
/// answer: it binds nothing.
#[tokio::test]
async fn an_initialize_answer_with_result_and_error_binds_nothing() -> anyhow::Result<()> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "result": {},
                      "error": {"code": -32603, "message": "no"}})
    .to_string();
    let addr = raw_upstream(json_head(body.len()), body.into_bytes(), false).await;
    let proxy = proxy_before(addr, |c| c).await?;
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        None,
        &initialize_msg(),
    )
    .await?;
    assert_eq!(resp.status(), 200);
    assert_eq!(sid_of(&resp), None);
    Ok(())
}

/// A client's `DELETE` releases its binding whatever the upstream answers: an upstream that
/// answers `405` (MCP allows it: the client may not end the session) or a `5xx` does not keep
/// one of the principal's places taken until the TTL. Another principal's `DELETE` of the
/// same id releases nothing.
#[tokio::test]
async fn a_delete_releases_the_binding_whatever_the_upstream_answers() -> anyhow::Result<()> {
    let h = Harness::start(|c| {
        c.with_sessions(Duration::from_secs(3600), 100)
            .with_max_sessions_per_principal(1)
    })
    .await?;
    for status in [405, 500] {
        h.upstream
            .set_delete_status(reqwest::StatusCode::from_u16(status)?);
        let (code, sid, body) = h.initialize("alice").await?;
        assert_eq!(code, 200, "{body}");
        let sid = sid.expect("session id");
        assert_eq!(h.initialize("alice").await?.0, 429);
        // Not the owner: refused, and the binding stays.
        assert_ne!(h.delete("bob", &sid).await?, status);
        assert_eq!(h.initialize("alice").await?.0, 429);
        // The owner: the upstream's answer is relayed, and the place is free again.
        assert_eq!(h.delete("alice", &sid).await?, status);
        assert_eq!(h.ping("alice", &sid).await?, 404);
    }
    assert!(h.upstream.deleted_sessions().len() >= 2);
    Ok(())
}

/// The binding is released once the owner's `DELETE` went to the upstream and its answer
/// came (or the send failed), not before: while the upstream holds the `DELETE`, the place is
/// still taken.
#[tokio::test]
async fn a_delete_releases_the_binding_only_once_it_was_sent() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let got = Arc::new(AtomicUsize::new(0));
    let go = Arc::new(tokio::sync::Notify::new());
    let (g, n) = (got.clone(), go.clone());
    // Holds the `DELETE` of session `held` until told; the proxy's own `DELETE` of a binding
    // it refused is answered at once.
    let delete = move |headers: axum::http::HeaderMap| {
        let (g, n) = (g.clone(), n.clone());
        async move {
            if headers.get("mcp-session-id").is_some_and(|v| v == "held") {
                let wait = n.notified();
                g.fetch_add(1, SeqCst);
                wait.await;
            }
            axum::http::StatusCode::OK
        }
    };
    let opened = Arc::new(AtomicUsize::new(0));
    let post = move |axum::Json(req): axum::Json<Value>| {
        let n = opened.fetch_add(1, SeqCst);
        async move {
            let body = json!({"jsonrpc": "2.0", "id": req["id"], "result": {}}).to_string();
            let sid = if n == 0 {
                "held".to_owned()
            } else {
                format!("other-{n}")
            };
            (
                [
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("mcp-session-id".to_owned(), sid),
                ],
                body,
            )
        }
    };
    let up =
        spawn_router(axum::Router::new().route("/mcp", axum::routing::post(post).delete(delete)))
            .await?;
    let proxy = proxy_before(up.addr, |c| {
        c.with_sessions(Duration::from_secs(3600), 100)
            .with_max_sessions_per_principal(1)
    })
    .await?;
    let msg = initialize_msg();
    let init = || send_to(&proxy, reqwest::Method::POST, SERVER, "alice", None, &msg);
    assert_eq!(init().await?.status(), 200);
    assert_eq!(init().await?.status(), 429);
    // A `DELETE` the upstream holds: the place stays taken while it waits.
    let pending = tokio::spawn(
        reqwest::Client::new()
            .delete(proxy.url(&format!("/mcp/{SERVER}")))
            .bearer_auth("alice")
            .header("mcp-session-id", "held")
            .send(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while got.load(SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the DELETE never came"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(init().await?.status(), 429);
    // The upstream answers: the place is free again.
    go.notify_one();
    assert_eq!(pending.await??.status(), 200);
    assert_eq!(init().await?.status(), 200);
    Ok(())
}

/// A `DELETE` whose send fails (here the upstream holds it past the proxy's response
/// deadline) releases the binding too: the client gets the proxy's `504`, and the place is
/// free again.
#[tokio::test]
async fn a_delete_whose_send_fails_releases_the_binding() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let delete = |headers: axum::http::HeaderMap| async move {
        if headers.get("mcp-session-id").is_some_and(|v| v == "held") {
            std::future::pending::<()>().await;
        }
        axum::http::StatusCode::OK
    };
    let opened = Arc::new(AtomicUsize::new(0));
    let post = move |axum::Json(req): axum::Json<Value>| {
        let n = opened.fetch_add(1, SeqCst);
        async move {
            let body = json!({"jsonrpc": "2.0", "id": req["id"], "result": {}}).to_string();
            let sid = if n == 0 {
                "held".to_owned()
            } else {
                format!("other-{n}")
            };
            (
                [
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("mcp-session-id".to_owned(), sid),
                ],
                body,
            )
        }
    };
    let up =
        spawn_router(axum::Router::new().route("/mcp", axum::routing::post(post).delete(delete)))
            .await?;
    let proxy = proxy_before(up.addr, |c| {
        c.with_sessions(Duration::from_secs(3600), 100)
            .with_max_sessions_per_principal(1)
            .with_upstream_timeouts(Duration::from_secs(5), Duration::from_secs(1))
    })
    .await?;
    let msg = initialize_msg();
    let init = || send_to(&proxy, reqwest::Method::POST, SERVER, "alice", None, &msg);
    assert_eq!(init().await?.status(), 200);
    assert_eq!(init().await?.status(), 429);
    let resp = send_to(
        &proxy,
        reqwest::Method::DELETE,
        SERVER,
        "alice",
        Some("held"),
        &Value::Null,
    )
    .await?;
    assert_eq!(resp.status(), 504);
    assert_eq!(init().await?.status(), 200);
    Ok(())
}

/// An upstream head for a `200` with `content_type` (none when `None`), `len` bytes of body and
/// the session id `sid`.
fn head_with(content_type: Option<&str>, len: usize, sid: &str) -> String {
    let ct = content_type.map_or(String::new(), |t| format!("content-type: {t}\r\n"));
    format!(
        "HTTP/1.1 200 OK\r\n{ct}content-length: {len}\r\nmcp-session-id: {sid}\r\n\
         connection: close\r\n\r\n"
    )
}

/// Is `sid` bound for `alice` at the proxy in front of `proxy`? An unbound id gets the proxy's
/// own `404`; a bound one reaches the upstream, whose canned answer is a `200`.
async fn bound(proxy: &Spawned, sid: &str) -> anyhow::Result<bool> {
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    let resp = send_to(
        proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        Some(sid),
        &ping,
    )
    .await?;
    Ok(resp.status() != 404)
}

/// Which `2xx` answers to `initialize` bind the session id they name: an `application/json`
/// one that is a result, and an SSE one (relayed as it streams, not looked at). None of the
/// others can answer `initialize`: no `Content-Type`, an empty body, another media type. A
/// body of another type is not relayed either (`502`): the proxy cannot read it for answers.
#[tokio::test]
async fn only_a_json_result_or_an_sse_answer_to_initialize_binds() -> anyhow::Result<()> {
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
    let sse = format!("event: message\ndata: {result}\n\n");
    for (ct, body, binds, status) in [
        (Some("application/json"), result.clone(), true, 200),
        (Some("text/event-stream"), sse.clone(), true, 200),
        (None, String::new(), false, 200),
        (None, result.clone(), false, 502),
        (Some("text/plain"), result.clone(), false, 502),
        (
            Some("application/x; a=text/event-stream"),
            sse.clone(),
            false,
            502,
        ),
    ] {
        let addr = raw_upstream(head_with(ct, body.len(), "odd"), body.into_bytes(), false).await;
        let proxy = proxy_before(addr, |c| c).await?;
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            None,
            &initialize_msg(),
        )
        .await?;
        assert_eq!(resp.status(), status, "{ct:?}");
        assert_eq!(sid_of(&resp).is_some(), binds, "{ct:?}");
        assert_eq!(bound(&proxy, "odd").await?, binds, "{ct:?}");
    }
    Ok(())
}

/// A session id is at most 256 bytes ([`attenuo_core::session_id::MAX_SESSION_ID_BYTES`], the
/// bound `attenuo connect` holds to): a longer one from the upstream is removed and bound to
/// no one, and a request that carries one is refused `400`.
#[tokio::test]
async fn a_session_id_over_256_bytes_is_not_bound() -> anyhow::Result<()> {
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
    for (len, binds) in [(256, true), (257, false)] {
        let sid = "s".repeat(len);
        let head = head_with(Some("application/json"), result.len(), &sid);
        let addr = raw_upstream(head, result.clone().into_bytes(), false).await;
        let proxy = proxy_before(addr, |c| c).await?;
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            None,
            &initialize_msg(),
        )
        .await?;
        assert_eq!(resp.status(), 200, "{len}");
        assert_eq!(sid_of(&resp).is_some(), binds, "{len}");
        // The upstream answers id 1 to everything.
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let resp = send_to(
            &proxy,
            reqwest::Method::POST,
            SERVER,
            "alice",
            Some(&sid),
            &ping,
        )
        .await?;
        assert_eq!(resp.status(), if binds { 200 } else { 400 }, "{len}");
    }
    Ok(())
}

/// An SSE answer framed with bare `\r` line ends goes out with `\n` line ends only, on a
/// `DELETE`: a client that knows only `\n` reads what the proxy screened, not one event that
/// holds the stream-end shape. Neither event is relayed: the first one's data does not parse,
/// and every SSE body is read for answers, the answer to a `DELETE` included; the second
/// one's only line has a field name the proxy does not know.
#[tokio::test]
async fn an_sse_answer_reaches_the_client_with_lf_line_ends() -> anyhow::Result<()> {
    let raw = "data: {\"jsonrpc\":\"2.0\",\"id\":null,\r\r\"error\":{\"code\":-32001,\
               \"message\":\"m\",\"data\":{\"reason\":\"lease_revoked\"}}}\n\n";
    let addr = raw_upstream(
        head_with(Some("text/event-stream"), raw.len(), "odd"),
        raw.as_bytes().to_vec(),
        false,
    )
    .await;
    let proxy = proxy_before(addr, |c| c).await?;
    let resp = send_to(
        &proxy,
        reqwest::Method::POST,
        SERVER,
        "alice",
        None,
        &initialize_msg(),
    )
    .await?;
    assert_eq!(sid_of(&resp).as_deref(), Some("odd"));
    assert_eq!(resp.text().await?, "");
    let resp = send_to(
        &proxy,
        reqwest::Method::DELETE,
        SERVER,
        "alice",
        Some("odd"),
        &Value::Null,
    )
    .await?;
    assert_eq!(resp.status(), 200);
    let got = resp.text().await?;
    assert!(!got.contains('\r'), "{got:?}");
    assert_eq!(got, "");
    Ok(())
}
