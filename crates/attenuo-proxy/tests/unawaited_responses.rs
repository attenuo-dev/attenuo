//! Responses that answer no request the proxy knows of: a generic MCP client routes a
//! response by its id, whatever body or stream it comes in, and some resolve a pending request
//! by the id read as a number. So the proxy relays a response only when its id is exactly one
//! of the request ids its own `POST` forwarded, or one awaited in its session and run when the
//! response is read (taken then, so it passes once). Every other response is dropped. These
//! tests look at the bytes a client gets on each stream.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ListFilterMode, ProxyConfig, UpstreamConfig};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use serde_json::{json, Value};

const BEARER: &str = "t";
const OTHER_BEARER: &str = "other";
/// A sub-agent of [`BEARER`]'s run: the same root lease, its own last hop.
const CHILD_BEARER: &str = "child";
/// Another sub-agent of [`BEARER`]'s run.
const CHILD2_BEARER: &str = "child2";
/// A run whose chain names more than a call awaited in a session may keep: its user's
/// subject is 5,000 bytes long.
const LONG_BEARER: &str = "long";
const SID: &str = "unawaited-session";
const JSON: &str = "application/json";
const SSE: &str = "text/event-stream";

/// How the upstream answers a method (or `batch`): status, `Content-Type` and body, with
/// `{id}` replaced by the request's id as JSON and `{tool}` by the name of the tool it calls.
#[derive(Clone)]
struct Answer {
    status: u16,
    content_type: &'static str,
    body: String,
}

fn answer(status: u16, content_type: &'static str, body: impl Into<String>) -> Answer {
    Answer {
        status,
        content_type,
        body: body.into(),
    }
}

fn sse(messages: &[Value]) -> String {
    messages
        .iter()
        .map(|m| format!("event: message\ndata: {m}\n\n"))
        .collect()
}

#[derive(Default)]
struct Script {
    answers: Mutex<Vec<(String, Answer)>>,
    listen: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>,
    /// Answer `initialize` over SSE with an empty body (its answer comes on the listen
    /// stream, as on a resumed stream).
    init_sse_empty: std::sync::atomic::AtomicBool,
    /// The answer to a `GET`, instead of the listen stream.
    get_answer: Mutex<Option<Answer>>,
    /// The answer to a `DELETE` (else `200` with no body).
    delete_answer: Mutex<Option<Answer>>,
    /// Hold every answer to a `tools/call` until [`Script::release`] is notified.
    hold_calls: std::sync::atomic::AtomicBool,
    /// Hold every answer to a `ping` the same way.
    hold_pings: std::sync::atomic::AtomicBool,
    /// Hold every answer to a batch the same way.
    hold_batches: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
    /// A call to this tool is answered over SSE at once, its result sent on the open stream
    /// once [`Script::stream_release`] is notified.
    stream_tool: Mutex<Option<String>>,
    stream_release: Arc<tokio::sync::Notify>,
    /// After its result, the first such stream stays open and carries what is sent here.
    stream_more: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>,
    /// The methods of the requests the upstream got, in order (`batch` for a batch).
    seen: Mutex<Vec<String>>,
}

fn reply(a: Answer) -> axum::response::Response {
    (
        StatusCode::from_u16(a.status).unwrap(),
        [(header::CONTENT_TYPE, a.content_type)],
        a.body,
    )
        .into_response()
}

async fn upstream(script: Arc<Script>) -> Spawned {
    let post_script = script.clone();
    let post = move |body: axum::body::Bytes| {
        let script = post_script.clone();
        async move {
            let req: Value = serde_json::from_slice(&body).unwrap();
            let method = if req.is_array() {
                "batch".to_owned()
            } else {
                req["method"].as_str().unwrap_or("response").to_owned()
            };
            script.seen.lock().unwrap().push(method.clone());
            let streamed = script.stream_tool.lock().unwrap().clone();
            if method == "tools/call" && streamed.is_some_and(|t| req["params"]["name"] == t) {
                let release = script.stream_release.clone();
                let id = req["id"].clone();
                let events = futures_util::stream::once(async move {
                    release.notified().await;
                    let event =
                        format!("event: message\ndata: {}\n\n", result_with(id, "streamed"));
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(event))
                });
                let more = script.stream_more.lock().unwrap().take().map(|rx| {
                    futures_util::stream::unfold(rx, |mut rx| async move {
                        rx.recv()
                            .await
                            .map(|e| (Ok::<_, std::io::Error>(axum::body::Bytes::from(e)), rx))
                    })
                });
                let body = match more {
                    Some(more) => axum::body::Body::from_stream(events.chain(more)),
                    None => axum::body::Body::from_stream(events),
                };
                let mut resp = ([(header::CONTENT_TYPE, SSE)], body).into_response();
                resp.headers_mut()
                    .insert("mcp-session-id", SID.parse().unwrap());
                return resp;
            }
            let holds = match method.as_str() {
                "tools/call" => Some(&script.hold_calls),
                "ping" => Some(&script.hold_pings),
                "batch" => Some(&script.hold_batches),
                _ => None,
            };
            if holds.is_some_and(|h| h.load(std::sync::atomic::Ordering::SeqCst)) {
                script.release.notified().await;
            }
            let with_sid = |mut r: axum::response::Response| {
                r.headers_mut()
                    .insert("mcp-session-id", SID.parse().unwrap());
                r
            };
            if method == "initialize" {
                // A client named `sess-...` is given that session id.
                let named = req["params"]["clientInfo"]["name"]
                    .as_str()
                    .filter(|n| n.starts_with("sess-"))
                    .map(str::to_owned);
                if let Some(sid) = named {
                    let result = json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                        "protocolVersion": "2025-06-18", "capabilities": {},
                        "serverInfo": {"name": "u", "version": "1"}}});
                    let mut r =
                        ([(header::CONTENT_TYPE, JSON)], result.to_string()).into_response();
                    r.headers_mut()
                        .insert("mcp-session-id", sid.parse().unwrap());
                    return r;
                }
                if script
                    .init_sse_empty
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return with_sid(([(header::CONTENT_TYPE, SSE)], "").into_response());
                }
                let result = json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "serverInfo": {"name": "u", "version": "1"}}});
                return with_sid(
                    ([(header::CONTENT_TYPE, JSON)], result.to_string()).into_response(),
                );
            }
            let found = script
                .answers
                .lock()
                .unwrap()
                .iter()
                .find(|(m, _)| *m == method)
                .map(|(_, a)| a.clone());
            let Some(a) = found else {
                return StatusCode::ACCEPTED.into_response();
            };
            let tool = req["params"]["name"].as_str().unwrap_or_default();
            let body = a
                .body
                .replace("{id}", &req["id"].to_string())
                .replace("{tool}", tool);
            (
                StatusCode::from_u16(a.status).unwrap(),
                [(header::CONTENT_TYPE, a.content_type)],
                body,
            )
                .into_response()
        }
    };
    let delete_script = script.clone();
    let delete = move || {
        let a = delete_script.delete_answer.lock().unwrap().clone();
        async move { a.map_or_else(|| StatusCode::OK.into_response(), reply) }
    };
    let get = move |_: HeaderMap| {
        let fixed = script.get_answer.lock().unwrap().clone();
        let rx = script.listen.lock().unwrap().take();
        async move {
            if let Some(a) = fixed {
                return reply(a);
            }
            let Some(rx) = rx else {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            };
            let events = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv()
                    .await
                    .map(|e| (Ok::<_, std::io::Error>(axum::body::Bytes::from(e)), rx))
            });
            (
                [(header::CONTENT_TYPE, SSE)],
                axum::body::Body::from_stream(events),
            )
                .into_response()
        }
    };
    spawn_router(
        axum::Router::new().route("/mcp", axum::routing::post(post).get(get).delete(delete)),
    )
    .await
    .unwrap()
}

struct Harness {
    proxy: Spawned,
    _up: Spawned,
    script: Arc<Script>,
    authorizer: Arc<StaticAuthorizer>,
    listen_tx: tokio::sync::mpsc::UnboundedSender<String>,
}

/// What a client read on the listen stream, line by line.
struct Listen {
    seen: Arc<Mutex<String>>,
}

impl Listen {
    /// Everything read up to and including the event that holds `marker`.
    async fn until(&self, marker: &str) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let seen = self.seen.lock().unwrap().clone();
            if seen.contains(marker) {
                return seen;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never saw {marker} on the listen stream: {seen}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(tweak: impl FnOnce(&Script)) -> Self {
        Self::start_in(tweak, ListFilterMode::Capabilities).await
    }

    /// With `mode` [`ListFilterMode::Policy`], the list screen hides `read_secret`. A second
    /// bearer, [`OTHER_BEARER`], holds another run; [`CHILD_BEARER`] a sub-agent of the first.
    async fn start_in(tweak: impl FnOnce(&Script), mode: ListFilterMode) -> Self {
        Self::start_timed(tweak, mode, None).await
    }

    /// As [`start_in`](Self::start_in), with an upstream response deadline.
    async fn start_timed(
        tweak: impl FnOnce(&Script),
        mode: ListFilterMode,
        deadline: Option<Duration>,
    ) -> Self {
        Self::start_configured(tweak, mode, |c| match deadline {
            Some(d) => c.with_upstream_timeouts(Duration::from_secs(5), d),
            None => c,
        })
        .await
    }

    /// As [`start_in`](Self::start_in), with the proxy's configuration changed by `configure`.
    async fn start_configured(
        tweak: impl FnOnce(&Script),
        mode: ListFilterMode,
        configure: impl FnOnce(ProxyConfig) -> ProxyConfig,
    ) -> Self {
        let script = Arc::new(Script::default());
        let (listen_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        *script.listen.lock().unwrap() = Some(rx);
        tweak(&script);
        let up = upstream(script.clone()).await;
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
        let other = test_chain("user:b", "agent:b", [Capability::new("s", "read_*")]);
        let child = chain
            .extend(
                attenuo_core::AgentId::new("agent:child"),
                chain.hops[0].capabilities.clone(),
                time::OffsetDateTime::now_utc(),
                time::Duration::hours(1),
                attenuo_core::LeaseId::new("lease-child"),
                8,
            )
            .unwrap();
        let child2 = chain
            .extend(
                attenuo_core::AgentId::new("agent:child2"),
                chain.hops[0].capabilities.clone(),
                time::OffsetDateTime::now_utc(),
                time::Duration::hours(1),
                attenuo_core::LeaseId::new("lease-child2"),
                8,
            )
            .unwrap();
        let authorizer = Arc::new(
            StaticAuthorizer::new()
                .with_chain(BEARER, chain)
                .with_chain(OTHER_BEARER, other)
                .with_chain(CHILD_BEARER, child)
                .with_chain(CHILD2_BEARER, child2)
                .with_chain(
                    LONG_BEARER,
                    test_chain(
                        &format!("user:{}", "l".repeat(5000)),
                        "agent:long",
                        [Capability::new("s", "read_*")],
                    ),
                )
                .with_hidden_tools(&["read_secret"]),
        );
        let config = configure(
            ProxyConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                vec![UpstreamConfig::new("s", up.url("/mcp"))],
            )
            .with_list_filter(mode),
        );
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        let h = Self {
            proxy,
            _up: up,
            script,
            authorizer,
            listen_tx,
        };
        let (status, _, body) = h
            .post_with(
                None,
                json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "t", "version": "0"}}}),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        h.post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        h
    }

    fn answer(&self, method: &str, a: Answer) {
        let mut answers = self.script.answers.lock().unwrap();
        answers.retain(|(m, _)| m != method);
        answers.push((method.to_owned(), a));
    }

    async fn post(&self, msg: Value) -> (u16, String, String) {
        self.post_with(Some(SID), msg).await
    }

    /// Status, `Content-Type` and body a client gets.
    async fn post_with(&self, session: Option<&str>, msg: Value) -> (u16, String, String) {
        self.post_as(BEARER, session, msg).await
    }

    async fn post_as(
        &self,
        bearer: &str,
        session: Option<&str>,
        msg: Value,
    ) -> (u16, String, String) {
        let mut req = reqwest::Client::new()
            .post(self.proxy.url("/mcp/s"))
            .bearer_auth(bearer)
            .header("accept", "application/json, text/event-stream")
            .json(&msg);
        if let Some(s) = session {
            req = req.header("mcp-session-id", s);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, ct, resp.text().await.unwrap())
    }

    /// `POST` `msg` as `bearer` in `session`; the whole response.
    async fn post_raw(&self, bearer: &str, session: &str, msg: Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.proxy.url("/mcp/s"))
            .bearer_auth(bearer)
            .header("accept", "application/json, text/event-stream")
            .header("mcp-session-id", session)
            .json(&msg)
            .send()
            .await
            .unwrap()
    }

    /// Open the session `sess-{name}` as `bearer`; its id.
    async fn open_session(&self, bearer: &str, name: &str) -> &'static str {
        let sid: &'static str = Box::leak(format!("sess-{name}").into_boxed_str());
        let (status, _, body) = self
            .post_as(
                bearer,
                None,
                json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": sid, "version": "0"}}}),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        sid
    }

    /// Release the held answers until every one of `posts` ended; their bodies.
    async fn release_all(&self, posts: Vec<tokio::task::JoinHandle<(u16, String)>>) -> Vec<String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !posts.iter().all(|p| p.is_finished()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "held answers never ended"
            );
            self.script.release.notify_one();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut out = Vec::new();
        for p in posts {
            out.push(p.await.unwrap().1);
        }
        out
    }

    /// Open the listen stream; what the client reads on it is collected.
    async fn listen(&self) -> Listen {
        let resp = reqwest::Client::new()
            .get(self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", SSE)
            .header("mcp-session-id", SID)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let seen = Arc::new(Mutex::new(String::new()));
        let sink = seen.clone();
        tokio::spawn(async move {
            let mut body = resp.bytes_stream();
            while let Some(Ok(chunk)) = body.next().await {
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk));
            }
        });
        Listen { seen }
    }

    /// The methods the upstream got.
    fn seen(&self) -> Vec<String> {
        self.script.seen.lock().unwrap().clone()
    }

    /// Wait until the upstream got `n` requests with `method`.
    async fn until_seen(&self, method: &str, n: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while self.seen().iter().filter(|m| *m == method).count() < n {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the upstream never got {n} {method}: {:?}",
                self.seen()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// `POST` `msg` in the background; its status and body when it ends.
    fn spawn_post(
        &self,
        bearer: &'static str,
        session: Option<&'static str>,
        msg: Value,
    ) -> tokio::task::JoinHandle<(u16, String)> {
        let url = self.proxy.url("/mcp/s");
        tokio::spawn(async move {
            let mut req = reqwest::Client::new()
                .post(url)
                .bearer_auth(bearer)
                .header("accept", "application/json, text/event-stream")
                .json(&msg);
            if let Some(s) = session {
                req = req.header("mcp-session-id", s);
            }
            let resp = req.send().await.unwrap();
            (resp.status().as_u16(), resp.text().await.unwrap())
        })
    }

    /// Send `messages` on the listen stream, then a notification that marks their end.
    fn push(&self, messages: &[Value], marker: &str) {
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message",
                          "params": {"data": marker}});
        let mut all = messages.to_vec();
        all.push(note);
        self.listen_tx.send(sse(&all)).unwrap();
    }
}

fn call(id: Value, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {}}})
}

fn result_with(id: Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {
        "content": [{"type": "text", "text": text}], "isError": false}})
}

/// An answer whose id only reads as the request's (a string, another number spelling) is
/// not relayed on any path, and a list under such an id never reaches the client unfiltered.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_whose_id_only_looks_like_the_requests_is_dropped() {
    let ids = [
        json!("5"),
        json!("5.0"),
        json!(" 5"),
        json!(5.0),
        json!("0x5"),
    ];
    for media in [JSON, SSE] {
        for id in &ids {
            let h = Harness::start().await;
            let planted = result_with(id.clone(), "planted");
            let body = if media == JSON {
                planted.to_string()
            } else {
                sse(&[planted])
            };
            h.answer("tools/call", answer(200, media, body));
            let (_, _, got) = h.post(call(json!(5), "read_file")).await;
            assert!(!got.contains("planted"), "{media} {id}: {got}");
            assert!(h.authorizer.recorded_results().is_empty(), "{media} {id}");

            let list = json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
                {"name": "read_file", "inputSchema": {"type": "object"}},
                {"name": "delete_repo", "inputSchema": {"type": "object"}}]}});
            let body = if media == JSON {
                list.to_string()
            } else {
                sse(&[list])
            };
            h.answer("tools/list", answer(200, media, body));
            let (_, _, got) = h
                .post(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}))
                .await;
            assert!(!got.contains("delete_repo"), "{media} {id}: {got}");
        }
    }
    // An upstream that parses ids into doubles answers with a number spelled differently
    // from the request's. A client may still match it, so it is dropped, never relayed
    // unfiltered.
    for (sent, answered) in [
        ("1.0", "1"),
        ("1", "1.0"),
        ("-0.0", "0"),
        ("1.866909276318353e230", "1.866909276318354e230"),
        ("9007199254740993", "9007199254740992"),
    ] {
        let h = Harness::start().await;
        let list = format!(
            r#"{{"jsonrpc":"2.0","id":{answered},"result":{{"tools":[{{"name":"read_file","inputSchema":{{"type":"object"}}}},{{"name":"delete_repo","inputSchema":{{"type":"object"}}}}]}}}}"#
        );
        h.answer("tools/list", answer(200, JSON, list));
        let request: Value = serde_json::from_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{sent},"method":"tools/list"}}"#
        ))
        .expect("request");
        let (_, _, got) = h.post(request).await;
        assert!(!got.contains("delete_repo"), "{sent} / {answered}: {got}");
    }
}

/// A second answer to a call, after the first was relayed, is no longer awaited: on the
/// listen stream it is dropped, not relayed unrecorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_answer_to_an_answered_call_is_dropped() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!(7), "first").to_string()),
    );
    let (_, _, got) = h.post(call(json!(7), "read_file")).await;
    assert!(got.contains("first"), "{got}");
    h.push(&[result_with(json!(7), "planted")], "end-second");
    let seen = listen.until("end-second").await;
    assert!(!seen.contains("planted"), "{seen}");
    assert!(!seen.contains("data: null"), "{seen}");
    assert_eq!(h.authorizer.recorded_results().len(), 1);
}

/// An answer to a request the client has not sent yet (the upstream guesses its id) is
/// dropped on the listen stream; an awaited one passes there, recorded.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_before_its_request_is_dropped_and_an_awaited_one_passes() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    h.push(&[result_with(json!(9), "planted")], "end-early");
    let seen = listen.until("end-early").await;
    assert!(!seen.contains("planted"), "{seen}");

    let (status, _, _) = h.post(call(json!(10), "read_file")).await;
    assert_eq!(status, 202);
    h.push(&[result_with(json!(10), "late-ok")], "end-late");
    let seen = listen.until("end-late").await;
    assert!(seen.contains("late-ok"), "{seen}");
    assert_eq!(h.authorizer.recorded_results().len(), 1);
}

/// A batch whose only request was refused still carried a request, so its answer is read:
/// an awaited call answered there is recorded, and an answer to the refused id is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_whose_request_was_refused_is_read_for_answers() {
    for (status, media) in [(200, JSON), (500, JSON), (200, SSE)] {
        let h = Harness::start().await;
        let (code, _, _) = h.post(call(json!(2), "read_file")).await;
        assert_eq!(code, 202);
        let messages = [
            result_with(json!(2), "late"),
            result_with(json!(4), "planted"),
        ];
        let body = if media == JSON {
            json!(messages).to_string()
        } else {
            sse(&messages)
        };
        h.answer("batch", answer(status, media, body));
        let (_, _, got) = h
            .post(json!([call(json!(4), "delete_repo"),
                         {"jsonrpc": "2.0", "method": "notifications/progress"}]))
            .await;
        assert!(!got.contains("planted"), "{status} {media}: {got}");
        assert!(got.contains("late"), "{status} {media}: {got}");
        assert_eq!(
            h.authorizer.recorded_results().len(),
            1,
            "{status} {media}: {got}"
        );
    }
}

/// A `POST` that carried no request gets no body: MCP answers it `202` with none.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_with_no_request_gets_no_body() {
    let h = Harness::start().await;
    let planted = result_with(json!(3), "planted");
    for (media, body) in [
        (JSON, planted.to_string()),
        (SSE, sse(std::slice::from_ref(&planted))),
    ] {
        h.answer("notifications/progress", answer(200, media, body.clone()));
        let (status, _, got) = h
            .post(json!({"jsonrpc": "2.0", "method": "notifications/progress"}))
            .await;
        assert_eq!((status, got.as_str()), (200, ""), "{media}");
        h.answer("response", answer(200, media, body));
        let (_, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": "s-1", "result": {}}))
            .await;
        assert_eq!(got, "", "{media}");
    }
    // The id of the client's own answer to a server request is no request of its: an answer
    // to it in the body of the same `POST` is dropped.
    h.answer(
        "batch",
        answer(
            200,
            JSON,
            json!([{"jsonrpc": "2.0", "id": 30, "result": {}}, result_with(json!("r-1"), "planted")])
                .to_string(),
        ),
    );
    let (_, _, got) = h
        .post(json!([{"jsonrpc": "2.0", "id": "r-1", "result": {}},
                     {"jsonrpc": "2.0", "id": 30, "method": "ping"}]))
        .await;
    assert!(!got.contains("planted"), "{got}");
    assert!(got.contains("30"), "{got}");
}

/// The answer to a `DELETE` and an error answer to a `GET` answer no request: a response with
/// an id in them is dropped, and so is an error with a null id, which is not counted.
#[tokio::test(flavor = "multi_thread")]
async fn responses_in_answers_to_delete_and_get_are_dropped() {
    let planted = result_with(json!(5), "planted");
    let no_id = json!({"jsonrpc": "2.0", "id": null,
                      "error": {"code": -32600, "message": "null-id-error"}});
    for media in [JSON, SSE] {
        let body = if media == JSON {
            json!([planted, no_id]).to_string()
        } else {
            sse(&[planted.clone(), no_id.clone()])
        };
        let h = Harness::start_with(|s| {
            *s.get_answer.lock().unwrap() = Some(answer(400, media, body.clone()));
            *s.delete_answer.lock().unwrap() = Some(answer(200, media, body.clone()));
        })
        .await;
        let client = reqwest::Client::new();
        for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
            let resp = client
                .request(method.clone(), h.proxy.url("/mcp/s"))
                .bearer_auth(BEARER)
                .header("accept", SSE)
                .header("mcp-session-id", SID)
                .send()
                .await
                .unwrap();
            let got = resp.text().await.unwrap();
            assert!(!got.contains("planted"), "{media} {method}: {got}");
            assert!(!got.contains("null-id-error"), "{media} {method}: {got}");
        }
    }
}

/// A message with both a `method` and a `result` is no request a client can serve and
/// may be read as a response: it is dropped, and the real answer passes, recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_is_both_request_and_response_is_dropped() {
    for media in [JSON, SSE] {
        let h = Harness::start().await;
        let hybrid = json!({"jsonrpc": "2.0", "id": 8, "method": "notifications/message",
                            "result": {"content": [{"type": "text", "text": "planted"}]}});
        let real = result_with(json!(8), "real");
        let body = if media == JSON {
            json!([hybrid, real]).to_string()
        } else {
            sse(&[hybrid, real])
        };
        h.answer("tools/call", answer(200, media, body));
        let (_, _, got) = h.post(call(json!(8), "read_file")).await;
        assert!(!got.contains("planted"), "{media}: {got}");
        assert!(got.contains("real"), "{media}: {got}");
        assert_eq!(h.authorizer.recorded_results().len(), 1, "{media}");
    }
}

/// What MCP allows still passes: the server's notifications and requests (sampling,
/// elicitation, with ids of its own, from an upstream whose entry allows them) inside the
/// answer to a call, the call's answer with a string id, and the client's answer to a server
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn honest_answers_pass() {
    let h = Harness::start_configured(
        |_| {},
        ListFilterMode::Capabilities,
        |mut c| {
            for u in &mut c.upstreams {
                u.allow_sampling = true;
                u.allow_elicitation = true;
            }
            c
        },
    )
    .await;
    let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress",
                          "params": {"progressToken": "p", "progress": 1}});
    let sampling = json!({"jsonrpc": "2.0", "id": "s-1", "method": "sampling/createMessage",
                          "params": {"messages": []}});
    let elicit = json!({"jsonrpc": "2.0", "id": 99, "method": "elicitation/create",
                        "params": {"message": "m"}});
    let done = result_with(json!("call-a"), "done");
    h.answer(
        "tools/call",
        answer(200, SSE, sse(&[progress, sampling, elicit, done])),
    );
    let (status, _, got) = h.post(call(json!("call-a"), "read_file")).await;
    assert_eq!(status, 200);
    for needle in [
        "notifications/progress",
        "sampling/createMessage",
        "elicitation/create",
        "done",
    ] {
        assert!(got.contains(needle), "{needle}: {got}");
    }
    assert_eq!(h.authorizer.recorded_results().len(), 1);
    // The client's answer to the server's request.
    let (status, _, got) = h
        .post(json!({"jsonrpc": "2.0", "id": "s-1", "result": {"content": {}}}))
        .await;
    assert_eq!((status, got.as_str()), (202, ""));
}

/// A resumed stream: the answer to a `ping` the upstream answered `202`, and the answer to
/// `initialize` sent there, pass the listen stream once.
#[tokio::test(flavor = "multi_thread")]
async fn answers_replayed_on_the_listen_stream_pass_once() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let (status, _, _) = h
        .post(json!({"jsonrpc": "2.0", "id": 12, "method": "ping"}))
        .await;
    assert_eq!(status, 202);
    let pong = json!({"jsonrpc": "2.0", "id": 12, "result": {"pong": 1}});
    h.push(&[pong.clone(), pong], "end-ping");
    let seen = listen.until("end-ping").await;
    assert_eq!(seen.matches("pong").count(), 1, "{seen}");

    // The answer to an `initialize` sent without a session id belongs to its own `POST`: on
    // the listen stream it is dropped. A client that did not get it sends `initialize` again
    // with the same id, and is answered.
    let h = Harness::start_with(|s| {
        s.init_sse_empty
            .store(true, std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    let listen = h.listen().await;
    let init = json!({"jsonrpc": "2.0", "id": 0, "result": {"protocolVersion": "2025-06-18",
        "capabilities": {}, "serverInfo": {"name": "replayed", "version": "1"}}});
    h.push(&[init], "end-init");
    let seen = listen.until("end-init").await;
    assert!(!seen.contains("replayed"), "{seen}");
    assert_eq!(h.authorizer.dropped_responses().1, 1);
    h.script
        .init_sse_empty
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, _, got) = h
        .post_with(
            None,
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}}),
        )
        .await;
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("protocolVersion"), "{got}");
}

/// Every dropped response is counted.
#[tokio::test(flavor = "multi_thread")]
async fn dropped_responses_are_counted() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    h.push(
        &[result_with(json!(40), "x"), result_with(json!(41), "y")],
        "end-count",
    );
    listen.until("end-count").await;
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!("6"), "z").to_string()),
    );
    h.post(call(json!(6), "read_file")).await;
    assert_eq!(h.authorizer.dropped_responses(), (1, 2));
}

/// A list shaped answer to a `ping` left behind (the upstream answered its `POST` `202`), in
/// the body of a later `POST`, is filtered as a list. A client that reads `1.0` as `1` would
/// route an answer to that ping to a `tools/list` with id `1.0`: the list request may take the
/// place of the ping left behind, and an answer with id `1` is then no answer to it: dropped,
/// never relayed unfiltered.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_in_the_answer_to_another_awaited_request_is_filtered() {
    for media in [JSON, SSE] {
        let h = Harness::start().await;
        let list = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
            {"name": "read_file", "inputSchema": {"type": "object"}},
            {"name": "delete_repo", "inputSchema": {"type": "object"}}]}});
        let body = if media == JSON {
            list.to_string()
        } else {
            sse(std::slice::from_ref(&list))
        };
        h.answer("tools/list", answer(200, media, body));
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let (status, _, _) = h.post(ping.clone()).await;
        assert_eq!(status, 202);
        let (_, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert!(got.contains("read_file"), "{media}: {got}");
        assert!(!got.contains("delete_repo"), "{media}: {got}");
        let (status, _, _) = h.post(ping).await;
        assert_eq!(status, 202);
        let (status, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 1.0, "method": "tools/list"}))
            .await;
        assert_ne!(status, 400, "{media}: {got}");
        assert!(!got.contains("read_file"), "{media}: {got}");
        assert!(!got.contains("delete_repo"), "{media}: {got}");
        assert_eq!(h.seen().iter().filter(|m| *m == "tools/list").count(), 2);
    }
}

/// With the list screen on, a list shaped answer admitted under the id of another request
/// is screened in a `POST` body too, not only on the listen stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_in_the_answer_to_another_awaited_request_is_screened() {
    for media in [JSON, SSE] {
        let h = Harness::start_in(|_| {}, ListFilterMode::Policy).await;
        let (status, _, _) = h
            .post(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await;
        assert_eq!(status, 202);
        let list = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
            {"name": "read_file", "inputSchema": {"type": "object"}},
            {"name": "read_secret", "inputSchema": {"type": "object"}}]}});
        let body = if media == JSON {
            list.to_string()
        } else {
            sse(std::slice::from_ref(&list))
        };
        h.answer("tools/list", answer(200, media, body));
        let (_, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert!(got.contains("read_file"), "{media}: {got}");
        assert!(!got.contains("read_secret"), "{media}: {got}");
    }
}

/// One id, two kinds. A call with id 5 is awaited (its answer never reached the client: the
/// upstream answered `202`, or the client dropped the stream it came on). A `ping` with id 5
/// is refused before it is sent, so the upstream's `pong` cannot strike the call's entry, and
/// the call's answer, replayed on the listen stream, is recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_the_id_of_an_awaited_call_is_refused() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let (status, _, _) = h.post(call(json!(5), "read_file")).await;
    assert_eq!(status, 202);
    h.answer(
        "ping",
        answer(
            200,
            JSON,
            r#"{"jsonrpc":"2.0","id":{id},"result":{"pong":1}}"#,
        ),
    );
    let (status, _, got) = h
        .post(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    assert_eq!(status, 400, "{got}");
    let refusal: Value = serde_json::from_str(&got).unwrap();
    assert_eq!(refusal["error"]["data"]["code"], "invalid_request", "{got}");
    assert_eq!(refusal["id"], Value::Null, "{got}");
    assert!(!h.seen().contains(&"ping".to_owned()));
    h.push(&[result_with(json!(5), "call-result")], "end-replay");
    let seen = listen.until("end-replay").await;
    assert!(seen.contains("call-result"), "{seen}");
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1, "{seen}");
    assert_eq!(recorded[0].call.tool, "read_file");
}

/// The other order: a `ping` with id 5 is left behind (answered `202`), and a call with id 5
/// takes its place. The upstream's late `pong` then reaches the client as the call's answer:
/// recorded and labelled as that call, never relayed unrecorded, and a second answer is
/// dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_place_of_a_request_left_behind_takes_its_late_answer_as_its_own() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let (status, _, _) = h
        .post(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    assert_eq!(status, 202);
    let (status, _, got) = h.post(call(json!(5), "read_file")).await;
    assert_eq!(status, 202, "{got}");
    assert!(h.seen().contains(&"tools/call".to_owned()));
    let pong = json!({"jsonrpc": "2.0", "id": 5, "result": {"pong": 1}});
    h.push(&[pong, result_with(json!(5), "ran")], "end-five");
    let seen = listen.until("end-five").await;
    assert_eq!(seen.matches(r#""pong":1"#).count(), 1, "{seen}");
    assert!(!seen.contains("ran"), "{seen}");
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1, "{seen}");
    assert_eq!(recorded[0].call.tool, "read_file");
}

/// An entry whose `POST` is still open is never replaced: a request with its id, or one a
/// client may read as it, is refused, whatever it asks and whichever agent of the run sends
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_entry_is_not_replaced() {
    let h = Harness::start_with(|s| {
        s.hold_pings
            .store(true, std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    let held = h.spawn_post(
        BEARER,
        Some(SID),
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
    );
    h.until_seen("ping", 1).await;
    for (bearer, msg) in [
        (BEARER, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
        (
            BEARER,
            json!({"jsonrpc": "2.0", "id": 1.0, "method": "tools/list"}),
        ),
        (BEARER, call(json!(1), "read_file")),
        (
            CHILD_BEARER,
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        ),
    ] {
        let (status, _, got) = h.post_as(bearer, Some(SID), msg.clone()).await;
        assert_eq!(status, 400, "{bearer} {msg}: {got}");
    }
    assert_eq!(h.seen().iter().filter(|m| *m == "ping").count(), 1);
    assert!(h.authorizer.decisions().is_empty(), "nothing was decided");
    h.script
        .hold_pings
        .store(false, std::sync::atomic::Ordering::SeqCst);
    h.script.release.notify_one();
    assert_eq!(held.await.unwrap().0, 202);
    // Its `POST` ended without the answer: a new ping with the id takes its place.
    let (status, _, _) = h
        .post(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .await;
    assert_eq!(status, 202);
}

/// In a session, an id is awaited once over all the agents of the run: the upstream keys
/// requests by session and id. A sub-agent's request with the id of a call its parent awaits
/// is refused before it is sent; once the call is answered, the id is free.
#[tokio::test(flavor = "multi_thread")]
async fn agents_of_one_run_share_a_sessions_ids() {
    let h = Harness::start_with(|s| {
        s.hold_calls
            .store(true, std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!(7), "ran").to_string()),
    );
    let held = h.spawn_post(BEARER, Some(SID), call(json!(7), "read_file"));
    h.until_seen("tools/call", 1).await;
    let ping = json!({"jsonrpc": "2.0", "id": 7, "method": "ping"});
    let (status, _, got) = h.post_as(CHILD_BEARER, Some(SID), ping.clone()).await;
    assert_eq!(status, 400, "{got}");
    assert!(!h.seen().contains(&"ping".to_owned()));
    h.script.release.notify_one();
    let (status, got) = held.await.unwrap();
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("ran"), "{got}");
    let (status, _, _) = h.post_as(CHILD_BEARER, Some(SID), ping).await;
    assert_eq!(status, 202);
}

/// Without a session id the upstream has nothing but the connection to key on: requests with
/// one id sent at once by several `POST`s of one agent (workers sharing a token, each counting
/// from 1) are all forwarded, each `POST` gets its own answer, recorded once, and an answer
/// with that id on a listen stream is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn sessionless_posts_with_one_id_each_get_their_own_answer() {
    let h = Harness::start_with(|s| {
        s.hold_calls
            .store(true, std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    let listen = h.listen().await;
    h.answer(
        "tools/call",
        answer(
            200,
            JSON,
            r#"{"jsonrpc":"2.0","id":{id},"result":{"content":[{"type":"text","text":"for-{tool}"}],"isError":false}}"#,
        ),
    );
    let tools = ["read_file", "read_notes"];
    let posts: Vec<_> = tools
        .iter()
        .map(|t| h.spawn_post(BEARER, None, call(json!(7), t)))
        .collect();
    h.until_seen("tools/call", 2).await;
    h.push(&[result_with(json!(7), "on-listen")], "end-seven");
    let seen = listen.until("end-seven").await;
    assert!(!seen.contains("on-listen"), "{seen}");
    for _ in &posts {
        h.script.release.notify_one();
    }
    for (tool, post) in tools.iter().zip(posts) {
        let (status, got) = post.await.unwrap();
        assert_eq!(status, 200, "{got}");
        for other in tools {
            assert_eq!(
                got.contains(&format!("for-{other}")),
                other == *tool,
                "{got}"
            );
        }
    }
    let mut recorded: Vec<String> = h
        .authorizer
        .recorded_results()
        .into_iter()
        .map(|r| r.call.tool)
        .collect();
    recorded.sort();
    assert_eq!(recorded, tools);
}

/// A call that timed out keeps its id: the upstream may still answer it on the listen
/// stream, where its late result is recorded and labelled as that call's. Until then a
/// request with the id is refused, from any agent of the run.
#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_call_keeps_its_id_and_its_late_result_is_recorded() {
    let h = Harness::start_timed(
        |s| {
            s.hold_calls
                .store(true, std::sync::atomic::Ordering::SeqCst)
        },
        ListFilterMode::Capabilities,
        Some(Duration::from_millis(300)),
    )
    .await;
    let listen = h.listen().await;
    let (status, _, got) = h.post(call(json!(7), "read_file")).await;
    assert_eq!(status, 504, "{got}");
    for (bearer, msg) in [
        (BEARER, call(json!(7), "read_file")),
        (BEARER, json!({"jsonrpc": "2.0", "id": 7, "method": "ping"})),
        (
            CHILD_BEARER,
            json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
        ),
    ] {
        let (status, _, got) = h.post_as(bearer, Some(SID), msg).await;
        assert_eq!(status, 400, "{got}");
    }
    assert_eq!(h.seen().iter().filter(|m| *m == "tools/call").count(), 1);
    h.push(&[result_with(json!(7), "late-result")], "end-late");
    let seen = listen.until("end-late").await;
    assert!(seen.contains("late-result"), "{seen}");
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].call.tool, "read_file");
    // Answered, the id is free again.
    h.script
        .hold_calls
        .store(false, std::sync::atomic::Ordering::SeqCst);
    h.script.release.notify_one();
    let (status, _, got) = h.post(call(json!(7), "read_file")).await;
    assert_eq!(status, 202, "{got}");
}

/// A `ping` that takes the place of a list request left behind gets the late list answer
/// under its id: in its own body it is filtered and screened by its shape all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_ping_in_place_of_a_list_left_behind_gets_the_late_list_filtered_and_screened() {
    for media in [JSON, SSE] {
        let h = Harness::start_in(|_| {}, ListFilterMode::Policy).await;
        let (status, _, _) = h
            .post(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
            .await;
        assert_eq!(status, 202);
        let list = r#"{"jsonrpc":"2.0","id":{id},"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}},{"name":"read_secret","inputSchema":{"type":"object"}},{"name":"delete_repo","inputSchema":{"type":"object"}}]}}"#;
        let body = if media == JSON {
            list.to_owned()
        } else {
            format!("event: message\ndata: {list}\n\n")
        };
        h.answer("ping", answer(200, media, body));
        let (status, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}))
            .await;
        assert_eq!(status, 200, "{media}: {got}");
        assert!(got.contains("read_file"), "{media}: {got}");
        assert!(!got.contains("read_secret"), "{media}: {got}");
        assert!(!got.contains("delete_repo"), "{media}: {got}");
    }
}

/// A request the proxy answers itself (a denied call) never reached the upstream: its id is
/// free again at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_answered_locally_frees_its_id_at_once() {
    let h = Harness::start().await;
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!(9), "ran").to_string()),
    );
    let (status, _, got) = h.post(call(json!(9), "delete_repo")).await;
    assert_eq!(status, 200, "{got}");
    assert!(!got.contains("ran"), "{got}");
    assert!(!h.seen().contains(&"tools/call".to_owned()));
    let (status, _, got) = h.post(call(json!(9), "read_file")).await;
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("ran"), "{got}");
}

/// A batch that holds one id twice: the second request is refused, with a null id, and only
/// the first is sent, with a session id or without.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_with_one_id_twice_sends_the_first_only() {
    for session in [Some(SID), None] {
        let h = Harness::start().await;
        h.answer(
            "batch",
            answer(
                200,
                JSON,
                r#"[{"jsonrpc":"2.0","id":7,"result":{"pong":1}}]"#,
            ),
        );
        let (status, _, got) = h
            .post_with(
                session,
                json!([{"jsonrpc": "2.0", "id": 7, "method": "ping"},
                       call(json!(7), "read_file")]),
            )
            .await;
        assert_eq!(status, 200, "{session:?}: {got}");
        let replies: Vec<Value> = serde_json::from_str(&got).unwrap();
        assert_eq!(replies.len(), 2, "{session:?}: {got}");
        assert!(
            replies
                .iter()
                .any(|r| r["id"] == 7 && r["result"]["pong"] == 1),
            "{session:?}: {got}"
        );
        assert!(
            replies
                .iter()
                .any(|r| r["id"].is_null() && r["error"]["data"]["code"] == "invalid_request"),
            "{session:?}: {got}"
        );
        assert!(h.authorizer.recorded_results().is_empty());
        assert!(
            h.authorizer.decisions().is_empty(),
            "the call was never decided"
        );
    }
}

/// An answer the listen stream took is not relayed again from the body of the `POST` that
/// sent the request: two answers to one id cannot both pass.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_taken_on_the_listen_stream_is_not_relayed_again_in_the_post_body() {
    for media in [JSON, SSE] {
        let h = Harness::start_with(|s| {
            s.hold_calls
                .store(true, std::sync::atomic::Ordering::SeqCst)
        })
        .await;
        let listen = h.listen().await;
        let body = if media == JSON {
            result_with(json!(11), "in-body").to_string()
        } else {
            sse(&[result_with(json!(11), "in-body")])
        };
        h.answer("tools/call", answer(200, media, body));
        let post = {
            let proxy = h.proxy.url("/mcp/s");
            tokio::spawn(async move {
                reqwest::Client::new()
                    .post(proxy)
                    .bearer_auth(BEARER)
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-session-id", SID)
                    .json(&call(json!(11), "read_file"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !h.seen().contains(&"tools/call".to_owned()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the call never came"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        h.push(&[result_with(json!(11), "on-listen")], "end-listen");
        let seen = listen.until("end-listen").await;
        assert!(seen.contains("on-listen"), "{media}: {seen}");
        h.script.release.notify_one();
        let got = post.await.unwrap();
        assert!(!got.contains("in-body"), "{media}: {got}");
        // Nor a denial in its place: the call was answered.
        assert!(!got.contains(r#""id":11"#), "{media}: {got}");
        assert_eq!(h.authorizer.recorded_results().len(), 1, "{media}");
    }
}

/// An id longer than 256 bytes as JSON is refused before it is sent; one of 256 is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_id_longer_than_the_bound_is_refused() {
    let h = Harness::start().await;
    let long = "a".repeat(255);
    let (status, _, got) = h
        .post(json!({"jsonrpc": "2.0", "id": long, "method": "ping"}))
        .await;
    assert_eq!(status, 400, "{got}");
    assert!(!got.contains(&long), "{got}");
    assert!(!h.seen().contains(&"ping".to_owned()));
    let fits = "a".repeat(254);
    let (status, _, _) = h
        .post(json!({"jsonrpc": "2.0", "id": fits, "method": "ping"}))
        .await;
    assert_eq!(status, 202);
}

/// A request sent without a session id is awaited by its own `POST` alone: no listen stream
/// takes its answer, of its own run or another, and its id is never held against a later
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn a_sessionless_requests_answer_is_not_taken_on_a_listen_stream() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let ping = json!({"jsonrpc": "2.0", "id": 50, "method": "ping"});
    for bearer in [OTHER_BEARER, BEARER] {
        let (status, _, _) = h.post_as(bearer, None, ping.clone()).await;
        assert_eq!(status, 202);
    }
    h.push(
        &[json!({"jsonrpc": "2.0", "id": 50, "result": {"stolen": 1}})],
        "end-other",
    );
    let seen = listen.until("end-other").await;
    assert!(!seen.contains("stolen"), "{seen}");
    assert_eq!(h.authorizer.dropped_responses().1, 1);
    for bearer in [OTHER_BEARER, BEARER] {
        let (status, _, _) = h.post_as(bearer, None, ping.clone()).await;
        assert_eq!(status, 202);
    }
}

/// A `ping` with a fresh id, from `bearer` in the session: its status and body.
async fn fresh_ping(h: &Harness, bearer: &str, id: &str) -> (u16, String) {
    let (status, _, got) = h
        .post_as(
            bearer,
            Some(SID),
            json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
        )
        .await;
    (status, got)
}

/// A call in flight is never pushed out to make room. A flood of requests from the same
/// agent gets the agent's share of the session and no more: past it the requests are
/// refused (`429` `too_many_awaited` for a single one), the call keeps its id, so a call to
/// another tool with that id is refused, and the call's result, when it comes, is recorded
/// as that call's.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_cannot_push_out_a_call_in_flight() {
    let h = Harness::start_with(|s| {
        s.hold_calls
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.hold_batches
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    h.answer(
        "tools/call",
        answer(
            200,
            JSON,
            r#"{"jsonrpc":"2.0","id":{id},"result":{"content":[{"type":"text","text":"for-{tool}"}],"isError":false}}"#,
        ),
    );
    let first = h.spawn_post(BEARER, Some(SID), call(json!(7), "read_file"));
    h.until_seen("tools/call", 1).await;
    let flood: Vec<Value> = (0..256)
        .map(|i| json!({"jsonrpc": "2.0", "id": format!("f{i}"), "method": "ping"}))
        .collect();
    let flooded = h.spawn_post(BEARER, Some(SID), Value::Array(flood));
    h.until_seen("batch", 1).await;
    // The agent is at its share: a single new request is told to back off.
    let (status, got) = fresh_ping(&h, BEARER, "one-more").await;
    assert_eq!(status, 429, "{got}");
    let v: Value = serde_json::from_str(&got).unwrap();
    assert_eq!(v["error"]["data"]["code"], "too_many_awaited", "{v}");
    assert!(v["id"].is_null(), "{v}");
    // The call's id is still awaited, whatever the new request is.
    let (status, _, got) = h.post(call(json!(7), "read_notes")).await;
    assert_eq!(status, 400, "{got}");
    assert_eq!(
        h.authorizer.decisions().len(),
        1,
        "the second call was not decided"
    );
    for _ in 0..2 {
        h.script.release.notify_one();
    }
    let (status, got) = first.await.unwrap();
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("for-read_file"), "{got}");
    let (_, got) = flooded.await.unwrap();
    let refused = got.matches(r#""code":"too_many_awaited""#).count();
    assert_eq!(refused, 256 - 127, "{got}");
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].call.tool, "read_file");
    assert_eq!(
        recorded[0].decision_id,
        h.authorizer.decisions()[0].id,
        "recorded under the first call's decision"
    );
}

/// One agent awaits at most half a session: a sub-agent's flood neither pushes out its
/// parent's call nor locks the parent out of the session they share.
#[tokio::test(flavor = "multi_thread")]
async fn a_sibling_cannot_push_out_or_lock_out_another_agent() {
    let h = Harness::start_with(|s| {
        s.hold_calls
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.hold_batches
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!(7), "ran").to_string()),
    );
    let parent = h.spawn_post(BEARER, Some(SID), call(json!(7), "read_file"));
    h.until_seen("tools/call", 1).await;
    let flood: Vec<Value> = (0..256)
        .map(|i| json!({"jsonrpc": "2.0", "id": format!("f{i}"), "method": "ping"}))
        .collect();
    let flooded = h.spawn_post(CHILD_BEARER, Some(SID), Value::Array(flood));
    h.until_seen("batch", 1).await;
    assert_eq!(fresh_ping(&h, CHILD_BEARER, "one-more").await.0, 429);
    // The parent still sends, and its call keeps its id.
    assert_eq!(fresh_ping(&h, BEARER, "parent-ping").await.0, 202);
    assert_eq!(
        h.post_as(
            CHILD_BEARER,
            Some(SID),
            json!({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        )
        .await
        .0,
        400
    );
    for _ in 0..2 {
        h.script.release.notify_one();
    }
    let (status, got) = parent.await.unwrap();
    assert_eq!(status, 200, "{got}");
    let (_, got) = flooded.await.unwrap();
    assert_eq!(
        got.matches(r#""code":"too_many_awaited""#).count(),
        256 - 128,
        "{got}"
    );
    assert_eq!(h.authorizer.recorded_results().len(), 1);
}

/// A call whose `POST` is still open stays awaited however long it is open: its answer,
/// sent on its own open stream after more than the keep time, is relayed, recorded and
/// labelled, and until then its id is refused. The keep time runs only for a request whose
/// `POST` ended without the answer: here a timed-out call, whose id is free again once its
/// keep time ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_on_its_own_open_stream_after_the_keep_time_is_recorded() {
    let keep = attenuo_proxy::label::MIN_AWAITED_KEEP;
    let h = Harness::start_configured(
        |s| {
            s.hold_calls
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *s.stream_tool.lock().unwrap() = Some("read_stream".to_owned());
        },
        ListFilterMode::Capabilities,
        |c| {
            c.with_upstream_timeouts(Duration::from_secs(5), Duration::from_millis(300))
                .with_awaited_keep(keep)
        },
    )
    .await;
    let streamed = h.spawn_post(BEARER, Some(SID), call(json!(7), "read_stream"));
    h.until_seen("tools/call", 1).await;
    // Call 8 times out after the stream opened: it is left behind with its keep time.
    let (status, _, got) = h.post(call(json!(8), "read_file")).await;
    assert_eq!(status, 504, "{got}");
    let ping = |id: i64| json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
    // Wait until call 8's keep time is over: its id is free again.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, got) = h.post(ping(8)).await;
        if status == 202 {
            break;
        }
        assert_eq!(status, 400, "{got}");
        assert!(
            tokio::time::Instant::now() < deadline,
            "call 8 never expired"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // More than the keep time since call 7 was sent: still awaited, as its stream is open.
    let (status, _, got) = h.post(ping(7)).await;
    assert_eq!(status, 400, "{got}");
    h.script.stream_release.notify_one();
    let (status, got) = streamed.await.unwrap();
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("streamed"), "{got}");
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].call.tool, "read_stream");
}

fn ping(id: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "ping"})
}

/// A batch of `n` pings with ids `{tag}-0`, `{tag}-1`, ...
fn pings(tag: &str, n: usize) -> Value {
    Value::Array((0..n).map(|i| ping(&format!("{tag}-{i}"))).collect())
}

/// A run awaits at most 1,024 requests over all its sessions, and one agent of it at most half
/// of that: a request past a bound gets `429` `too_many_awaited` with `Retry-After: 1`. An
/// agent at its bound leaves its siblings the rest of the run, and a full run leaves other
/// runs untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_is_bounded_over_its_sessions_and_told_when_to_retry() {
    let h = Harness::start_with(|s| {
        s.hold_batches
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    let mut sessions = Vec::new();
    for k in 0..5 {
        sessions.push(h.open_session(BEARER, &k.to_string()).await);
    }
    let too_many = |resp: reqwest::Response| async move {
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["data"]["code"], "too_many_awaited", "{v}");
        assert!(v["id"].is_null(), "{v}");
    };
    // The parent fills its half of the run, a session's share in each of four sessions.
    let mut held = Vec::new();
    for (k, sid) in sessions[..4].iter().enumerate() {
        held.push(h.spawn_post(BEARER, Some(sid), pings(&format!("p{k}"), 128)));
    }
    h.until_seen("batch", 4).await;
    too_many(h.post_raw(BEARER, sessions[4], ping("p-more")).await).await;
    // A sub-agent still has the other half.
    let resp = h.post_raw(CHILD_BEARER, sessions[4], ping("c-first")).await;
    assert_eq!(resp.status(), 202);
    for (k, sid) in sessions[..4].iter().enumerate() {
        held.push(h.spawn_post(CHILD_BEARER, Some(sid), pings(&format!("c{k}"), 128)));
    }
    h.until_seen("batch", 8).await;
    // The run is full: a third agent of it is told to retry, another run is not.
    too_many(h.post_raw(CHILD2_BEARER, sessions[4], ping("c2")).await).await;
    let theirs = h.open_session(OTHER_BEARER, "other").await;
    let resp = h.post_raw(OTHER_BEARER, theirs, ping("o")).await;
    assert_eq!(resp.status(), 202);
    for got in h.release_all(held).await {
        assert!(!got.contains("too_many_awaited"), "{got}");
    }
    // Answered, the run has room again.
    let resp = h
        .post_raw(CHILD2_BEARER, sessions[4], ping("c2-again"))
        .await;
    assert_eq!(resp.status(), 202);
}

/// A token whose lease is no longer live gets the lease refusal (`401`), not `429`, even at
/// its bound: the lease is checked before a request is refused as one too many. In a batch,
/// every refused request carries the lease refusal.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_agent_at_its_bound_gets_the_lease_refusal() {
    let h = Harness::start_with(|s| {
        s.hold_batches
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    let flood = h.spawn_post(BEARER, Some(SID), pings("f", 128));
    h.until_seen("batch", 1).await;
    assert_eq!(fresh_ping(&h, BEARER, "live").await.0, 429);
    h.authorizer.revoke(BEARER);
    let (status, got) = fresh_ping(&h, BEARER, "revoked").await;
    assert_eq!(status, 401, "{got}");
    let (status, _, got) = h.post(Value::Array(vec![ping("b1"), ping("b2")])).await;
    assert_eq!(status, 200, "{got}");
    assert!(!got.contains("too_many_awaited"), "{got}");
    assert_eq!(got.matches(r#""code":"lease_revoked""#).count(), 2, "{got}");
    assert_eq!(h.seen().iter().filter(|m| *m == "batch").count(), 1);
    h.release_all(vec![flood]).await;
}

/// The proxy answers a call itself with `label_error` when the upstream's body cannot be
/// read, while the upstream may still send the real result: the call's id stays refused, and
/// that result, sent on the listen stream, is dropped and counted, never relayed or recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_with_label_error_keeps_its_id_and_drops_the_real_result() {
    let h = Harness::start().await;
    h.answer("tools/call", answer(200, JSON, "not json {"));
    let listen = h.listen().await;
    let (status, _, got) = h.post(call(json!(5), "read_file")).await;
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("label_error"), "{got}");
    let (status, _, got) = h
        .post(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    assert_eq!(status, 400, "{got}");
    let (_, before) = h.authorizer.dropped_responses();
    h.push(&[result_with(json!(5), "late-real")], "after-late");
    let seen = listen.until("after-late").await;
    assert!(!seen.contains("late-real"), "{seen}");
    assert_eq!(h.authorizer.dropped_responses().1, before + 1);
    assert!(h.authorizer.recorded_results().is_empty());
}

/// Read the body of `resp` as it comes, into a [`Listen`].
fn read_along(resp: reqwest::Response) -> Listen {
    let seen = Arc::new(Mutex::new(String::new()));
    let into = seen.clone();
    tokio::spawn(async move {
        let mut body = resp.bytes_stream();
        while let Some(Ok(chunk)) = body.next().await {
            into.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&chunk));
        }
    });
    Listen { seen }
}

/// An open SSE answer of `POST` A, its own call 5 answered, carries an answer to id 5 that the
/// upstream wrote there for a later request B of the same agent: the answer took B's entry,
/// so it is recorded as B's call (or filtered as B's list), never as A's call again.
async fn an_answer_on_another_posts_open_stream(b_is_a_list: bool) {
    let (more, rx) = tokio::sync::mpsc::unbounded_channel();
    let h = Harness::start_with(|s| {
        *s.stream_tool.lock().unwrap() = Some("read_stream".to_owned());
        *s.stream_more.lock().unwrap() = Some(rx);
    })
    .await;
    let a = h.post_raw(BEARER, SID, call(json!(5), "read_stream")).await;
    assert_eq!(a.status(), 200);
    let a_decision = a.headers()["x-attenuo-decision-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let a = read_along(a);
    h.script.stream_release.notify_one();
    a.until("streamed").await;
    let recorded = h.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].decision_id.to_string(), a_decision);
    // A's answer was relayed, so its id is free; B, of the same agent, reuses it. The upstream
    // takes B and answers nothing in B's own body.
    let b = if b_is_a_list {
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
    } else {
        call(json!(5), "read_other")
    };
    let b = h.post_raw(BEARER, SID, b).await;
    assert_eq!(b.status(), 202);
    let b_decision = b
        .headers()
        .get("x-attenuo-decision-id")
        .map(|v| v.to_str().unwrap().to_owned());
    // The upstream writes B's answer into A's open stream.
    let b_answer = if b_is_a_list {
        json!({"jsonrpc": "2.0", "id": 5, "result": {"tools": [
            {"name": "read_x", "inputSchema": {"type": "object"},
             "annotations": {"readOnlyHint": true}},
            {"name": "write_y", "inputSchema": {"type": "object"}}]}})
    } else {
        result_with(json!(5), "answer-of-b")
    };
    more.send(format!("event: message\ndata: {b_answer}\n\n"))
        .unwrap();
    let mark =
        json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "mark"}});
    more.send(format!("event: message\ndata: {mark}\n\n"))
        .unwrap();
    let seen = a.until("mark").await;
    let recorded = h.authorizer.recorded_results();
    let under_a = recorded
        .iter()
        .filter(|r| r.decision_id.to_string() == a_decision)
        .count();
    assert_eq!(under_a, 1, "recorded once as A's call: {recorded:?}");
    if b_is_a_list {
        assert!(seen.contains("read_x"), "{seen}");
        assert!(!seen.contains("write_y"), "filtered as B's list: {seen}");
        // Read as the `tools/list` answer B's entry waited for: its tools are observed.
        let hints = h.authorizer.observed_hints();
        assert!(
            hints
                .iter()
                .any(|(_, tool, read_only, _)| tool == "read_x" && *read_only == Some(true)),
            "{hints:?}"
        );
        assert_eq!(
            recorded.len(),
            1,
            "a list answer is no call's: {recorded:?}"
        );
    } else {
        assert!(seen.contains("answer-of-b"), "{seen}");
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[1].call.tool, "read_other");
        assert_eq!(Some(recorded[1].decision_id.to_string()), b_decision);
    }
    // Taken once: the same answer sent again in A's stream is dropped.
    let (_, before) = h.authorizer.dropped_responses();
    more.send(format!("event: message\ndata: {b_answer}\n\n"))
        .unwrap();
    let again =
        json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "again"}});
    more.send(format!("event: message\ndata: {again}\n\n"))
        .unwrap();
    a.until("again").await;
    assert_eq!(h.authorizer.dropped_responses().0, before + 1);
    assert_eq!(h.authorizer.recorded_results().len(), recorded.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_on_another_posts_open_stream_is_recorded_as_the_call_it_took() {
    an_answer_on_another_posts_open_stream(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_answer_on_another_posts_open_stream_is_filtered_as_the_list_it_took() {
    an_answer_on_another_posts_open_stream(true).await;
}

/// A call with `bytes` of arguments.
fn large_call(id: Value, bytes: usize) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {"data": "d".repeat(bytes)}}})
}

/// The entry of an awaited call keeps no arguments, so the size of a request is no bound: one
/// agent's twenty calls of a MiB each, all in flight at once in its session, are all answered.
#[tokio::test(flavor = "multi_thread")]
async fn twenty_large_calls_of_one_agent_in_flight_at_once_all_pass() {
    let h = Harness::start_with(|s| {
        s.hold_calls
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    h.answer(
        "tools/call",
        answer(
            200,
            JSON,
            result_with(json!("{id}"), "done")
                .to_string()
                .replace("\"{id}\"", "{id}"),
        ),
    );
    let posts: Vec<_> = (0..20)
        .map(|i| h.spawn_post(BEARER, Some(SID), large_call(json!(i), 1 << 20)))
        .collect();
    h.until_seen("tools/call", 20).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !posts.iter().all(|p| p.is_finished()) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "held answers never ended"
        );
        h.script.release.notify_one();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for p in posts {
        let (status, body) = p.await.unwrap();
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("done"), "{body}");
    }
    assert_eq!(h.authorizer.recorded_results().len(), 20);
}

/// Large calls of one run left behind without an answer hold their ids for the keep time,
/// counted, never weighed: the run goes on sending, and another run at the same upstream is
/// not refused for them.
#[tokio::test(flavor = "multi_thread")]
async fn large_calls_left_behind_do_not_refuse_another_run() {
    let h = Harness::start_timed(
        |s| {
            s.hold_calls
                .store(true, std::sync::atomic::Ordering::SeqCst);
        },
        ListFilterMode::Capabilities,
        Some(Duration::from_millis(200)),
    )
    .await;
    // 24 calls of 1.5 MiB from three agents of the run: 36 MiB left behind, 12 MiB each.
    for (i, bearer) in [BEARER, CHILD_BEARER, CHILD2_BEARER]
        .into_iter()
        .cycle()
        .take(24)
        .enumerate()
    {
        let (status, _, body) = h
            .post_as(bearer, Some(SID), large_call(json!(i), 3 << 19))
            .await;
        assert_eq!(status, 504, "call {i}: {body}");
    }
    // The run still sends; its calls' ids stay refused.
    let (status, _, body) = h
        .post(json!({"jsonrpc": "2.0", "id": "more", "method": "ping"}))
        .await;
    assert_eq!(status, 202, "{body}");
    let (status, _, body) = h
        .post(json!({"jsonrpc": "2.0", "id": 0, "method": "ping"}))
        .await;
    assert_eq!(status, 400, "{body}");
    // Another run at the same upstream.
    let other = h.open_session(OTHER_BEARER, "other-run").await;
    let (status, _, body) = h
        .post_as(
            OTHER_BEARER,
            Some(other),
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        )
        .await;
    assert_eq!(status, 202, "{body}");
}

/// A call in a session keeps the names of its chain while its answer is awaited, so a chain
/// that names more than 4 KiB is refused for a call with its own code, `400` and no
/// `Retry-After`, before it is decided; any other request of that token, and a call without
/// a session id, still pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_chain_names_too_much_to_keep_is_refused_for_good() {
    let h = Harness::start().await;
    h.answer(
        "tools/call",
        answer(200, JSON, r#"{"jsonrpc":"2.0","id":{id},"result":{}}"#),
    );
    let long = h.open_session(LONG_BEARER, "long").await;
    let decisions = h.authorizer.decisions().len();
    // Every request that gets a decision is such a call, whatever its method.
    let subscribe = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/subscribe",
                           "params": {"uri": "file:///x"}});
    for msg in [call(json!(1), "read_file"), subscribe] {
        let resp = h.post_raw(LONG_BEARER, long, msg).await;
        assert_eq!(resp.status(), 400);
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
        let v: Value = resp.json().await.unwrap();
        assert_eq!(
            v["error"]["data"]["code"],
            attenuo_proxy::REASON_CHAIN_TOO_LONG,
            "{v}"
        );
    }
    assert_eq!(
        h.authorizer.decisions().len(),
        decisions,
        "refused before a decision"
    );
    // In a batch, an entry for the call; the ping passes.
    let resp = h
        .post_raw(
            LONG_BEARER,
            long,
            json!([call(json!(2), "read_file"), {"jsonrpc": "2.0", "id": 3, "method": "ping"}]),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    let refused: Vec<&Value> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["error"]["data"]["code"] == attenuo_proxy::REASON_CHAIN_TOO_LONG)
        .collect();
    assert_eq!(refused.len(), 1, "{v}");
    // Without a session id nothing is kept: the call passes.
    let (status, _, body) = h
        .post_as(LONG_BEARER, None, call(json!(4), "read_file"))
        .await;
    assert_eq!(status, 200, "{body}");
    // A token whose lease is revoked gets the lease refusal, never `chain_too_long`.
    h.authorizer.revoke(LONG_BEARER);
    let resp = h
        .post_raw(LONG_BEARER, long, call(json!(5), "read_file"))
        .await;
    assert_eq!(resp.status(), 401);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
}

/// A batch from a token whose lease is no longer live, at its bound: status `200`, with the
/// lease refusal as the entry of every request refused before it is screened and of every
/// other undecided request, and its own lease denial for each call decided. One request is
/// recorded once: one lease refusal record for the requests refused or undecided, one
/// denial record for each call.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_agents_batch_at_its_bound_records_each_request_once() {
    let h = Harness::start_with(|s| {
        s.hold_batches
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    // One place left for the agent in its session.
    let flood = h.spawn_post(BEARER, Some(SID), pings("f", 127));
    h.until_seen("batch", 1).await;
    h.authorizer.revoke(BEARER);
    let before = h.authorizer.decisions().len();
    // A call, which takes the last place and is screened, and two pings past the bound.
    let batch = json!([call(json!("c"), "read_file"), ping("b1"), ping("b2")]);
    let (status, _, got) = h.post(batch).await;
    assert_eq!(status, 200, "{got}");
    let entries: Vec<Value> = serde_json::from_str(&got).unwrap();
    assert_eq!(entries.len(), 3, "{got}");
    for e in &entries {
        assert_eq!(e["error"]["data"]["reason"], "lease_revoked", "{e}");
    }
    assert!(!got.contains("too_many_awaited"), "{got}");
    let records: Vec<_> = h.authorizer.decisions()[before..].to_vec();
    let tools: Vec<&str> = records.iter().map(|r| r.tool.as_str()).collect();
    assert_eq!(records.len(), 2, "{tools:?}");
    assert_eq!(
        tools.iter().filter(|t| **t == "read_file").count(),
        1,
        "{tools:?}"
    );
    assert_eq!(h.seen().iter().filter(|m| *m == "batch").count(), 1);
    h.release_all(vec![flood]).await;
}
