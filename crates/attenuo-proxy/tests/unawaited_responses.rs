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
const SID: &str = "unawaited-session";
const JSON: &str = "application/json";
const SSE: &str = "text/event-stream";

/// How the upstream answers a method (or `batch`): status, `Content-Type` and body, with
/// `{id}` replaced by the request's id as JSON.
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
    release: tokio::sync::Notify,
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
            if method == "tools/call" && script.hold_calls.load(std::sync::atomic::Ordering::SeqCst)
            {
                script.release.notified().await;
            }
            let with_sid = |mut r: axum::response::Response| {
                r.headers_mut()
                    .insert("mcp-session-id", SID.parse().unwrap());
                r
            };
            if method == "initialize" {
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
            let body = a.body.replace("{id}", &req["id"].to_string());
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
    /// bearer, [`OTHER_BEARER`], holds another run.
    async fn start_in(tweak: impl FnOnce(&Script), mode: ListFilterMode) -> Self {
        let script = Arc::new(Script::default());
        let (listen_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        *script.listen.lock().unwrap() = Some(rx);
        tweak(&script);
        let up = upstream(script.clone()).await;
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
        let other = test_chain("user:b", "agent:b", [Capability::new("s", "read_*")]);
        let authorizer = Arc::new(
            StaticAuthorizer::new()
                .with_chain(BEARER, chain)
                .with_chain(OTHER_BEARER, other)
                .with_hidden_tools(&["read_secret"]),
        );
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("s", up.url("/mcp"))],
        )
        .with_list_filter(mode);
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
/// an id in them is dropped, and an error with a null id passes.
#[tokio::test(flavor = "multi_thread")]
async fn responses_in_answers_to_delete_and_get_are_dropped() {
    let planted = result_with(json!(5), "planted");
    let kept = json!({"jsonrpc": "2.0", "id": null,
                      "error": {"code": -32600, "message": "kept-error"}});
    for media in [JSON, SSE] {
        let body = if media == JSON {
            json!([planted, kept]).to_string()
        } else {
            sse(&[planted.clone(), kept.clone()])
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
            assert!(got.contains("kept-error"), "{media} {method}: {got}");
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
/// elicitation, with ids of its own) inside the answer to a call, the call's answer with a
/// string id, and the client's answer to a server request.
#[tokio::test(flavor = "multi_thread")]
async fn honest_answers_pass() {
    let h = Harness::start().await;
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
    assert!(seen.contains("replayed"), "{seen}");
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

/// A client that reads `1.0` as `1` would route an answer to a `ping` with id `1`, still
/// awaited, to a `tools/list` with id `1.0`: that request is refused while the ping is
/// awaited. A list shaped answer to the ping, in the body of a later `POST`, is filtered all
/// the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_in_the_answer_to_another_awaited_request_is_filtered() {
    for media in [JSON, SSE] {
        let h = Harness::start().await;
        let (status, _, _) = h
            .post(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await;
        assert_eq!(status, 202);
        let list = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
            {"name": "read_file", "inputSchema": {"type": "object"}},
            {"name": "delete_repo", "inputSchema": {"type": "object"}}]}});
        let body = if media == JSON {
            list.to_string()
        } else {
            sse(std::slice::from_ref(&list))
        };
        h.answer("tools/list", answer(200, media, body));
        let (status, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 1.0, "method": "tools/list"}))
            .await;
        assert_eq!(status, 400, "{media}: {got}");
        assert!(!got.contains("delete_repo"), "{media}: {got}");
        let (_, _, got) = h
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert!(got.contains("read_file"), "{media}: {got}");
        assert!(!got.contains("delete_repo"), "{media}: {got}");
        assert_eq!(h.seen().iter().filter(|m| *m == "tools/list").count(), 1);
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

/// The other order: a `ping` with id 5 is awaited, so a call with id 5 is refused before it
/// is decided or sent. An answer with id 5 on the listen stream is the ping's, once.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_with_the_id_of_an_awaited_request_is_refused() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let (status, _, _) = h
        .post(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    assert_eq!(status, 202);
    h.answer(
        "tools/call",
        answer(200, JSON, result_with(json!(5), "ran").to_string()),
    );
    let (status, _, got) = h.post(call(json!(5), "read_file")).await;
    assert_eq!(status, 400, "{got}");
    assert!(!got.contains("ran"), "{got}");
    assert!(!h.seen().contains(&"tools/call".to_owned()));
    assert!(h.authorizer.recorded_results().is_empty());
    let pong = json!({"jsonrpc": "2.0", "id": 5, "result": {"pong": 1}});
    h.push(&[pong.clone(), pong], "end-five");
    let seen = listen.until("end-five").await;
    assert_eq!(seen.matches(r#""pong":1"#).count(), 1, "{seen}");
    // Answered, the id is free again.
    let (status, _, got) = h.post(call(json!(5), "read_file")).await;
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("ran"), "{got}");
    assert_eq!(h.authorizer.recorded_results().len(), 1);
}

/// A batch that holds one id twice: the second request is refused, with a null id, and only
/// the first is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_with_one_id_twice_sends_the_first_only() {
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
        .post(json!([{"jsonrpc": "2.0", "id": 7, "method": "ping"},
                     call(json!(7), "read_file")]))
        .await;
    assert_eq!(status, 200, "{got}");
    let replies: Vec<Value> = serde_json::from_str(&got).unwrap();
    assert_eq!(replies.len(), 2, "{got}");
    assert!(
        replies
            .iter()
            .any(|r| r["id"] == 7 && r["result"]["pong"] == 1),
        "{got}"
    );
    assert!(
        replies
            .iter()
            .any(|r| r["id"].is_null() && r["error"]["data"]["code"] == "invalid_request"),
        "{got}"
    );
    assert!(h.authorizer.recorded_results().is_empty());
    assert!(
        h.authorizer.decisions().is_empty(),
        "the call was never decided"
    );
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

/// A request another run sent without a session id is not taken from this run's listen
/// stream, which searches its own session's scope and its own run's scope without one.
#[tokio::test(flavor = "multi_thread")]
async fn another_runs_sessionless_entry_is_not_taken() {
    let h = Harness::start().await;
    let listen = h.listen().await;
    let ping = json!({"jsonrpc": "2.0", "id": 50, "method": "ping"});
    let (status, _, _) = h.post_as(OTHER_BEARER, None, ping.clone()).await;
    assert_eq!(status, 202);
    h.push(
        &[json!({"jsonrpc": "2.0", "id": 50, "result": {"stolen": 1}})],
        "end-other",
    );
    let seen = listen.until("end-other").await;
    assert!(!seen.contains("stolen"), "{seen}");
    // Still awaited for the other run.
    let (status, _, _) = h.post_as(OTHER_BEARER, None, ping).await;
    assert_eq!(status, 400);
}
