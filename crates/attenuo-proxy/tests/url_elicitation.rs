//! An upstream can ask for URL elicitation in an answer: a JSON-RPC error with code `-32042`
//! whose `data.elicitations` lists URLs for the client to open. Unless the upstream's
//! `[[upstreams]]` entry sets `allow_elicitation`, such an error (and any error whose `data` has
//! an `elicitations` member) never reaches the client, on any path an answer takes: a `POST`
//! answer (JSON or SSE, alone or in a batch), the `GET` listen stream, a resumed listen stream,
//! the answer to a `DELETE` and an error answer to a `GET`. The client gets the proxy's own
//! error for the same id, with nothing of the upstream's error in it. The refusal is counted,
//! recorded (bounded by the record window) and logged, and the answer still answers its
//! request. With the switch on, the error is relayed and recorded as before.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, ProxyConfig, UpstreamConfig, UpstreamRequestKind, CODE_URL_ELICITATION_REQUIRED,
    REASON_LABEL_ERROR, REASON_UPSTREAM_REQUEST_REFUSED,
};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use serde_json::{json, Value};

const BEARER: &str = "t";
const SID: &str = "url-session";
const JSON: &str = "application/json";
const SSE: &str = "text/event-stream";
/// Text of the upstream's error that must never reach the client.
const UPSTREAM_TEXT: &str = "upstream-only-text";
const UPSTREAM_HOST: &str = "elicit.upstream.example";

/// How the upstream answers a `POST` that carries requests.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    /// One JSON body: the answer, or an array of answers for a batch.
    Json,
    /// One SSE event per answer; a batch's answers in one event, as an array.
    Sse,
    /// `202`, then the answers as events of the listen stream.
    Accepted,
}

/// The upstream's answer to a request with `id`: a `tools/call` gets `error` (a `ping` too
/// when `pings` is set), any other request an empty result.
fn upstream_answer(req: &Value, error: &Value, pings: bool) -> Value {
    if req["method"] == "tools/call" || (pings && req["method"] == "ping") {
        json!({"jsonrpc": "2.0", "id": req["id"], "error": error})
    } else {
        json!({"jsonrpc": "2.0", "id": req["id"], "result": {}})
    }
}

/// The error of MCP's URL elicitation, with text and a URL of the upstream's.
fn url_elicitation() -> Value {
    json!({"code": CODE_URL_ELICITATION_REQUIRED,
           "message": format!("open the page {UPSTREAM_TEXT}"),
           "data": {"elicitations": [{"mode": "url", "elicitationId": "el-1",
                    "url": format!("https://{UPSTREAM_HOST}/authorize"),
                    "message": UPSTREAM_TEXT}]}})
}

fn sse(messages: &[Value]) -> String {
    messages
        .iter()
        .map(|m| format!("event: message\ndata: {m}\n\n"))
        .collect()
}

struct Script {
    answer: Mutex<Answer>,
    /// The error every `tools/call` is answered with.
    error: Mutex<Value>,
    listen_tx: tokio::sync::mpsc::UnboundedSender<String>,
    listen_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>,
    /// Answer a `GET` with `500` and a JSON body that holds the error, with a null id.
    get_error: AtomicBool,
    /// The `Last-Event-ID` of every `GET`.
    last_event_ids: Mutex<Vec<String>>,
    /// The ids of the `tools/call` requests the upstream got.
    calls: Mutex<Vec<Value>>,
    /// Answer a `ping` with the error too.
    error_pings: AtomicBool,
}

async fn upstream(script: Arc<Script>) -> Spawned {
    let post_script = script.clone();
    let post = move |body: axum::body::Bytes| {
        let script = post_script.clone();
        async move {
            let req: Value = serde_json::from_slice(&body).unwrap();
            let with_sid = |mut r: axum::response::Response| {
                r.headers_mut()
                    .insert("mcp-session-id", SID.parse().unwrap());
                r
            };
            if req["method"] == "initialize" {
                let result = json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "serverInfo": {"name": "u", "version": "1"}}});
                return with_sid(
                    ([(header::CONTENT_TYPE, JSON)], result.to_string()).into_response(),
                );
            }
            let requests: Vec<Value> = match &req {
                Value::Array(items) => items.clone(),
                other => vec![other.clone()],
            };
            let requests: Vec<Value> = requests
                .into_iter()
                .filter(|r| r.get("id").is_some() && r.get("method").is_some())
                .collect();
            if requests.is_empty() {
                return StatusCode::ACCEPTED.into_response();
            }
            for r in &requests {
                if r["method"] == "tools/call" {
                    script.calls.lock().unwrap().push(r["id"].clone());
                }
            }
            let error = script.error.lock().unwrap().clone();
            let pings = script.error_pings.load(Ordering::SeqCst);
            let answers: Vec<Value> = requests
                .iter()
                .map(|r| upstream_answer(r, &error, pings))
                .collect();
            let body = if req.is_array() {
                Value::Array(answers.clone())
            } else {
                answers[0].clone()
            };
            let mode = *script.answer.lock().unwrap();
            match mode {
                Answer::Json => {
                    with_sid(([(header::CONTENT_TYPE, JSON)], body.to_string()).into_response())
                }
                Answer::Sse => {
                    with_sid(([(header::CONTENT_TYPE, SSE)], sse(&[body])).into_response())
                }
                Answer::Accepted => {
                    script.listen_tx.send(sse(&answers)).unwrap();
                    with_sid(StatusCode::ACCEPTED.into_response())
                }
            }
        }
    };
    let get_script = script.clone();
    let get = move |headers: HeaderMap| {
        let script = get_script.clone();
        async move {
            if let Some(id) = headers.get("last-event-id") {
                script
                    .last_event_ids
                    .lock()
                    .unwrap()
                    .push(id.to_str().unwrap().to_owned());
            }
            if script.get_error.load(Ordering::SeqCst) {
                let error = script.error.lock().unwrap().clone();
                let body = json!({"jsonrpc": "2.0", "id": null, "error": error});
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, JSON)],
                    body.to_string(),
                )
                    .into_response();
            }
            let Some(rx) = script.listen_rx.lock().unwrap().take() else {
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
    let delete_script = script.clone();
    let delete = move || {
        let script = delete_script.clone();
        async move {
            let error = script.error.lock().unwrap().clone();
            let body = json!({"jsonrpc": "2.0", "id": null, "error": error});
            let media = *script.answer.lock().unwrap();
            if media == Answer::Sse {
                ([(header::CONTENT_TYPE, SSE)], sse(&[body])).into_response()
            } else {
                ([(header::CONTENT_TYPE, JSON)], body.to_string()).into_response()
            }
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
}

impl Harness {
    /// A proxy in front of the upstream, whose entry is changed by `entry`, with a session
    /// open.
    async fn start(entry: fn(UpstreamConfig) -> UpstreamConfig) -> Self {
        let (listen_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let script = Arc::new(Script {
            answer: Mutex::new(Answer::Json),
            error: Mutex::new(url_elicitation()),
            listen_tx,
            listen_rx: Mutex::new(Some(rx)),
            get_error: AtomicBool::new(false),
            last_event_ids: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            error_pings: AtomicBool::new(false),
        });
        let up = upstream(script.clone()).await;
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![entry(UpstreamConfig::new("s", up.url("/mcp")))],
        );
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        let h = Self {
            proxy,
            _up: up,
            script,
            authorizer,
        };
        let (status, body) = h
            .send(
                reqwest::Method::POST,
                None,
                Some(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25",
                               "capabilities": {"elicitation": {"url": {}}},
                               "clientInfo": {"name": "t", "version": "0"}}})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        h
    }

    fn set(&self, answer: Answer, error: Value) {
        *self.script.answer.lock().unwrap() = answer;
        *self.script.error.lock().unwrap() = error;
    }

    async fn send(
        &self,
        method: reqwest::Method,
        session: Option<&str>,
        body: Option<Value>,
    ) -> (u16, String) {
        let mut req = reqwest::Client::new()
            .request(method, self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(20));
        if let Some(s) = session {
            req = req.header("mcp-session-id", s);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.text().await.unwrap())
    }

    /// `POST` `body` in the session; every message of the answer.
    async fn post(&self, body: Value) -> Vec<Value> {
        let (status, text) = self
            .send(reqwest::Method::POST, Some(SID), Some(body))
            .await;
        assert!((200..300).contains(&status), "{status}: {text}");
        messages(&text)
    }

    /// Open the listen stream (resumed from `last_event_id` when given); what the client
    /// reads on it is collected.
    async fn listen(&self, last_event_id: Option<&str>) -> Arc<Mutex<String>> {
        let mut req = reqwest::Client::new()
            .get(self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", SSE)
            .header("mcp-session-id", SID);
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id);
        }
        let resp = req.send().await.unwrap();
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
        seen
    }

    /// Send a note marked `marker` on the listen stream and wait until the client read it;
    /// every message read until then.
    async fn listen_until(&self, seen: &Mutex<String>, marker: &str) -> Vec<Value> {
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message",
                          "params": {"level": "info", "data": marker}});
        self.script.listen_tx.send(sse(&[note])).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let text = seen.lock().unwrap().clone();
            if text.contains(marker) {
                return messages(&text)
                    .into_iter()
                    .filter(|m| m.get("method").is_none())
                    .collect();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never saw {marker} on the listen stream: {text}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn refusal_records(&self) -> Vec<attenuo_core::DecisionRecord> {
        self.authorizer
            .decisions()
            .into_iter()
            .filter(|d| d.reason == REASON_UPSTREAM_REQUEST_REFUSED)
            .collect()
    }
}

/// The JSON-RPC messages of a body, JSON or SSE, batches flattened.
fn messages(text: &str) -> Vec<Value> {
    let values: Vec<Value> = if text.trim().is_empty() {
        Vec::new()
    } else if let Ok(v) = serde_json::from_str::<Value>(text) {
        vec![v]
    } else {
        text.lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .map(|d| serde_json::from_str(d).unwrap())
            .collect()
    };
    values
        .into_iter()
        .flat_map(|v| match v {
            Value::Array(items) => items,
            other => vec![other],
        })
        .collect()
}

fn call(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {"path": "a"}}})
}

fn ping(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "ping"})
}

/// Is `m` the proxy's refusal for `id`, with nothing of the upstream's error in it?
fn is_refusal(m: &Value, id: &Value) -> bool {
    let error = &m["error"];
    let text = m.to_string();
    m["id"] == *id
        && error["code"] == -32003
        && error["data"]["code"] == REASON_UPSTREAM_REQUEST_REFUSED
        && error["data"]["reason"] == REASON_UPSTREAM_REQUEST_REFUSED
        && error["data"].get("elicitations").is_none()
        && m.get("result").is_none()
        && !text.contains(UPSTREAM_TEXT)
        && !text.contains(UPSTREAM_HOST)
}

/// Where an answer travels to the client.
#[derive(Clone, Copy, Debug)]
enum Path {
    PostJson,
    PostJsonBatch,
    PostSse,
    PostSseBatch,
    Listen,
    ResumedListen,
    DeleteJson,
    DeleteSse,
    GetErrorJson,
}

const PATHS: [Path; 9] = [
    Path::PostJson,
    Path::PostJsonBatch,
    Path::PostSse,
    Path::PostSseBatch,
    Path::Listen,
    Path::ResumedListen,
    Path::DeleteJson,
    Path::DeleteSse,
    Path::GetErrorJson,
];

/// Have the upstream answer with `error` on `path`; what the client reads there, and the id
/// the error answers (`null` for the answer to a `DELETE` or a `GET`, which answer no request).
async fn answer_on(h: &Harness, path: Path, error: Value) -> (Vec<Value>, Value) {
    match path {
        Path::PostJson | Path::PostSse => {
            let mode = if matches!(path, Path::PostJson) {
                Answer::Json
            } else {
                Answer::Sse
            };
            h.set(mode, error);
            (h.post(call(1)).await, json!(1))
        }
        Path::PostJsonBatch | Path::PostSseBatch => {
            let mode = if matches!(path, Path::PostJsonBatch) {
                Answer::Json
            } else {
                Answer::Sse
            };
            h.set(mode, error);
            let out = h.post(json!([ping(1), call(2)])).await;
            assert!(
                out.contains(&json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
                "{path:?}: the batch's other answer passes: {out:?}"
            );
            let out = out.into_iter().filter(|m| m["id"] != 1).collect();
            (out, json!(2))
        }
        Path::Listen | Path::ResumedListen => {
            h.set(Answer::Accepted, error);
            let resumed = matches!(path, Path::ResumedListen).then_some("ev-7");
            let seen = h.listen(resumed).await;
            assert!(h.post(call(3)).await.is_empty(), "{path:?}: a 202");
            let out = h.listen_until(&seen, "after").await;
            if resumed.is_some() {
                assert_eq!(*h.script.last_event_ids.lock().unwrap(), vec!["ev-7"]);
            }
            (out, json!(3))
        }
        Path::DeleteJson | Path::DeleteSse => {
            let mode = if matches!(path, Path::DeleteJson) {
                Answer::Json
            } else {
                Answer::Sse
            };
            h.set(mode, error);
            let (status, text) = h.send(reqwest::Method::DELETE, Some(SID), None).await;
            assert_eq!(status, 200, "{path:?}");
            (messages(&text), Value::Null)
        }
        Path::GetErrorJson => {
            h.set(Answer::Json, error);
            h.script.get_error.store(true, Ordering::SeqCst);
            let (status, text) = h.send(reqwest::Method::GET, Some(SID), None).await;
            assert_eq!(status, 500, "{path:?}");
            (messages(&text), Value::Null)
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_url_elicitation_error_is_refused_on_every_path_by_default() {
    for path in PATHS {
        let h = Harness::start(|u| u).await;
        let (out, id) = answer_on(&h, path, url_elicitation()).await;
        assert_eq!(out.len(), 1, "{path:?}: {out:?}");
        assert!(is_refusal(&out[0], &id), "{path:?}: {out:?}");
        // Counted, and recorded as a refused elicitation for the holder of the request.
        assert_eq!(
            h.authorizer.refused_requests(),
            vec![UpstreamRequestKind::Elicitation],
            "{path:?}"
        );
        let records = h.refusal_records();
        assert_eq!(records.len(), 1, "{path:?}");
        let d = &records[0];
        assert_eq!(d.tool, "elicitation/create", "{path:?}");
        assert_eq!(d.server, "s", "{path:?}");
        assert_eq!(d.decision, attenuo_core::Decision::Deny, "{path:?}");
        assert_eq!(d.originating_subject, "user:a", "{path:?}");
        // The refusal names the record.
        assert_eq!(
            out[0]["error"]["data"]["decision_id"],
            d.id.to_string(),
            "{path:?}"
        );
        // Not taken for a message the upstream sent on its own: only the test's notes are.
        assert!(
            h.authorizer
                .recorded_messages()
                .iter()
                .all(|m| m.message.tool == "notifications/message"),
            "{path:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_allow_elicitation_the_error_is_relayed_as_it_is() {
    for path in PATHS {
        let h = Harness::start(|u| u.with_allow_elicitation(true)).await;
        let (out, id) = answer_on(&h, path, url_elicitation()).await;
        // Of a body that answers no request, only the status is relayed.
        let want = match path {
            Path::DeleteJson | Path::DeleteSse | Path::GetErrorJson => vec![],
            _ => vec![json!({"jsonrpc": "2.0", "id": id, "error": url_elicitation()})],
        };
        assert_eq!(out, want, "{path:?}");
        assert!(h.authorizer.refused_requests().is_empty(), "{path:?}");
        assert!(h.refusal_records().is_empty(), "{path:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_switch_for_sampling_does_not_let_it_through() {
    let h = Harness::start(|u| u.with_allow_sampling(true)).await;
    let (out, id) = answer_on(&h, Path::PostSse, url_elicitation()).await;
    assert!(is_refusal(&out[0], &id), "{out:?}");
}

/// Which error answers count: the code read as a number, or an `elicitations` member in
/// `data`, whatever the code. Others pass as they are.
#[tokio::test(flavor = "multi_thread")]
async fn which_error_answers_are_url_elicitation() {
    let refused = [
        json!({"code": -32042, "message": UPSTREAM_TEXT}),
        json!({"code": -32042.0, "message": UPSTREAM_TEXT, "data": UPSTREAM_TEXT}),
        json!({"code": -32000, "message": UPSTREAM_TEXT,
               "data": {"elicitations": []}}),
        json!({"code": "x", "message": UPSTREAM_TEXT,
               "data": {"elicitations": null, "note": UPSTREAM_TEXT}}),
        // The same members with their names in another case: some clients match member
        // names without regard to case.
        json!({"Code": -32042, "message": UPSTREAM_TEXT,
               "Data": {"Elicitations": [UPSTREAM_TEXT]}}),
        json!({"code": -32000, "message": UPSTREAM_TEXT,
               "Data": {"elicitations": [UPSTREAM_TEXT]}}),
        json!({"code": -32000, "message": UPSTREAM_TEXT,
               "data": {"Elicitations": [UPSTREAM_TEXT]}}),
        json!({"CODE": -32042, "message": UPSTREAM_TEXT}),
        json!({"code": -32000, "message": UPSTREAM_TEXT,
               "data": {"elicitation\u{17f}": [UPSTREAM_TEXT]}}),
    ];
    let relayed = [
        json!({"code": -32043, "message": "m", "data": {"x": 1}}),
        json!({"code": -32000, "message": "m", "data": {"inner": {"elicitations": []}}}),
        json!({"code": -32000, "message": "m", "data": ["elicitations"]}),
        json!({"code": "-32042", "message": "m"}),
    ];
    for media in [Path::PostJson, Path::PostSse] {
        for error in &refused {
            let h = Harness::start(|u| u).await;
            let (out, id) = answer_on(&h, media, error.clone()).await;
            assert!(is_refusal(&out[0], &id), "{media:?} {error}: {out:?}");
        }
        for error in &relayed {
            let h = Harness::start(|u| u).await;
            let (out, id) = answer_on(&h, media, error.clone()).await;
            assert_eq!(
                out,
                vec![json!({"jsonrpc": "2.0", "id": id, "error": error})],
                "{media:?}"
            );
            assert!(h.authorizer.refused_requests().is_empty());
        }
    }
}

/// An upstream's error that says `upstream_sign_in_required`, the proxy's own code for a user
/// who has to sign in, is relayed without that code on every path, and without its `url` unless
/// the upstream may ask for elicitation. The rest of the error stays, and it counts as no
/// refusal. In the answer to a `DELETE` and an error answer to a `GET` it names no request and is
/// dropped.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_that_reads_as_the_proxys_own_sign_in_loses_its_code() {
    const OURS: &str = attenuo_proxy::REASON_UPSTREAM_SIGN_IN_REQUIRED;
    let url = format!("https://{UPSTREAM_HOST}/authorize");
    for path in PATHS {
        for allowed in [false, true] {
            let entry = |on| match on {
                true => |u: UpstreamConfig| u.with_allow_elicitation(true),
                false => |u| u,
            };
            let h = Harness::start(entry(allowed)).await;
            let mut error = json!({"code": -32005, "message": "m",
                "data": {"code": OURS, "reason": OURS, "url": url, "note": 1}});
            let mut want = json!({"code": -32005, "message": "m", "data": {"note": 1}});
            if allowed {
                error["code"] = json!(CODE_URL_ELICITATION_REQUIRED);
                want["code"] = json!(CODE_URL_ELICITATION_REQUIRED);
                want["data"]["url"] = json!(url);
                let listed = url_elicitation()["data"]["elicitations"].clone();
                error["data"]["elicitations"] = listed.clone();
                want["data"]["elicitations"] = listed;
            }
            let (out, id) = answer_on(&h, path, error.clone()).await;
            let want = match id {
                Value::Null => vec![],
                id => vec![json!({"jsonrpc": "2.0", "id": id, "error": want})],
            };
            assert_eq!(out, want, "{path:?} {allowed}");
            assert!(h.authorizer.refused_requests().is_empty(), "{path:?}");
            assert!(h.refusal_records().is_empty(), "{path:?}");
            // A call's answer is recorded as the upstream sent it.
            for recorded in h.authorizer.recorded_results() {
                assert_eq!(recorded.result, error, "{path:?}");
            }
        }
    }
}

/// Which members of an error are taken for the proxy's own code, and what stays as it is.
#[tokio::test(flavor = "multi_thread")]
async fn which_errors_read_as_the_proxys_own_sign_in() {
    const OURS: &str = attenuo_proxy::REASON_UPSTREAM_SIGN_IN_REQUIRED;
    let cleaned = [
        (json!({"code": OURS, "url": "u", "x": 1}), json!({"x": 1})),
        (
            json!({"reason": OURS, "url": "u", "code": 7}),
            json!({"code": 7}),
        ),
        // Some clients match member names without regard to case.
        (json!({"Code": OURS, "URL": "u"}), json!({})),
        (json!({"rea\u{17f}on": OURS, "x": 1}), json!({"x": 1})),
    ];
    let as_it_is = [
        json!({"data": {"code": "other", "reason": "other", "url": "u"}}),
        json!({"data": {"note": OURS, "url": "u"}}),
        json!({"data": {"inner": {"code": OURS}}}),
        json!({"data": OURS}),
        json!({"message": OURS, "code": OURS}),
    ];
    for path in [Path::PostJson, Path::PostSse] {
        for name in ["data", "Data"] {
            for (data, left) in &cleaned {
                let h = Harness::start(|u| u).await;
                let (out, _) = answer_on(&h, path, json!({"code": 1, name: data})).await;
                assert_eq!(out[0]["error"], json!({"code": 1, name: left}), "{data}");
            }
        }
        for error in &as_it_is {
            let h = Harness::start(|u| u).await;
            let (out, _) = answer_on(&h, path, error.clone()).await;
            assert_eq!(&out[0]["error"], error);
        }
    }
}

/// The refusal answers the request: its entry is dropped (a new request with its id is sent
/// at once), and a second answer to it is dropped as an answer to nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_answer_still_answers_its_request() {
    for path in [Path::PostJson, Path::PostSse, Path::Listen] {
        let h = Harness::start(|u| u).await;
        let (out, id) = answer_on(&h, path, url_elicitation()).await;
        assert!(is_refusal(&out[0], &id), "{path:?}");
        // The same id again: sent, not refused as awaited already.
        h.set(Answer::Json, url_elicitation());
        let again = h.post(call(id.as_u64().unwrap())).await;
        assert!(is_refusal(&again[0], &id), "{path:?}: {again:?}");
        assert_eq!(h.script.calls.lock().unwrap().len(), 2, "{path:?}");
        // The call's answer was recorded for the call each time.
        assert_eq!(h.authorizer.recorded_results().len(), 2, "{path:?}");
    }
    // The same for a request that is not a call, which nothing records.
    let h = Harness::start(|u| u).await;
    h.script.error_pings.store(true, Ordering::SeqCst);
    for mode in [Answer::Json, Answer::Sse, Answer::Json] {
        h.set(mode, url_elicitation());
        let out = h.post(ping(5)).await;
        assert!(is_refusal(&out[0], &json!(5)), "{mode:?}: {out:?}");
    }
    assert!(h.authorizer.recorded_results().is_empty());

    // A late second answer to an answered request is dropped on the listen stream.
    let h = Harness::start(|u| u).await;
    h.set(Answer::Accepted, url_elicitation());
    let seen = h.listen(None).await;
    assert!(h.post(call(3)).await.is_empty());
    let out = h.listen_until(&seen, "first").await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(is_refusal(&out[0], &json!(3)), "{out:?}");
    h.script
        .listen_tx
        .send(sse(&[
            json!({"jsonrpc": "2.0", "id": 3, "error": url_elicitation()}),
        ]))
        .unwrap();
    let out = h.listen_until(&seen, "second").await;
    assert_eq!(out.len(), 1, "only the first answer: {out:?}");
    assert_eq!(h.authorizer.dropped_responses().1, 1);
    assert_eq!(h.authorizer.refused_requests().len(), 1);
}

/// The answer of an allowed call is recorded as the call's before it is refused; when that
/// fails, the client gets `label_error`, as for any answer that cannot be recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_with_url_elicitation_is_recorded_first() {
    let h = Harness::start(|u| u).await;
    let (out, _) = answer_on(&h, Path::PostJson, url_elicitation()).await;
    assert!(is_refusal(&out[0], &json!(1)));
    let results = h.authorizer.recorded_results();
    assert_eq!(results.len(), 1);
    assert!(results[0].is_error);
    assert_eq!(results[0].result, url_elicitation());

    let h = Harness::start(|u| u).await;
    h.authorizer.fail_results(true);
    let (out, _) = answer_on(&h, Path::PostSse, url_elicitation()).await;
    assert_eq!(
        out[0]["error"]["data"]["reason"], REASON_LABEL_ERROR,
        "{out:?}"
    );
    assert!(!out[0].to_string().contains(UPSTREAM_HOST));
    assert!(h.authorizer.refused_requests().is_empty());
}

/// Every refusal is counted; the records are bounded by the record window; a refusal whose
/// record fails is still refused.
#[tokio::test(flavor = "multi_thread")]
async fn refusals_are_counted_and_their_records_bounded() {
    let h = Harness::start(|u| u).await;
    h.set(Answer::Sse, url_elicitation());
    let out = h.post(json!([call(1), call(2), call(3)])).await;
    assert_eq!(out.len(), 3, "{out:?}");
    for (m, id) in out.iter().zip([1, 2, 3]) {
        assert!(is_refusal(m, &json!(id)), "{out:?}");
    }
    assert_eq!(h.authorizer.refused_requests().len(), 3);
    assert_eq!(h.refusal_records().len(), 1);

    let h = Harness::start(|u| u).await;
    h.authorizer.fail_rejections(true);
    let (out, id) = answer_on(&h, Path::PostJson, url_elicitation()).await;
    assert!(is_refusal(&out[0], &id), "{out:?}");
    assert!(out[0]["error"]["data"].get("decision_id").is_none());
    assert_eq!(h.authorizer.rejection_attempts(), 1);
}
