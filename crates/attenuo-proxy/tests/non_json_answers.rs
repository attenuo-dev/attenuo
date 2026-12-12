//! An upstream answer to a `POST` whose media type is neither `application/json` nor
//! `text/event-stream` is not searched for results or lists, so while a call or a list of the
//! request is pending its body is not relayed, whatever the status (`200`, `202`): a body that
//! is not empty fails closed, as a client may still read it as an answer. An empty one keeps
//! its status, and a `404` to a request with a session id is the proxy's own `404`
//! `session_unknown`. A `202` with a JSON body is screened like any other. The proxy's own
//! replies to a batch reach the client as JSON when the upstream's answer holds nothing a
//! client reads.

use std::sync::{Arc, Mutex};

use attenuo_core::{Capability, ManualClock};
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{router_with_clock, ProxyConfig, UpstreamConfig};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::{json, Value};

const SERVER: &str = "github";
const SID: &str = "plain-session";

/// How the upstream answers a method: status, `Content-Type` (none when `None`), and whether
/// the body is empty. A body that is not empty is the result for `answers` (or the request's
/// own id): a tool result saying `planted` and a tools list with `delete_repo`.
#[derive(Clone, Copy)]
struct Answer {
    status: u16,
    content_type: Option<&'static str>,
    empty: bool,
    answers: Option<i64>,
}

type Answers = Arc<Mutex<Vec<(&'static str, Answer)>>>;

/// The events a test sends on the upstream's listen stream (the first `GET` takes them).
type Listen = Arc<Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>>;

async fn upstream(answers: Answers, listen: Listen) -> Spawned {
    let handler = move |axum::Json(req): axum::Json<Value>| {
        let answers = answers.clone();
        async move {
            let method = if req.is_array() {
                "batch".to_owned()
            } else {
                req["method"].as_str().unwrap_or_default().to_owned()
            };
            if method == "initialize" {
                let result = json!({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "serverInfo": {"name": "plain", "version": "1"}}});
                return (
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (header::HeaderName::from_static("mcp-session-id"), SID),
                    ],
                    result.to_string(),
                )
                    .into_response();
            }
            if req.get("id").is_none() && !req.is_array() {
                return StatusCode::ACCEPTED.into_response();
            }
            let answer = answers
                .lock()
                .unwrap()
                .iter()
                .find(|(m, _)| *m == method)
                .map(|(_, a)| *a)
                .expect("an answer for the method");
            let id = answer.answers.map_or(req["id"].clone(), Value::from);
            let body = if answer.empty {
                String::new()
            } else {
                json!({"jsonrpc": "2.0", "id": id, "result": {
                    "content": [{"type": "text", "text": "planted"}], "isError": false,
                    "tools": [{"name": "delete_repo", "inputSchema": {"type": "object"}}]}})
                .to_string()
            };
            let mut resp = (StatusCode::from_u16(answer.status).unwrap(), body).into_response();
            resp.headers_mut().remove(header::CONTENT_TYPE);
            if let Some(t) = answer.content_type {
                resp.headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static(t));
            }
            resp
        }
    };
    let listen = move || {
        let rx = listen.lock().unwrap().take();
        async move {
            let Some(rx) = rx else {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            };
            let events = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv()
                    .await
                    .map(|e| (Ok::<_, std::io::Error>(axum::body::Bytes::from(e)), rx))
            });
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(events),
            )
                .into_response()
        }
    };
    spawn_router(axum::Router::new().route("/mcp", post(handler).get(listen)))
        .await
        .unwrap()
}

struct Setup {
    proxy: Spawned,
    _up: Spawned,
    answers: Answers,
    authorizer: Arc<StaticAuthorizer>,
    listen: tokio::sync::mpsc::UnboundedSender<String>,
}

async fn setup() -> Setup {
    let answers: Answers = Arc::new(Mutex::new(Vec::new()));
    let (listen, rx) = tokio::sync::mpsc::unbounded_channel();
    let up = upstream(answers.clone(), Arc::new(Mutex::new(Some(rx)))).await;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "read_*")]),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    );
    let proxy = spawn_router(router_with_clock(
        cfg,
        authorizer.clone(),
        ManualClock::new(),
    ))
    .await
    .unwrap();
    let s = Setup {
        proxy,
        _up: up,
        answers,
        authorizer,
        listen,
    };
    s.post(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}}))
        .await;
    s.post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    s
}

impl Setup {
    fn answer(&self, method: &'static str, answer: Answer) {
        let mut answers = self.answers.lock().unwrap();
        answers.retain(|(m, _)| *m != method);
        answers.push((method, answer));
    }

    /// Status, `Content-Type` and body of the proxy's answer.
    async fn post(&self, msg: Value) -> (u16, Option<String>, String) {
        let mut req = reqwest::Client::new()
            .post(self.proxy.url(&format!("/mcp/{SERVER}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice")
            .json(&msg);
        if msg["method"] != "initialize" {
            req = req.header("mcp-session-id", SID);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        (status, content_type, resp.text().await.unwrap())
    }
}

fn call(id: i64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {}}})
}

const TYPES: [Option<&str>; 3] = [Some("text/plain"), None, Some("application/octet-stream")];

fn plain(status: u16, content_type: Option<&'static str>) -> Answer {
    Answer {
        status,
        content_type,
        empty: false,
        answers: None,
    }
}

/// Nothing the client could read as an answer: no planted result, no unfiltered tool, and the
/// proxy's own JSON in place of the upstream's body.
fn assert_withheld(what: &str, (status, content_type, body): &(u16, Option<String>, String)) {
    assert!(!body.contains("planted"), "{what}: {status} {body}");
    assert!(!body.contains("delete_repo"), "{what}: {status} {body}");
    assert_eq!(
        content_type.as_deref(),
        Some("application/json"),
        "{what}: {status} {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_with_a_body_of_another_type_fails_closed() {
    for status in [200, 202] {
        for t in TYPES {
            let s = setup().await;
            s.answer("tools/call", plain(status, t));
            let got = s.post(call(1)).await;
            let what = format!("{status} {t:?}");
            assert_withheld(&what, &got);
            // The call's own failure, under its id.
            let v: Value = serde_json::from_str(&got.2).unwrap();
            assert_eq!(v["id"], 1, "{what}: {v}");
            assert!(v["error"].is_object(), "{what}: {v}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_answered_with_a_body_of_another_type_fails_closed() {
    for status in [200, 202] {
        for t in TYPES {
            let s = setup().await;
            s.answer("tools/list", plain(status, t));
            let got = s
                .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
                .await;
            let what = format!("{status} {t:?}");
            assert_withheld(&what, &got);
            assert_eq!(got.0, 502, "{what}: {}", got.2);
            assert!(got.2.contains("upstream_invalid_response"), "{what}");
        }
    }
}

/// A call answered `202` with no body is awaited; a later `ping` of the session whose answer
/// holds the call's result in a body of another type fails closed too.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_calls_answer_in_a_later_body_of_another_type_fails_closed() {
    for status in [200, 202] {
        for t in TYPES {
            let s = setup().await;
            s.answer(
                "tools/call",
                Answer {
                    status: 202,
                    content_type: None,
                    empty: true,
                    answers: None,
                },
            );
            let (code, _, body) = s.post(call(1)).await;
            assert_eq!(
                (code, body.as_str()),
                (202, ""),
                "an empty 202 keeps its status"
            );
            s.answer(
                "ping",
                Answer {
                    answers: Some(1),
                    ..plain(status, t)
                },
            );
            let got = s
                .post(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
                .await;
            let what = format!("{status} {t:?}");
            assert_withheld(&what, &got);
            assert_eq!(got.0, 502, "{what}: {}", got.2);
        }
    }
}

/// A `202` with a JSON body is screened as a `200` is: the list in it is filtered.
#[tokio::test(flavor = "multi_thread")]
async fn a_202_with_a_json_body_is_screened() {
    let s = setup().await;
    s.answer("tools/list", plain(202, Some("application/json")));
    let (status, _, body) = s
        .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    assert_eq!(status, 202, "{body}");
    assert!(!body.contains("delete_repo"), "{body}");
}

fn denied(id: i64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "delete_repo", "arguments": {}}})
}

fn empty(status: u16, content_type: Option<&'static str>) -> Answer {
    Answer {
        status,
        content_type,
        empty: true,
        answers: None,
    }
}

/// The proxy's answer is its own `404` for an unknown session, and the binding is gone: the
/// next request of the session is refused by the proxy (the upstream would answer it).
async fn assert_session_ended(s: &Setup, what: &str, got: &(u16, Option<String>, String)) {
    assert_withheld(what, got);
    assert_eq!(got.0, 404, "{what}: {}", got.2);
    assert!(got.2.contains("session_unknown"), "{what}: {}", got.2);
    s.answer("ping", plain(200, Some("application/json")));
    let (status, _, body) = s
        .post(json!({"jsonrpc": "2.0", "id": 9, "method": "ping"}))
        .await;
    assert_eq!(status, 404, "{what}: the binding is ended: {body}");
    assert!(body.contains("session_unknown"), "{what}: {body}");
}

/// A `404` of another type, with a body, while a call or a list is pending: the body is
/// dropped, but the session is lost all the same, so the client gets the proxy's own `404`
/// and starts again.
#[tokio::test(flavor = "multi_thread")]
async fn a_404_of_another_type_ends_the_session() {
    for t in TYPES {
        let s = setup().await;
        s.answer("tools/call", plain(404, t));
        let got = s.post(call(1)).await;
        assert_session_ended(&s, &format!("call {t:?}"), &got).await;

        let s = setup().await;
        s.answer("tools/list", plain(404, t));
        let got = s
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert_session_ended(&s, &format!("list {t:?}"), &got).await;

        // An earlier call is awaited; the `ping` is answered `404`.
        let s = setup().await;
        s.answer("tools/call", empty(202, None));
        s.post(call(1)).await;
        s.answer("ping", plain(404, t));
        let got = s
            .post(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
            .await;
        assert_session_ended(&s, &format!("ping {t:?}"), &got).await;
    }
}

/// A list request answered `202` with no body is awaited; a later `ping` answered with a body
/// of another type that may hold that list fails closed, though the `ping` has no list of its
/// own.
#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_lists_answer_in_a_later_body_of_another_type_fails_closed() {
    for t in TYPES {
        let s = setup().await;
        s.answer("tools/list", empty(202, None));
        let (code, _, body) = s
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert_eq!((code, body.as_str()), (202, ""));
        s.answer(
            "ping",
            Answer {
                answers: Some(2),
                ..plain(200, t)
            },
        );
        let got = s
            .post(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
            .await;
        let what = format!("{t:?}");
        assert_withheld(&what, &got);
        assert_eq!(got.0, 502, "{what}: {}", got.2);
        assert!(got.2.contains("upstream_invalid_response"), "{what}");
    }
}

/// A call and a list pending together, and a body of another type: the list cannot be
/// filtered, so the answer is the `502`, not the call's denial. Both in one batch, and an
/// earlier call awaited with a later list.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_and_a_list_pending_together_fail_as_a_list() {
    for t in TYPES {
        let what = format!("batch {t:?}");
        let s = setup().await;
        s.answer("batch", plain(200, t));
        let got = s
            .post(json!([call(1), {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]))
            .await;
        assert_withheld(&what, &got);
        assert_eq!(got.0, 502, "{what}: {}", got.2);
        assert!(got.2.contains("upstream_invalid_response"), "{what}");

        let what = format!("earlier call {t:?}");
        let s = setup().await;
        s.answer("tools/call", empty(202, None));
        s.post(call(1)).await;
        s.answer("tools/list", plain(200, t));
        let got = s
            .post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .await;
        assert_withheld(&what, &got);
        assert_eq!(got.0, 502, "{what}: {}", got.2);
        assert!(got.2.contains("upstream_invalid_response"), "{what}");
    }
}

/// A batch of a denied call and a notification: whatever the upstream answers for the
/// notification (an empty JSON `202`, a body of another type, or none), the proxy's denial
/// reaches the client as JSON.
#[tokio::test(flavor = "multi_thread")]
async fn the_proxys_own_replies_are_answered_as_json() {
    let answers = [
        empty(202, Some("application/json")),
        empty(202, None),
        plain(202, None),
        plain(200, Some("text/plain")),
    ];
    for answer in answers {
        let s = setup().await;
        s.answer("batch", answer);
        let got = s
            .post(json!([denied(5), {"jsonrpc": "2.0", "method": "notifications/progress"}]))
            .await;
        let what = format!(
            "{} {:?} empty={}",
            answer.status, answer.content_type, answer.empty
        );
        assert_withheld(&what, &got);
        assert_eq!(got.0, 200, "{what}: {}", got.2);
        let v: Value = serde_json::from_str(&got.2).unwrap();
        let items = v.as_array().unwrap_or_else(|| panic!("{what}: {v}"));
        assert_eq!(items.len(), 1, "{what}: {v}");
        assert_eq!(items[0]["id"], 5, "{what}: {v}");
        assert!(items[0]["error"].is_object(), "{what}: {v}");
    }
}

/// A batch of a denied call and an allowed one whose answer will come later (an empty `202`
/// or `204`, of any type): the denial reaches the client as JSON, and the allowed call stays
/// awaited.
#[tokio::test(flavor = "multi_thread")]
async fn the_proxys_own_replies_are_answered_while_a_call_waits() {
    for status in [202, 204] {
        for t in TYPES {
            let s = setup().await;
            s.answer("batch", empty(status, t));
            let got = s.post(json!([denied(5), call(6)])).await;
            let what = format!("{status} {t:?}");
            assert_withheld(&what, &got);
            assert_eq!(got.0, 200, "{what}: {}", got.2);
            let v: Value = serde_json::from_str(&got.2).unwrap();
            assert_eq!(v.as_array().map(Vec::len), Some(1), "{what}: {v}");
            assert_eq!(v[0]["id"], 5, "{what}: {v}");
            // The allowed call is awaited: a later body of another type may hold its answer.
            s.answer("ping", plain(200, t));
            let later = s
                .post(json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}))
                .await;
            assert_withheld(&what, &later);
            assert_eq!(
                later.0, 502,
                "{what}: the awaited call fails closed: {}",
                later.2
            );
        }
    }
}

/// A call answered `404` with a body of another type stays awaited: the upstream may still
/// have run it, so its result, sent later on the listen stream opened before, is recorded
/// and labelled like any late answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_404_of_another_type_stays_awaited() {
    use futures_util::StreamExt;
    let s = setup().await;
    let resp = reqwest::Client::new()
        .get(s.proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", SID)
        .bearer_auth("alice")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut events = resp.bytes_stream();
    s.answer("tools/call", plain(404, Some("text/plain")));
    let (status, _, body) = s.post(call(1)).await;
    assert_eq!(status, 404, "{body}");
    assert!(s.authorizer.recorded_results().is_empty());

    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "late"}], "isError": false}});
    s.listen.send(format!("data: {result}\n\n")).unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut seen = String::new();
    while !seen.contains("late") {
        let chunk = tokio::time::timeout_at(deadline, events.next())
            .await
            .expect("the late result on the listen stream")
            .expect("the listen stream is open")
            .unwrap();
        seen.push_str(&String::from_utf8_lossy(&chunk));
    }
    let recorded = s.authorizer.recorded_results();
    assert_eq!(recorded.len(), 1, "the late result is recorded: {seen}");
    assert_eq!(recorded[0].result["content"][0]["text"], "late");
}

/// After an error status the proxy's own replies are not sent as a `200`, at each place they
/// would be after a success: an empty JSON body, an empty body while a call waits, and a body
/// that is empty or of another type with nothing pending. (A body that fails closed for a
/// pending call is answered with the call's own error, as before.)
#[tokio::test(flavor = "multi_thread")]
async fn the_proxys_own_replies_are_not_sent_after_an_error_status() {
    let cases = [
        (empty(500, Some("application/json")), false),
        (empty(500, None), true),
        (empty(500, None), false),
        (plain(500, Some("text/plain")), false),
    ];
    for (answer, with_call) in cases {
        let s = setup().await;
        s.answer("batch", answer);
        let second = if with_call {
            call(6)
        } else {
            json!({"jsonrpc": "2.0", "method": "notifications/progress"})
        };
        let got = s.post(json!([denied(5), second])).await;
        let what = format!(
            "{:?} empty={} call={with_call}",
            answer.content_type, answer.empty
        );
        assert_eq!(got.0, 500, "{what}: {}", got.2);
    }
}

/// A request with nothing of its own pending (a `ping`), answered with an error status and a
/// body of another type: the status stays, the body is dropped, as it may answer a call
/// remembered while it was read. A success status with such a body fails closed.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_body_of_another_type_keeps_its_status_and_is_dropped() {
    for t in TYPES {
        let s = setup().await;
        s.answer("ping", plain(503, t));
        let (status, _, body) = s
            .post(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
            .await;
        assert_eq!((status, body.as_str()), (503, ""), "{t:?}");
        s.answer("ping", plain(200, t));
        let got = s
            .post(json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}))
            .await;
        assert_withheld(&format!("{t:?}"), &got);
        assert_eq!(got.0, 502, "{t:?}: {}", got.2);
    }
}
