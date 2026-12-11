//! An upstream answer to a `POST` whose media type is neither `application/json` nor
//! `text/event-stream` is not searched for results or lists, so while a call or a list of the
//! request is pending its body is not relayed, whatever the status (`200`, `202`): a body that
//! is not empty fails closed, as a client may still read it as an answer. An empty one keeps
//! its status. A `202` with a JSON body is screened like any other.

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

async fn upstream(answers: Answers) -> Spawned {
    let handler = move |axum::Json(req): axum::Json<Value>| {
        let answers = answers.clone();
        async move {
            let method = req["method"].as_str().unwrap_or_default().to_owned();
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
            if req.get("id").is_none() {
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
    spawn_router(axum::Router::new().route("/mcp", post(handler)))
        .await
        .unwrap()
}

struct Setup {
    proxy: Spawned,
    _up: Spawned,
    answers: Answers,
}

async fn setup() -> Setup {
    let answers: Answers = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(answers.clone()).await;
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "alice",
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "read_*")]),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    );
    let proxy = spawn_router(router_with_clock(cfg, authorizer, ManualClock::new()))
        .await
        .unwrap();
    let s = Setup {
        proxy,
        _up: up,
        answers,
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
