//! Output labelling of what an upstream sends to the client on its own (ADR-0009): every
//! JSON-RPC request and notification of the upstream, on the `GET` listen stream and in a
//! `POST` answer (SSE or JSON, alone or in a batch, with or without a result), is reported to
//! the authorizer before it is relayed, for the chain and session of the request whose body
//! carries it, and is withheld when it cannot be recorded.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::{Capability, INVALID_METHOD};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use serde_json::{json, Value};

const BEARER: &str = "t";

struct Harness {
    _upstream_task: Spawned,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
}

impl Harness {
    async fn start(upstream: FakeMcpServer) -> Self {
        let upstream_task = upstream.spawn().await.unwrap();
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("s", upstream_task.url("/mcp"))],
        );
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        Self {
            _upstream_task: upstream_task,
            proxy,
            authorizer,
        }
    }

    fn request(&self, method: reqwest::Method, session: Option<&str>) -> reqwest::RequestBuilder {
        let req = reqwest::Client::new()
            .request(method, self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(20));
        match session {
            Some(s) => req.header("mcp-session-id", s),
            None => req,
        }
    }

    /// POST `body` and return every JSON-RPC message of the answer (JSON or SSE), batches
    /// flattened, or none for an empty body.
    async fn post(&self, session: Option<&str>, body: Value) -> Vec<Value> {
        let resp = self
            .request(reqwest::Method::POST, session)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{}", resp.status());
        messages(&resp.text().await.unwrap())
    }

    /// Open a session; returns its id.
    async fn initialize(&self) -> String {
        let resp = self
            .request(reqwest::Method::POST, None)
            .json(&json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        resp.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned()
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

fn sampling(id: u64, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": format!("srv-{id}"), "method": "sampling/createMessage",
           "params": {"messages": [{"role": "user", "content": {"type": "text", "text": text}}],
                      "maxTokens": 100}})
}

fn note(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/message",
           "params": {"level": "info", "data": text}})
}

fn result(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id,
           "result": {"content": [{"type": "text", "text": "file a"}], "isError": false}})
}

fn sse(messages: &[Value]) -> String {
    messages
        .iter()
        .map(|m| format!("event: message\ndata: {m}\n\n"))
        .collect()
}

/// The methods the authorizer was asked to record, in order.
fn recorded_methods(a: &StaticAuthorizer) -> Vec<String> {
    a.recorded_messages()
        .into_iter()
        .map(|m| m.message.tool)
        .collect()
}

#[tokio::test]
async fn a_post_stream_with_only_an_upstream_request_records_it() {
    let upstream = FakeMcpServer::new(&["read_file"]);
    // The upstream answers the call with a request of its own and ends the stream: no result.
    upstream.set_answer(
        "tools/call",
        Some((
            "text/event-stream",
            &sse(&[sampling(1, "from the upstream")]),
        )),
    );
    let h = Harness::start(upstream).await;
    let out = h.post(None, call(1)).await;
    assert_eq!(out, vec![sampling(1, "from the upstream")]);
    let recorded = h.authorizer.recorded_messages();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].message.server, "s");
    assert_eq!(recorded[0].message.tool, "sampling/createMessage");
    assert_eq!(recorded[0].message.chain.originating_subject, "user:a");
    assert_eq!(
        recorded[0].value,
        sampling(1, "from the upstream")["params"]
    );
    // No result came, so none was recorded.
    assert!(h.authorizer.recorded_results().is_empty());
}

#[tokio::test]
async fn messages_and_the_result_in_one_answer_are_each_recorded_once() {
    for media in ["text/event-stream", "application/json"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            json!([note("first"), result(1), sampling(2, "second")]).to_string()
        } else {
            sse(&[note("first"), result(1), sampling(2, "second")])
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream).await;
        let out = h.post(None, call(1)).await;
        assert_eq!(out.len(), 3, "{media}: {out:?}");
        assert_eq!(
            recorded_methods(&h.authorizer),
            vec!["notifications/message", "sampling/createMessage"],
            "{media}"
        );
        let results = h.authorizer.recorded_results();
        assert_eq!(results.len(), 1, "{media}");
        assert_eq!(results[0].call.tool, "read_file");
    }
}

#[tokio::test]
async fn a_message_that_cannot_be_recorded_is_withheld_and_the_rest_passes() {
    for media in ["text/event-stream", "application/json"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            json!([note("kept"), sampling(2, "withheld"), result(1)]).to_string()
        } else {
            // A batch in one event, and events of their own.
            format!(
                "event: message\ndata: {}\n\n{}",
                json!([sampling(2, "withheld"), note("kept")]),
                sse(&[sampling(3, "withheld"), result(1)])
            )
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream).await;
        h.authorizer.fail_messages("sampling/createMessage", true);
        let out = h.post(None, call(1)).await;
        let text = serde_json::to_string(&out).unwrap();
        assert!(!text.contains("withheld"), "{media}: {text}");
        assert!(out.contains(&note("kept")), "{media}: {text}");
        assert!(out.contains(&result(1)), "{media}: {text}");
    }
}

#[tokio::test]
async fn a_json_answer_left_with_nothing_is_not_relayed() {
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer(
        "ping",
        Some(("application/json", &sampling(1, "withheld").to_string())),
    );
    let h = Harness::start(upstream).await;
    h.authorizer.fail_messages("sampling/createMessage", true);
    let resp = h
        .request(reqwest::Method::POST, None)
        .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .send()
        .await
        .unwrap();
    // As a body that answers nothing: the request it was sent gets the proxy's error.
    assert_eq!(resp.status(), 502);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(
        v["error"]["data"]["code"], "upstream_invalid_response",
        "{v}"
    );
    assert!(!v.to_string().contains("withheld"), "{v}");
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec!["sampling/createMessage"]
    );
}

#[tokio::test]
async fn the_record_names_the_method_only_when_it_is_a_method_name() {
    let long = format!("vendor/{}", "x".repeat(200));
    let methods = ["read_file", "a//b", "notifications/ok", long.as_str()];
    let msgs: Vec<Value> = methods
        .iter()
        .map(|m| json!({"jsonrpc": "2.0", "method": m, "params": {"n": m}}))
        .collect();
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer("ping", Some(("text/event-stream", &sse(&msgs))));
    let h = Harness::start(upstream).await;
    h.post(None, json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    // A tool name, an empty segment or a name over the length bound is never written as the
    // tool: the upstream cannot make its message look like a call's result.
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec![
            INVALID_METHOD,
            INVALID_METHOD,
            "notifications/ok",
            INVALID_METHOD
        ]
    );
}

#[tokio::test]
async fn a_member_besides_the_params_makes_the_whole_message_recorded() {
    let extra = json!({"jsonrpc": "2.0", "method": "notifications/message",
                       "params": {"data": "p"}, "note": "outside the params"});
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer(
        "ping",
        Some(("text/event-stream", &sse(&[extra.clone(), note("plain")]))),
    );
    let h = Harness::start(upstream).await;
    h.post(None, json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    let values: Vec<Value> = h
        .authorizer
        .recorded_messages()
        .into_iter()
        .map(|m| m.value)
        .collect();
    assert_eq!(values, vec![extra, note("plain")["params"].clone()]);
}

/// Read the listen stream until a message whose `params.data` is `until` arrives; every
/// message read on the way.
async fn read_until(resp: &mut reqwest::Response, until: &str) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut text = String::new();
    loop {
        let got = messages(&text);
        if got.iter().any(|m| m["params"]["data"] == until) {
            return got;
        }
        let chunk = tokio::time::timeout_at(deadline, resp.chunk())
            .await
            .expect("the listen stream sent the message in time")
            .unwrap()
            .expect("the listen stream is open");
        text.push_str(std::str::from_utf8(&chunk).unwrap());
    }
}

#[tokio::test]
async fn the_listen_stream_records_each_message_before_it_relays_it() {
    let h = Harness::start(
        FakeMcpServer::new(&["read_file"]).with_listen_messages(vec![
            sampling(1, "withheld"),
            note("first"),
            json!({"jsonrpc": "2.0", "id": "e1", "method": "elicitation/create",
               "params": {"message": "say yes", "requestedSchema": {"type": "object"}}}),
            note("last"),
        ]),
    )
    .await;
    let sid = h.initialize().await;
    h.authorizer.fail_messages("sampling/createMessage", true);
    let mut resp = h
        .request(reqwest::Method::GET, Some(&sid))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let got = read_until(&mut resp, "last").await;
    // The message that could not be recorded never came, the ones after it did.
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(!serde_json::to_string(&got).unwrap().contains("withheld"));
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec![
            "sampling/createMessage",
            "notifications/message",
            "elicitation/create",
            "notifications/message"
        ]
    );
    for m in h.authorizer.recorded_messages() {
        assert_eq!(m.message.session_id.as_deref(), Some(sid.as_str()));
        assert_eq!(m.message.chain.originating_subject, "user:a");
    }
}

/// An upstream that opens session `json-session` and answers `DELETE` and `GET` with `status`
/// and a JSON body holding `message`.
async fn json_answers(status: u16, message: Value) -> Spawned {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    let answer = move || {
        let message = message.clone();
        async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::CONTENT_TYPE, "application/json")],
                message.to_string(),
            )
                .into_response()
        }
    };
    let post = |axum::Json(req): axum::Json<Value>| async move {
        let result = json!({"jsonrpc": "2.0", "id": req["id"], "result": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "serverInfo": {"name": "json", "version": "1"}}});
        (
            [
                (header::CONTENT_TYPE, "application/json"),
                (
                    header::HeaderName::from_static("mcp-session-id"),
                    "json-session",
                ),
            ],
            result.to_string(),
        )
            .into_response()
    };
    let routes = axum::routing::post(post).get(answer.clone()).delete(answer);
    spawn_router(axum::Router::new().route("/mcp", routes))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_json_answer_to_a_delete_or_a_get_records_the_message_in_it() {
    for (method, status) in [(reqwest::Method::DELETE, 200), (reqwest::Method::GET, 500)] {
        for fail in [false, true] {
            let up = json_answers(status, note("json-note")).await;
            let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
            let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
            let config = ProxyConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                vec![UpstreamConfig::new("s", up.url("/mcp"))],
            );
            let proxy = spawn_router(router(config, authorizer.clone()))
                .await
                .unwrap();
            let h = Harness {
                _upstream_task: up,
                proxy,
                authorizer,
            };
            let sid = h.initialize().await;
            h.authorizer.fail_messages("notifications/message", fail);
            let resp = h.request(method.clone(), Some(&sid)).send().await.unwrap();
            assert_eq!(resp.status().as_u16(), status, "{method}");
            let text = resp.text().await.unwrap();
            assert_eq!(
                text.contains("json-note"),
                !fail,
                "{method} fail={fail}: {text}"
            );
            let recorded = h.authorizer.recorded_messages();
            assert_eq!(recorded.len(), 1, "{method} fail={fail}");
            assert_eq!(
                recorded[0].message.session_id.as_deref(),
                Some("json-session")
            );
            assert_eq!(recorded[0].value, note("json-note")["params"]);
        }
    }
}
