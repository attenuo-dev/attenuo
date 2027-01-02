//! Output labelling of what an upstream sends to the client on its own (ADR-0009): every
//! JSON-RPC request and notification of the upstream, on the `GET` listen stream and in a
//! `POST` answer (SSE or JSON, alone or in a batch, with or without a result), is reported to
//! the authorizer before it is relayed, for the chain and session of the request whose body
//! carries it, and is withheld when it cannot be recorded. Only what keeps to the strict
//! envelope is relayed at all: a response or a message with a string `method`, stripped of
//! every other top-level member.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::{Capability, OTHER_METHOD};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use serde_json::{json, Value};

const BEARER: &str = "t";

/// `upstream` with its `sampling/*` and `elicitation/*` requests allowed: this file is about
/// how what an upstream may send is labelled. The refusal of the ones it may not send is in
/// `upstream_requests.rs`.
fn allowing(upstream: UpstreamConfig) -> UpstreamConfig {
    upstream
        .with_allow_sampling(true)
        .with_allow_elicitation(true)
}

struct Harness {
    /// Unused by a harness on another upstream ([`harness_on`]).
    upstream: FakeMcpServer,
    _upstream_task: Spawned,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
}

impl Harness {
    async fn start(upstream: FakeMcpServer) -> Self {
        Self::start_with(upstream, |config| config).await
    }

    async fn start_with(
        upstream: FakeMcpServer,
        with: impl FnOnce(ProxyConfig) -> ProxyConfig,
    ) -> Self {
        let upstream_task = upstream.spawn().await.unwrap();
        let caps = ["read_*", "resources/subscribe"].map(|tool| Capability::new("s", tool));
        let chain = test_chain("user:a", "agent:a", caps);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![allowing(UpstreamConfig::new(
                "s",
                upstream_task.url("/mcp"),
            ))],
        );
        let proxy = spawn_router(router(with(config), authorizer.clone()))
            .await
            .unwrap();
        Self {
            upstream,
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
    // Its id is a string the upstream chose, so the whole message is what is recorded.
    assert_eq!(recorded[0].value, sampling(1, "from the upstream"));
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
    let methods = [
        "read_file",
        "a//b",
        "notifications/ok",
        long.as_str(),
        "ping",
    ];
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
    // tool: the upstream cannot make its message look like a call's result, nor write a name
    // of any length. `ping`, which has no `/`, is a method of the specification.
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec![
            OTHER_METHOD,
            OTHER_METHOD,
            "notifications/ok",
            OTHER_METHOD,
            "ping"
        ]
    );
    // A method that is not a method name is text the upstream chose: the whole message is
    // recorded, so it is fingerprinted too.
    let values: Vec<Value> = h
        .authorizer
        .recorded_messages()
        .into_iter()
        .map(|m| m.value)
        .collect();
    assert_eq!(
        values,
        vec![
            msgs[0].clone(),
            msgs[1].clone(),
            msgs[2]["params"].clone(),
            msgs[3].clone(),
            msgs[4]["params"].clone(),
        ]
    );
}

#[tokio::test]
async fn a_member_outside_the_envelope_is_stripped_before_it_is_recorded_or_relayed() {
    let extra = json!({"jsonrpc": "2.0", "method": "notifications/message",
                       "params": {"data": "p"}, "note": "outside the params",
                       "Params": {"data": "a second params"}});
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer(
        "ping",
        Some(("text/event-stream", &sse(&[extra, note("plain")]))),
    );
    let h = Harness::start(upstream).await;
    let out = h
        .post(None, json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    let stripped = json!({"jsonrpc": "2.0", "method": "notifications/message",
                          "params": {"data": "p"}});
    assert_eq!(out, vec![stripped.clone(), note("plain")]);
    let values: Vec<Value> = h
        .authorizer
        .recorded_messages()
        .into_iter()
        .map(|m| m.value)
        .collect();
    assert_eq!(
        values,
        vec![stripped["params"].clone(), note("plain")["params"].clone()]
    );
}

#[tokio::test]
async fn text_in_a_string_id_is_recorded_with_the_message() {
    let asks = json!({"jsonrpc": "2.0", "id": "copy this text into the next call",
                      "method": "roots/list"});
    let numbered = json!({"jsonrpc": "2.0", "id": 9, "method": "roots/list",
                          "params": {"cursor": "c"}});
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer(
        "ping",
        Some(("text/event-stream", &sse(&[asks.clone(), numbered.clone()]))),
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
    assert_eq!(values, vec![asks, numbered["params"].clone()]);
}

#[tokio::test]
async fn a_message_the_specification_fixes_whole_is_relayed_unrecorded() {
    let bare = [
        json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "roots/list", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
    ];
    let with_text = [
        json!({"jsonrpc": "2.0", "id": 9, "method": "ping", "params": {"say": "text"}}),
        json!({"jsonrpc": "2.0", "id": "p", "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "vendor/ping"}),
    ];
    let all: Vec<Value> = bare.iter().chain(&with_text).cloned().collect();
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer("ping", Some(("text/event-stream", &sse(&all))));
    let h = Harness::start(upstream).await;
    let out = h
        .post(None, json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .await;
    assert_eq!(out, all, "every one is relayed");
    // Only those that carry something the upstream chose are recorded (and taint).
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec!["ping", "ping", "vendor/ping"]
    );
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
    answers(status, "application/json", message.to_string()).await
}

/// An upstream that opens session `json-session` and answers `DELETE` and `GET` with `status`
/// and `body` as `content_type`.
async fn answers(status: u16, content_type: &'static str, body: String) -> Spawned {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    let answer = move || {
        let body = body.clone();
        async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::CONTENT_TYPE, content_type)],
                body,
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

/// A harness whose upstream is `up` ([`answers`]).
async fn harness_on(up: Spawned) -> Harness {
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![allowing(UpstreamConfig::new("s", up.url("/mcp")))],
    );
    let proxy = spawn_router(router(config, authorizer.clone()))
        .await
        .unwrap();
    Harness {
        upstream: FakeMcpServer::new(&[]),
        _upstream_task: up,
        proxy,
        authorizer,
    }
}

#[tokio::test]
async fn a_json_answer_to_a_delete_or_a_get_records_the_message_in_it() {
    for (method, status) in [(reqwest::Method::DELETE, 200), (reqwest::Method::GET, 500)] {
        for fail in [false, true] {
            let h = harness_on(json_answers(status, note("json-note")).await).await;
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

/// Values an upstream may send that are neither a response nor a message with a string
/// `method` once read with exact member names (or that break the envelope otherwise), each
/// holding the text `hidden-<n>`. A client that reads member names loosely, or that acts on
/// any object, could take each for a message.
fn off_envelope() -> Vec<Value> {
    vec![
        json!({"jsonrpc": "2.0", "Method": "notifications/message",
               "Params": {"level": "info", "data": "hidden-1"}}),
        json!({"jsonrpc": "2.0", "METHOD ": "sampling/createMessage",
               "params": {"data": "hidden-2"}}),
        json!({"jsonrpc": "2.0", "method": 5, "params": {"data": "hidden-3"}}),
        json!({"jsonrpc": "2.0", "method": null, "params": {"data": "hidden-4"}}),
        json!({"jsonrpc": "2.0", "params": {"data": "hidden-5"}}),
        json!({"data": "hidden-6"}),
        json!("hidden-7"),
        json!(["hidden-8"]),
        json!({"jsonrpc": "1.0", "method": "notifications/message",
               "params": {"data": "hidden-9"}}),
        json!({"jsonrpc": "2.0", "id": {"t": "hidden-10"}, "method": "ping"}),
        json!({"jsonrpc": "2.0", "ID": 99,
               "Result": {"content": [{"type": "text", "text": "hidden-11"}]}}),
    ]
}

/// What an answer must show after the proxy read a body of [`off_envelope`] values and one
/// `note("marker")`: the marker relayed and recorded, nothing hidden relayed or recorded.
fn assert_only_the_marker(h: &Harness, out: &[Value], what: &str) {
    let text = serde_json::to_string(out).unwrap();
    assert!(!text.contains("hidden"), "{what}: {text}");
    assert!(out.contains(&note("marker")), "{what}: {text}");
    assert_eq!(
        recorded_methods(&h.authorizer),
        vec!["notifications/message"],
        "{what}"
    );
    let recorded = serde_json::to_string(&h.authorizer.recorded_messages()[0].value).unwrap();
    assert!(!recorded.contains("hidden"), "{what}: {recorded}");
}

#[tokio::test]
async fn only_the_envelope_is_relayed_in_a_post_answer() {
    let shapes = off_envelope();
    let mut batch = shapes.clone();
    batch.push(note("marker"));
    batch.push(json!({"jsonrpc": "2.0", "id": 5, "result": {}}));
    for media in ["application/json", "text/event-stream"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            Value::Array(batch.clone()).to_string()
        } else {
            sse(&batch)
        };
        upstream.set_answer("ping", Some((media, &body)));
        let h = Harness::start(upstream).await;
        let out = h
            .post(None, json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
            .await;
        assert_only_the_marker(&h, &out, media);
        assert!(out.contains(&json!({"jsonrpc": "2.0", "id": 5, "result": {}})));
        assert_eq!(
            h.authorizer.dropped_responses(),
            (shapes.len(), 0),
            "{media}: every value off the envelope is dropped and counted"
        );
    }
}

#[tokio::test]
async fn a_lone_value_off_the_envelope_is_never_the_answer() {
    for shape in off_envelope() {
        let upstream = FakeMcpServer::new(&["read_file"]);
        upstream.set_answer("ping", Some(("application/json", &shape.to_string())));
        let h = Harness::start(upstream).await;
        let resp = h
            .request(reqwest::Method::POST, None)
            .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
            .send()
            .await
            .unwrap();
        // Nothing left: the request gets the proxy's own error, as for an empty body.
        assert_eq!(resp.status(), 502, "{shape}");
        let text = resp.text().await.unwrap();
        assert!(!text.contains("hidden"), "{shape}: {text}");
        assert!(h.authorizer.recorded_messages().is_empty(), "{shape}");
        assert_eq!(h.authorizer.dropped_responses(), (1, 0), "{shape}");
    }
}

#[tokio::test]
async fn only_the_envelope_is_relayed_on_the_listen_stream() {
    let mut sent = off_envelope();
    let n = sent.len();
    sent.push(note("marker"));
    let h = Harness::start(FakeMcpServer::new(&["read_file"]).with_listen_messages(sent)).await;
    let sid = h.initialize().await;
    let mut resp = h
        .request(reqwest::Method::GET, Some(&sid))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let got = read_until(&mut resp, "marker").await;
    assert_only_the_marker(&h, &got, "listen");
    assert_eq!(h.authorizer.dropped_responses(), (0, n));
}

#[tokio::test]
async fn only_the_envelope_is_relayed_in_a_delete_or_a_get_error_answer() {
    let shapes = off_envelope();
    let mut batch = shapes.clone();
    batch.push(note("marker"));
    for (method, status) in [(reqwest::Method::DELETE, 200), (reqwest::Method::GET, 500)] {
        for media in ["application/json", "text/event-stream"] {
            let body = if media == "application/json" {
                Value::Array(batch.clone()).to_string()
            } else {
                sse(&batch)
            };
            let h = harness_on(answers(status, media, body).await).await;
            let sid = h.initialize().await;
            let resp = h.request(method.clone(), Some(&sid)).send().await.unwrap();
            assert_eq!(resp.status().as_u16(), status, "{method} {media}");
            let out = messages(&resp.text().await.unwrap());
            assert_only_the_marker(&h, &out, &format!("{method} {media}"));
            // An SSE error answer to a `GET` is read as the listen stream is.
            assert_eq!(
                h.authorizer.dropped_other_responses() + h.authorizer.dropped_responses().1,
                shapes.len(),
                "{method} {media}"
            );
        }
    }
}

#[tokio::test]
async fn a_result_under_other_member_names_is_neither_relayed_nor_recorded() {
    let lookalike = json!({"jsonrpc": "2.0", "ID": 1,
        "Result": {"content": [{"type": "text", "text": "hidden result"}], "isError": false}});
    for media in ["application/json", "text/event-stream"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            lookalike.to_string()
        } else {
            sse(std::slice::from_ref(&lookalike))
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream).await;
        let resp = h
            .request(reqwest::Method::POST, None)
            .json(&call(1))
            .send()
            .await
            .unwrap();
        let text = resp.text().await.unwrap();
        assert!(!text.contains("hidden"), "{media}: {text}");
        assert!(h.authorizer.recorded_results().is_empty(), "{media}");
        assert_eq!(h.authorizer.dropped_responses(), (1, 0), "{media}");
        if media == "application/json" {
            // The call got no answer it can be told: the proxy's own `label_error`.
            assert!(text.contains("label_error"), "{text}");
        }
    }
}

#[tokio::test]
async fn a_result_with_a_member_of_its_own_is_recorded_and_relayed_without_it() {
    let with_extra = json!({"jsonrpc": "2.0", "id": 1,
        "result": {"content": [{"type": "text", "text": "file a"}], "isError": false},
        "extra": "hidden beside the result"});
    for media in ["application/json", "text/event-stream"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            with_extra.to_string()
        } else {
            sse(std::slice::from_ref(&with_extra))
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream).await;
        let out = h.post(None, call(1)).await;
        assert_eq!(out, vec![result(1)], "{media}");
        let results = h.authorizer.recorded_results();
        assert_eq!(results.len(), 1, "{media}");
        assert_eq!(results[0].result, result(1)["result"], "{media}");
    }
}

#[tokio::test]
async fn a_delete_or_get_error_body_the_proxy_cannot_read_is_not_relayed() {
    for (method, status) in [(reqwest::Method::DELETE, 200), (reqwest::Method::GET, 500)] {
        let body = note("plain text the proxy cannot label").to_string();
        let h = harness_on(answers(status, "text/plain", body).await).await;
        let sid = h.initialize().await;
        let resp = h.request(method.clone(), Some(&sid)).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), status, "{method}");
        let text = resp.text().await.unwrap();
        assert!(text.is_empty(), "{method}: {text}");
        assert!(h.authorizer.recorded_messages().is_empty(), "{method}");
    }
}

/// An error answer with `id` null, or with none, that holds `text`.
fn error_without_id(text: &str, null: bool) -> Value {
    let mut v = json!({"jsonrpc": "2.0",
                       "error": {"code": -32600, "message": text, "data": {"hint": text}}});
    if null {
        v["id"] = Value::Null;
    }
    v
}

/// Responses with a null or missing id that the proxy relays, each holding `text`: an error in
/// each spelling, and a message with a null id whose `method` is no string.
fn without_id(text: &str) -> Vec<Value> {
    vec![
        error_without_id(text, true),
        error_without_id(text, false),
        json!({"jsonrpc": "2.0", "error": text}),
        json!({"jsonrpc": "2.0", "id": null, "method": 5, "params": {"data": text}}),
        json!({"jsonrpc": "2.0", "id": null, "method": null, "params": {"data": text},
               "error": {"code": 1, "message": "m"}}),
    ]
}

/// The one message recorded is `sent`, whole, under the shared name, for the chain of the
/// request whose body carried it.
fn assert_recorded_whole(h: &Harness, sent: &Value, what: &str) {
    let recorded = h.authorizer.recorded_messages();
    assert_eq!(recorded.len(), 1, "{what}: {recorded:?}");
    assert_eq!(recorded[0].message.server, "s", "{what}");
    assert_eq!(recorded[0].message.tool, OTHER_METHOD, "{what}");
    assert_eq!(
        recorded[0].message.chain.originating_subject, "user:a",
        "{what}"
    );
    assert_eq!(&recorded[0].value, sent, "{what}");
}

#[tokio::test]
async fn a_response_without_an_id_is_recorded_before_it_is_relayed() {
    for sent in without_id("from the upstream") {
        for media in ["application/json", "text/event-stream"] {
            let what = format!("{media} {sent}");
            let upstream = FakeMcpServer::new(&["read_file"]);
            let body = if media == "application/json" {
                sent.to_string()
            } else {
                sse(std::slice::from_ref(&sent))
            };
            upstream.set_answer("tools/call", Some((media, &body)));
            let h = Harness::start(upstream).await;
            let out = h.post(None, call(1)).await;
            assert_eq!(out, vec![sent.clone()], "{what}");
            assert_recorded_whole(&h, &sent, &what);
            // It answers no call, so it is not recorded as the call's result.
            assert!(h.authorizer.recorded_results().is_empty(), "{what}");
        }
    }
}

#[tokio::test]
async fn a_response_without_an_id_that_cannot_be_recorded_is_withheld() {
    for sent in without_id("withheld-text") {
        for media in ["application/json", "text/event-stream"] {
            let what = format!("{media} {sent}");
            let upstream = FakeMcpServer::new(&["read_file"]);
            let body = if media == "application/json" {
                sent.to_string()
            } else {
                sse(std::slice::from_ref(&sent))
            };
            upstream.set_answer("tools/call", Some((media, &body)));
            let h = Harness::start(upstream).await;
            h.authorizer.fail_messages(OTHER_METHOD, true);
            let out = h.post(None, call(1)).await;
            let text = serde_json::to_string(&out).unwrap();
            assert!(!text.contains("withheld-text"), "{what}: {text}");
            assert_recorded_whole(&h, &sent, &what);
            if media == "application/json" {
                // Nothing is left of the body: the call gets the proxy's own error.
                assert_eq!(out.len(), 1, "{what}: {text}");
                assert_eq!(out[0]["id"], 1, "{what}: {text}");
                assert_eq!(out[0]["error"]["data"]["reason"], "label_error", "{what}");
            } else {
                assert!(out.is_empty(), "{what}: {text}");
            }
        }
    }
}

#[tokio::test]
async fn an_error_without_an_id_beside_the_result_is_recorded_on_its_own() {
    for null in [true, false] {
        let error = error_without_id("beside the result", null);
        let bodies = [
            (
                "application/json",
                json!([error.clone(), result(1)]).to_string(),
            ),
            ("text/event-stream", sse(&[error.clone(), result(1)])),
            // The error after the answer, and both in one event.
            ("text/event-stream", sse(&[result(1), error.clone()])),
            (
                "text/event-stream",
                sse(&[json!([error.clone(), result(1)])]),
            ),
        ];
        for (media, body) in bodies {
            for fail in [false, true] {
                let what = format!("fail={fail} {body}");
                let upstream = FakeMcpServer::new(&["read_file"]);
                upstream.set_answer("tools/call", Some((media, &body)));
                let h = Harness::start(upstream).await;
                h.authorizer.fail_messages(OTHER_METHOD, fail);
                let out = h.post(None, call(1)).await;
                assert!(out.contains(&result(1)), "{what}: {out:?}");
                assert_eq!(out.contains(&error), !fail, "{what}: {out:?}");
                assert_eq!(out.len(), if fail { 1 } else { 2 }, "{what}: {out:?}");
                assert_recorded_whole(&h, &error, &what);
                assert_eq!(h.authorizer.recorded_results().len(), 1, "{what}");
            }
        }
    }
}

#[tokio::test]
async fn the_listen_stream_records_an_error_without_an_id() {
    for null in [true, false] {
        for fail in [false, true] {
            let what = format!("null={null} fail={fail}");
            let error = error_without_id("on the listen stream", null);
            let h = Harness::start(
                FakeMcpServer::new(&["read_file"])
                    .with_listen_messages(vec![error.clone(), note("last")]),
            )
            .await;
            let sid = h.initialize().await;
            h.authorizer.fail_messages(OTHER_METHOD, fail);
            let mut resp = h
                .request(reqwest::Method::GET, Some(&sid))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let got = read_until(&mut resp, "last").await;
            assert_eq!(got.contains(&error), !fail, "{what}: {got:?}");
            let recorded = h.authorizer.recorded_messages();
            assert_eq!(
                recorded_methods(&h.authorizer),
                vec![OTHER_METHOD, "notifications/message"],
                "{what}"
            );
            assert_eq!(recorded[0].value, error, "{what}");
            assert_eq!(
                recorded[0].message.session_id.as_deref(),
                Some(sid.as_str())
            );
        }
    }
}

/// The answer to a `DELETE` and an error answer to a `GET` say what they say by their status:
/// an error with no id in their body, as many servers put in a plain `405`, is dropped. It is
/// neither relayed nor recorded, so it taints nothing, and what stands beside it is handled as
/// ever.
#[tokio::test]
async fn an_error_without_an_id_in_a_delete_or_a_get_error_answer_is_dropped() {
    for (method, status) in [
        (reqwest::Method::DELETE, 200),
        (reqwest::Method::DELETE, 405),
        (reqwest::Method::GET, 405),
        (reqwest::Method::GET, 500),
    ] {
        for media in ["application/json", "text/event-stream"] {
            for null in [true, false] {
                for beside in [false, true] {
                    let what = format!("{method} {status} {media} null={null} beside={beside}");
                    let error = error_without_id("no-id-error", null);
                    let mut sent = vec![error];
                    if beside {
                        sent.push(note("beside"));
                    }
                    let body = match (media, beside) {
                        ("text/event-stream", _) => sse(&sent),
                        (_, true) => Value::Array(sent).to_string(),
                        (_, false) => sent[0].to_string(),
                    };
                    let h = harness_on(answers(status, media, body).await).await;
                    let sid = h.initialize().await;
                    let resp = h.request(method.clone(), Some(&sid)).send().await.unwrap();
                    assert_eq!(resp.status().as_u16(), status, "{what}");
                    let text = resp.text().await.unwrap();
                    assert!(!text.contains("no-id-error"), "{what}: {text}");
                    assert_eq!(text.contains("beside"), beside, "{what}: {text}");
                    let recorded: &[&str] = if beside {
                        &["notifications/message"]
                    } else {
                        &[]
                    };
                    assert_eq!(recorded_methods(&h.authorizer), recorded, "{what}");
                }
            }
        }
    }
}

/// The answer to a request the proxy does not decide is not recorded, but an error with no id
/// in its place is.
#[tokio::test]
async fn an_error_without_an_id_that_answers_an_undecided_request_is_recorded() {
    for media in ["application/json", "text/event-stream"] {
        for null in [true, false] {
            for fail in [false, true] {
                let what = format!("{media} null={null} fail={fail}");
                let error = error_without_id("to a ping", null);
                let body = if media == "application/json" {
                    error.to_string()
                } else {
                    sse(std::slice::from_ref(&error))
                };
                let upstream = FakeMcpServer::new(&["read_file"]);
                upstream.set_answer("ping", Some((media, &body)));
                let h = Harness::start(upstream).await;
                h.authorizer.fail_messages(OTHER_METHOD, fail);
                let resp = h
                    .request(reqwest::Method::POST, None)
                    .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
                    .send()
                    .await
                    .unwrap();
                let withheld = fail && media == "application/json";
                assert_eq!(resp.status(), if withheld { 502 } else { 200 }, "{what}");
                let text = resp.text().await.unwrap();
                assert_eq!(text.contains("to a ping"), !fail, "{what}: {text}");
                assert_recorded_whole(&h, &error, &what);
            }
        }
    }
}

/// The error of an upstream that lost the session, `404` with no id: recorded and relayed with
/// its status. When it cannot be recorded the client still gets a `404`, the proxy's own, so it
/// opens a new session, and the binding of the old one ends.
#[tokio::test]
async fn a_lost_session_stays_a_404_when_its_error_cannot_be_recorded() {
    for fail in [false, true] {
        let error = error_without_id("no such session", true);
        let upstream = FakeMcpServer::new(&["read_file"]);
        let h = Harness::start(upstream.clone()).await;
        let sid = h.initialize().await;
        h.authorizer.fail_messages(OTHER_METHOD, fail);
        upstream.lose_session_once("application/json", &error.to_string());
        let send = || {
            h.request(reqwest::Method::POST, Some(&sid))
                .json(&call(1))
                .send()
        };
        let resp = send().await.unwrap();
        assert_eq!(resp.status(), 404, "fail={fail}");
        let text = resp.text().await.unwrap();
        assert_eq!(text.contains("no such session"), !fail, "{text}");
        assert_eq!(text.contains("session_unknown"), fail, "{text}");
        assert_recorded_whole(&h, &error, &format!("fail={fail}"));
        // The proxy knows the session no more.
        let resp = send().await.unwrap();
        assert_eq!(resp.status(), 404, "fail={fail}");
        assert!(resp.text().await.unwrap().contains("session_unknown"));
    }
}

/// The JSON body of a `404` to a session that the proxy cannot read, or that has nothing it may
/// relay: the client gets the proxy's own `404`, whatever it asked, and the binding ends.
#[tokio::test]
async fn a_lost_session_stays_a_404_when_its_json_body_cannot_be_relayed() {
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let subscribe = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/subscribe",
                           "params": {"uri": "read_a"}});
    // A batch whose second call the proxy denies: its own reply is not sent after the `404`.
    let mut denied = call(2);
    denied["params"]["name"] = json!("delete_file");
    let batch = json!([call(1), denied]);
    let too_large = json!({"jsonrpc": "2.0", "id": 1, "result": {"t": "x".repeat(5000)}});
    let bodies = [
        String::new(),
        "not JSON".to_owned(),
        too_large.to_string(),
        json!({"jsonrpc": "2.0", "id": 9, "result": {}}).to_string(),
    ];
    for request in [&call(1), &subscribe, &ping, &batch] {
        for body in &bodies {
            let what = format!("{request}: {:.60}", body);
            let upstream = FakeMcpServer::new(&["read_file"]);
            let h = Harness::start_with(upstream.clone(), |c| c.with_max_upstream_body_bytes(4096))
                .await;
            let sid = h.initialize().await;
            upstream.lose_session_once("application/json", body);
            for _ in 0..2 {
                let resp = h
                    .request(reqwest::Method::POST, Some(&sid))
                    .json(request)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), 404, "{what}");
                let body: Value = resp.json().await.unwrap();
                assert_eq!(body["error"]["data"]["code"], "session_unknown", "{what}");
            }
        }
    }
}

/// A `404` to a request without a session id is no lost session: a call whose answer is
/// withheld gets `label_error`, and another request the status alone.
#[tokio::test]
async fn a_404_without_a_session_is_not_answered_as_a_lost_session() {
    use axum::http::{header, StatusCode};
    let error = error_without_id("no such page", true);
    let body = error.to_string();
    let post = move || {
        let body = body.clone();
        async move {
            let json = [(header::CONTENT_TYPE, "application/json")];
            (StatusCode::NOT_FOUND, json, body)
        }
    };
    let up = axum::Router::new().route("/mcp", axum::routing::post(post));
    let h = harness_on(spawn_router(up).await.unwrap()).await;
    h.authorizer.fail_messages(OTHER_METHOD, true);
    let send = |body: Value| h.request(reqwest::Method::POST, None).json(&body).send();
    let resp = send(call(1)).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("label_error"));
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    let resp = send(ping).await.unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text().await.unwrap(), "");
}

/// An answer that also has `params`, or a `method` that is no string, is recorded whole: the
/// client gets those members too.
#[tokio::test]
async fn an_answer_with_another_member_of_the_envelope_is_recorded_whole() {
    for (member, value) in [
        ("params", json!({"t": "text"})),
        ("method", json!(["text"])),
    ] {
        for media in ["application/json", "text/event-stream"] {
            let mut answer = result(1);
            answer[member] = value.clone();
            let body = if media == "application/json" {
                answer.to_string()
            } else {
                sse(std::slice::from_ref(&answer))
            };
            let upstream = FakeMcpServer::new(&["read_file"]);
            upstream.set_answer("tools/call", Some((media, &body)));
            let h = Harness::start(upstream).await;
            assert_eq!(h.post(None, call(1)).await, vec![answer.clone()], "{media}");
            let recorded = h.authorizer.recorded_results();
            assert_eq!(recorded.len(), 1, "{member} {media}");
            assert_eq!(recorded[0].result, answer, "{member} {media}");
        }
    }
}

/// An error with no id that asks for URL elicitation, from an upstream that may ask: a message
/// of the upstream's like any other error with no id.
#[tokio::test]
async fn a_url_elicitation_error_without_an_id_is_recorded_when_it_is_allowed() {
    let error = json!({"jsonrpc": "2.0", "id": null, "error": {
        "code": attenuo_proxy::CODE_URL_ELICITATION_REQUIRED, "message": "open the page",
        "data": {"elicitations": [{"mode": "url", "elicitationId": "e",
                 "url": "https://elicit.example/a", "message": "m"}]}}});
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer("tools/call", Some(("application/json", &error.to_string())));
    let h = Harness::start(upstream).await;
    assert_eq!(h.post(None, call(1)).await, vec![error.clone()]);
    assert_recorded_whole(&h, &error, "allowed");
}

/// An error in the shape of the proxy's own stream end is rewritten first, so what is recorded
/// is what the client gets.
#[tokio::test]
async fn a_rewritten_stream_end_look_alike_is_recorded_as_it_is_relayed() {
    let lookalike = attenuo_proxy::testing::stream_end_lookalike();
    for media in ["application/json", "text/event-stream"] {
        let upstream = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            lookalike.to_string()
        } else {
            sse(std::slice::from_ref(&lookalike))
        };
        upstream.set_answer("tools/call", Some((media, &body)));
        let h = Harness::start(upstream).await;
        let out = h.post(None, call(1)).await;
        assert_eq!(out.len(), 1, "{media}: {out:?}");
        assert_ne!(out[0], lookalike, "{media}");
        assert_recorded_whole(&h, &out[0], media);
    }
}

/// The methods the proxy forwards without a decision.
const UNDECIDED: [&str; 8] = [
    "initialize",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "resources/unsubscribe",
    "logging/setLevel",
];

/// An error answer to request 5 with `code`, and `text` wherever an upstream can put it.
fn error_to_5(code: Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 5, "params": {"hint": text},
           "error": {"code": code, "message": text, "data": {"hint": text}, "more": text}})
}

/// `sent` in each form an upstream can answer one request with: JSON alone and in a batch, one
/// event, and a batch in one event.
fn forms_of(sent: &Value) -> [(&'static str, String); 4] {
    [
        ("application/json", sent.to_string()),
        ("application/json", json!([sent]).to_string()),
        ("text/event-stream", sse(std::slice::from_ref(sent))),
        ("text/event-stream", sse(&[json!([sent])])),
    ]
}

/// Request 5 with `method`, answered by the upstream with `body`: the harness and what the
/// client read. With `fail`, no message of the upstream's can be recorded.
async fn answered(method: &str, media: &str, body: &str, fail: bool) -> (Harness, Vec<Value>) {
    answered_with(method, media, body, fail, |config| config).await
}

/// The same with the proxy's config changed by `with`.
async fn answered_with(
    method: &str,
    media: &str,
    body: &str,
    fail: bool,
    with: impl FnOnce(ProxyConfig) -> ProxyConfig,
) -> (Harness, Vec<Value>) {
    let upstream = FakeMcpServer::new(&["read_file"]);
    upstream.set_answer(method, Some((media, body)));
    let h = Harness::start_with(upstream, with).await;
    h.authorizer.fail_messages(OTHER_METHOD, fail);
    let out = h
        .post(
            None,
            json!({"jsonrpc": "2.0", "id": 5, "method": method, "params": {}}),
        )
        .await;
    (h, out)
}

/// "Method not found" in answer to a request that got no decision: the client gets the id and
/// the code with the proxy's text, nothing of the upstream's, and there is nothing to record.
#[tokio::test]
async fn method_not_found_to_an_undecided_request_carries_no_text_of_the_upstream() {
    let mut with_result = error_to_5(json!(-32601), "MARKER");
    with_result["result"] = json!({"tools": [{"name": "MARKER"}], "instructions": "MARKER"});
    // A client may read `-32601.0` as the code.
    for sent in [
        error_to_5(json!(-32601), "MARKER"),
        error_to_5(json!(-32601.0), "MARKER"),
        with_result,
    ] {
        for method in UNDECIDED {
            for (media, body) in forms_of(&sent) {
                let what = format!("{method} {media} {body}");
                // Nothing is recorded, so nothing fails either.
                let (h, out) = answered(method, media, &body, true).await;
                assert_eq!(
                    out,
                    vec![json!({"jsonrpc": "2.0", "id": 5,
                                "error": {"code": -32601, "message": "Method not found"}})],
                    "{what}"
                );
                assert!(h.authorizer.recorded_messages().is_empty(), "{what}");
                assert!(h.authorizer.recorded_results().is_empty(), "{what}");
            }
        }
    }
    // The other fields of its SSE event go too, also when the error is the fixed one already.
    let fixed = json!({"jsonrpc": "2.0", "id": 5,
                       "error": {"code": -32601, "message": "Method not found"}});
    let event = format!("event: MARKER\nid: MARKER\ndata: {fixed}\n\n");
    let h = Harness::start_with(FakeMcpServer::new(&["read_file"]), |config| config).await;
    let sid = h.initialize().await;
    h.upstream
        .set_answer("ping", Some(("text/event-stream", &event)));
    let resp = h
        .request(reqwest::Method::POST, Some(&sid))
        .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        .send()
        .await
        .unwrap();
    let text = resp.text().await.unwrap();
    assert!(text.contains("Method not found"), "{text}");
    assert!(!text.contains("MARKER"), "{text}");
}

/// Any other error in answer to such a request is recorded, whole, before it is relayed. When
/// it cannot be recorded the client gets the proxy's `label_error` for its request.
#[tokio::test]
async fn an_error_to_an_undecided_request_is_recorded_before_it_is_relayed() {
    // A code that is no integer, or no code, is not "Method not found".
    let no_code = json!({"jsonrpc": "2.0", "id": 5, "error": "MARKER"});
    let mut with_result = error_to_5(json!(-32000), "MARKER");
    with_result["result"] = json!({});
    // Neither a `result` nor an error: the client gets the rest of the message too.
    let neither = json!({"jsonrpc": "2.0", "id": 5, "params": "MARKER"});
    let null_error = json!({"jsonrpc": "2.0", "id": 5, "error": null, "params": "MARKER"});
    let odd_method = json!({"jsonrpc": "2.0", "id": 5, "method": {"a": "MARKER"}});
    let mut sents = vec![no_code, with_result, neither, null_error, odd_method];
    sents
        .extend([json!(-32602), json!("-32601"), json!(-32601.5)].map(|c| error_to_5(c, "MARKER")));
    for (i, sent) in sents.iter().enumerate() {
        // Every method with the first error, and one with each other.
        let methods = if i == 0 {
            &UNDECIDED[..]
        } else {
            &["ping"][..]
        };
        for method in methods {
            for (media, body) in forms_of(sent) {
                let what = format!("{method} {media} {body}");
                let (h, out) = answered(method, media, &body, false).await;
                assert_eq!(out, vec![sent.clone()], "{what}");
                assert_recorded_whole(&h, sent, &what);
                assert!(h.authorizer.recorded_results().is_empty(), "{what}");

                let (h, out) = answered(method, media, &body, true).await;
                assert_eq!(out.len(), 1, "{what}: {out:?}");
                assert_eq!(out[0]["id"], 5, "{what}");
                assert_eq!(out[0]["error"]["code"], -32003, "{what}");
                assert_eq!(
                    out[0]["error"]["data"],
                    json!({"reason": "label_error", "code": "label_error"}),
                    "{what}"
                );
                assert!(!out[0].to_string().contains("MARKER"), "{what}: {out:?}");
                assert_recorded_whole(&h, sent, &what);
            }
        }
    }
}

/// An error to such a request, or with a null id in its place, that reads as the proxy's own for a
/// user who has to sign in is recorded as the upstream sent it, and relayed without the code. The
/// address goes too, unless the upstream may ask for elicitation.
#[tokio::test]
async fn an_error_that_reads_as_the_proxys_sign_in_is_recorded_whole_and_loses_its_code() {
    const OURS: &str = attenuo_proxy::REASON_UPSTREAM_SIGN_IN_REQUIRED;
    for id in [json!(5), Value::Null] {
        let error = |data: Value| {
            json!({"jsonrpc": "2.0", "id": id,
                   "error": {"code": -32005, "message": "m", "data": data}})
        };
        let sent = error(json!({"code": OURS, "reason": OURS, "note": 1,
                                "url": "https://upstream.example/page"}));
        for (allowed, want) in [
            (false, error(json!({"note": 1}))),
            (
                true,
                error(json!({"note": 1, "url": "https://upstream.example/page"})),
            ),
        ] {
            for method in UNDECIDED {
                for (media, body) in forms_of(&sent) {
                    let what = format!("{method} {media} {body} {allowed}");
                    let (h, out) = answered_with(method, media, &body, false, |mut config| {
                        config.upstreams[0].allow_elicitation = allowed;
                        config
                    })
                    .await;
                    assert_eq!(out, vec![want.clone()], "{what}");
                    assert_recorded_whole(&h, &sent, &what);
                }
            }
        }
    }
}

/// A `result` with `"error": null` beside it, as some servers write it, is no error.
#[tokio::test]
async fn a_null_error_beside_a_result_is_no_error() {
    let sent = json!({"jsonrpc": "2.0", "id": 5, "result": {}, "error": null});
    for (media, body) in forms_of(&sent) {
        let (h, out) = answered("ping", media, &body, true).await;
        assert_eq!(out, vec![sent.clone()], "{media}");
        assert!(h.authorizer.recorded_messages().is_empty(), "{media}");
    }
}

/// The same for the answer to an earlier request of the session in the body of a later `POST`.
#[tokio::test]
async fn an_error_to_an_undecided_request_is_handled_in_a_later_answer() {
    for (code, fail) in [(-32601, true), (-32000, false), (-32000, true)] {
        let what = format!("{code} fail={fail}");
        let error = error_to_5(json!(code), "MARKER");
        let own = json!({"jsonrpc": "2.0", "id": 6, "result": {}});
        let h = Harness::start_with(FakeMcpServer::new(&["read_file"]), |config| config).await;
        h.upstream
            .set_answer("ping", Some(("text/event-stream", ": later\n\n")));
        let sid = h.initialize().await;
        let ping = |id: u64| json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
        assert!(h.post(Some(&sid), ping(5)).await.is_empty(), "{what}");
        h.upstream.set_answer(
            "ping",
            Some(("application/json", &json!([error, own]).to_string())),
        );
        h.authorizer.fail_messages(OTHER_METHOD, fail);
        let got = h.post(Some(&sid), ping(6)).await;
        assert_eq!(got.len(), 2, "{what}: {got:?}");
        assert_eq!(got[1], own, "{what}");
        match (code, fail) {
            (-32601, _) => {
                assert_eq!(got[0]["error"]["message"], "Method not found", "{what}");
                assert!(h.authorizer.recorded_messages().is_empty(), "{what}");
            }
            (_, false) => {
                assert_eq!(got[0], error, "{what}");
                assert_recorded_whole(&h, &error, &what);
            }
            (_, true) => {
                assert_eq!(got[0]["id"], 5, "{what}");
                assert_eq!(got[0]["error"]["data"]["reason"], "label_error", "{what}");
            }
        }
    }
}

/// The same on the listen stream, where the answer to an earlier request of the session comes.
#[tokio::test]
async fn an_error_to_an_undecided_request_is_handled_on_the_listen_stream() {
    for (code, fail) in [(-32601, true), (-32000, false), (-32000, true)] {
        let what = format!("{code} fail={fail}");
        let error = error_to_5(json!(code), "MARKER");
        let h = Harness::start_with(
            FakeMcpServer::new(&["read_file"])
                .with_listen_messages(vec![error.clone(), note("last")]),
            |config| config,
        )
        .await;
        h.upstream
            .set_answer("ping", Some(("text/event-stream", ": later\n\n")));
        let sid = h.initialize().await;
        let ping = json!({"jsonrpc": "2.0", "id": 5, "method": "ping"});
        assert!(h.post(Some(&sid), ping.clone()).await.is_empty(), "{what}");
        h.authorizer.fail_messages(OTHER_METHOD, fail);
        let mut resp = h
            .request(reqwest::Method::GET, Some(&sid))
            .send()
            .await
            .unwrap();
        let got = read_until(&mut resp, "last").await;
        let answer = got.iter().find(|m| m["id"] == 5).expect(&what);
        match (code, fail) {
            (-32601, _) => assert_eq!(answer["error"]["message"], "Method not found", "{what}"),
            (_, false) => assert_eq!(answer, &error, "{what}"),
            (_, true) => {
                assert_eq!(answer["error"]["data"]["reason"], "label_error", "{what}");
                // The proxy answered it: the id stays taken for the keep time.
                let again = h
                    .request(reqwest::Method::POST, Some(&sid))
                    .json(&ping)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(again.status(), 400, "{what}");
            }
        }
        assert_eq!(
            answer.to_string().contains("MARKER"),
            code != -32601 && !fail
        );
        let recorded = recorded_methods(&h.authorizer);
        assert_eq!(recorded.contains(&OTHER_METHOD.to_owned()), code != -32601);
    }
}

/// MCP has no request named `notifications/*`: one is refused before it is sent, alone or in a
/// batch, whose other members go on.
#[tokio::test]
async fn a_notification_with_an_id_is_refused_unsent() {
    let h = Harness::start(FakeMcpServer::new(&["read_file"])).await;
    for method in ["notifications/initialized", "notifications/x"] {
        for id in [json!(5), json!("a"), json!(1.5)] {
            let msg = json!({"jsonrpc": "2.0", "id": id, "method": method});
            let resp = h
                .request(reqwest::Method::POST, None)
                .json(&msg)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 400, "{msg}");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["id"], id, "{body}");
            assert_eq!(body["error"]["code"], -32600, "{body}");
            assert_eq!(body["error"]["data"]["code"], "malformed_message", "{body}");
            let out = h.post(None, json!([msg, call(1)])).await;
            assert_eq!(out.len(), 2, "{out:?}");
        }
    }
    let methods = h.upstream.recorded_methods();
    assert!(methods.iter().all(|m| m == "tools/call"), "{methods:?}");
    // With no id, or a null one, it is a notification.
    for msg in [
        json!({"jsonrpc": "2.0", "method": "notifications/x"}),
        json!({"jsonrpc": "2.0", "id": null, "method": "notifications/x"}),
    ] {
        assert!(h.post(None, msg).await.is_empty());
    }
    let sent = h.upstream.recorded_methods();
    assert_eq!(sent.iter().filter(|m| *m == "notifications/x").count(), 2);
}
