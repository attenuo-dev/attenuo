//! The `sampling/*` and `elicitation/*` requests an upstream sends to the client on its own
//! are refused unless the upstream's `[[upstreams]]` entry allows them (`allow_sampling`,
//! `allow_elicitation`, both off by default). A refused one never reaches the client, on the
//! `GET` listen stream, in a `POST` answer (SSE or JSON, alone or in a batch), or in the answer
//! to a `DELETE` or an error answer to a `GET`. It is recorded as a `deny` with reason
//! `upstream_request_refused`, counted, and when it has an id the upstream gets a JSON-RPC error
//! for it, sent the way a client answers: a `POST` with the session id. The switch is read
//! from the upstream that sent the request, and the client's `initialize` reaches an upstream
//! without it with those capabilities removed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Capability, OTHER_METHOD};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, ProxyConfig, UpstreamConfig, UpstreamRequestKind, REASON_UPSTREAM_REQUEST_REFUSED,
};
use serde_json::{json, Value};

const BEARER: &str = "t";

/// How a test changes an upstream's `[[upstreams]]` entry.
type Entry = fn(UpstreamConfig) -> UpstreamConfig;

struct Harness {
    upstreams: Vec<(FakeMcpServer, Spawned)>,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
}

impl Harness {
    /// A proxy in front of `upstreams`, each mounted under its name with its entry changed by
    /// its function.
    async fn start(upstreams: Vec<(&str, FakeMcpServer, Entry)>) -> Self {
        let mut entries = Vec::new();
        let mut caps = Vec::new();
        let mut running = Vec::new();
        for (name, upstream, entry) in upstreams {
            let task = upstream.spawn().await.unwrap();
            entries.push(entry(UpstreamConfig::new(name, task.url("/mcp"))));
            caps.push(Capability::new(name, "read_*"));
            running.push((upstream, task));
        }
        let chain = test_chain("user:a", "agent:a", caps);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), entries);
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        Self {
            upstreams: running,
            proxy,
            authorizer,
        }
    }

    /// One upstream `s` with the default entry.
    async fn default(upstream: FakeMcpServer) -> Self {
        Self::start(vec![("s", upstream, |u| u)]).await
    }

    fn upstream(&self, i: usize) -> &FakeMcpServer {
        &self.upstreams[i].0
    }

    fn request(
        &self,
        server: &str,
        method: reqwest::Method,
        session: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let req = reqwest::Client::new()
            .request(method, self.proxy.url(&format!("/mcp/{server}")))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(20));
        match session {
            Some(s) => req.header("mcp-session-id", s),
            None => req,
        }
    }

    /// POST `body` to `server`; every JSON-RPC message of the answer.
    async fn post(&self, server: &str, session: Option<&str>, body: Value) -> Vec<Value> {
        let resp = self
            .request(server, reqwest::Method::POST, session)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{}", resp.status());
        messages(&resp.text().await.unwrap())
    }

    /// Open a session on `server` with `capabilities`; returns its id.
    async fn initialize(&self, server: &str, capabilities: Value) -> String {
        let resp = self
            .request(server, reqwest::Method::POST, None)
            .json(&json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": capabilities,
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

    /// Open the listen stream of `session` on `server` and read it until the note `last`.
    async fn listen_until(&self, server: &str, session: &str, last: &str) -> Vec<Value> {
        let mut resp = self
            .request(server, reqwest::Method::GET, Some(session))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut text = String::new();
        loop {
            let got = messages(&text);
            if got.iter().any(|m| m["params"]["data"] == last) {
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

    /// The deny records of refused upstream requests, in order.
    fn refusal_records(&self) -> Vec<attenuo_core::DecisionRecord> {
        self.authorizer
            .decisions()
            .into_iter()
            .filter(|d| d.reason == REASON_UPSTREAM_REQUEST_REFUSED)
            .collect()
    }

    /// The methods the authorizer was asked to label, in order.
    fn labelled(&self) -> Vec<String> {
        self.authorizer
            .recorded_messages()
            .into_iter()
            .map(|m| m.message.tool)
            .collect()
    }
}

/// Wait until upstream `up` got `n` answers from the client side; return them.
async fn answers_of(up: &FakeMcpServer, n: usize) -> Vec<(Option<String>, Value)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let got = up.recorded_answers();
        if got.len() >= n {
            return got;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the upstream got {} answers, not {n}: {got:?}",
            got.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Is `answer` the proxy's refusal of request `id`?
fn is_refusal_of(answer: &Value, id: &Value) -> bool {
    answer["id"] == *id
        && answer["error"]["code"] == -32003
        && answer["error"]["data"]["code"] == REASON_UPSTREAM_REQUEST_REFUSED
        && answer.get("result").is_none()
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

fn sampling(id: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "sampling/createMessage",
           "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}],
                      "maxTokens": 10}})
}

fn elicitation(id: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "elicitation/create",
           "params": {"message": "your name?", "requestedSchema": {"type": "object"}}})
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

#[tokio::test]
async fn the_listen_stream_refuses_records_and_answers_by_default() {
    let up = FakeMcpServer::new(&["read_file"]).with_listen_messages(vec![
        sampling("s-1"),
        note("between"),
        elicitation("e-1"),
        note("last"),
    ]);
    let h = Harness::default(up).await;
    let sid = h.initialize("s", json!({})).await;
    let got = h.listen_until("s", &sid, "last").await;
    // Neither request reached the client; the notes did, each labelled.
    assert_eq!(got, vec![note("between"), note("last")]);
    assert_eq!(
        h.labelled(),
        vec!["notifications/message", "notifications/message"]
    );
    assert_eq!(
        h.authorizer.refused_requests(),
        vec![
            UpstreamRequestKind::Sampling,
            UpstreamRequestKind::Elicitation
        ]
    );
    // Each is recorded as a deny for the holder of the stream, in its session.
    let records = h.refusal_records();
    let tools: Vec<&str> = records.iter().map(|d| d.tool.as_str()).collect();
    assert_eq!(tools, vec!["sampling/createMessage", "elicitation/create"]);
    for d in &records {
        assert_eq!(d.decision, attenuo_core::Decision::Deny);
        assert_eq!(d.server, "s");
        assert_eq!(d.originating_subject, "user:a");
        assert!(d.session_id.is_some(), "{d:?}");
    }
    // The upstream got an error for each, in the session, as a client answers.
    let answers = answers_of(h.upstream(0), 2).await;
    for id in ["s-1", "e-1"] {
        assert!(
            answers
                .iter()
                .any(|(s, a)| s.as_deref() == Some(sid.as_str()) && is_refusal_of(a, &json!(id))),
            "{id}: {answers:?}"
        );
    }
}

#[tokio::test]
async fn a_tools_call_answer_refuses_them_in_sse_json_and_batches() {
    for media in ["text/event-stream", "application/json"] {
        let up = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            json!([
                sampling("s-1"),
                note("first"),
                elicitation("e-1"),
                result(1)
            ])
            .to_string()
        } else {
            // A batch in one event, then a lone request in another.
            format!(
                "event: message\ndata: {}\n\n{}",
                json!([sampling("s-1"), note("first")]),
                sse(&[elicitation("e-1"), result(1)])
            )
        };
        up.set_answer("tools/call", Some((media, &body)));
        let h = Harness::default(up).await;
        let sid = h.initialize("s", json!({})).await;
        let out = h.post("s", Some(&sid), call(1)).await;
        assert_eq!(out, vec![note("first"), result(1)], "{media}");
        assert_eq!(h.labelled(), vec!["notifications/message"], "{media}");
        assert_eq!(h.refusal_records().len(), 2, "{media}");
        let answers = answers_of(h.upstream(0), 2).await;
        for id in ["s-1", "e-1"] {
            assert!(
                answers.iter().any(
                    |(s, a)| s.as_deref() == Some(sid.as_str()) && is_refusal_of(a, &json!(id))
                ),
                "{media} {id}: {answers:?}"
            );
        }
        // The call's result is labelled as before.
        assert_eq!(h.authorizer.recorded_results().len(), 1, "{media}");
    }
}

#[tokio::test]
async fn an_answer_of_only_refused_requests_relays_nothing() {
    for media in ["text/event-stream", "application/json"] {
        let up = FakeMcpServer::new(&["read_file"]);
        let body = if media == "application/json" {
            json!([sampling("s-1")]).to_string()
        } else {
            sse(&[sampling("s-1")])
        };
        up.set_answer("tools/call", Some((media, &body)));
        let h = Harness::default(up).await;
        let out = h.post("s", None, call(1)).await;
        // Nothing of the upstream's request; a JSON answer that held no result for the call
        // gets the proxy's own error for it, as before.
        assert!(
            out.iter().all(|m| m.get("method").is_none()),
            "{media}: {out:?}"
        );
        assert!(!format!("{out:?}").contains("s-1"), "{media}: {out:?}");
        // No session: the error goes without a session id.
        let answers = answers_of(h.upstream(0), 1).await;
        assert_eq!(answers[0].0, None, "{media}");
        assert!(is_refusal_of(&answers[0].1, &json!("s-1")), "{media}");
    }
}

#[tokio::test]
async fn the_switch_is_read_from_the_upstream_that_sent_the_request() {
    let listen = || {
        FakeMcpServer::new(&["read_file"]).with_listen_messages(vec![
            sampling("s-1"),
            elicitation("e-1"),
            note("last"),
        ])
    };
    let h = Harness::start(vec![
        ("a", listen(), |u| u.with_allow_sampling(true)),
        ("b", listen(), |u| u),
        ("c", listen(), |u| u.with_allow_elicitation(true)),
    ])
    .await;
    let mut got = Vec::new();
    for server in ["a", "b", "c"] {
        let sid = h.initialize(server, json!({})).await;
        got.push(h.listen_until(server, &sid, "last").await);
    }
    // `a` allows sampling only, `b` nothing, `c` elicitation only.
    assert_eq!(got[0], vec![sampling("s-1"), note("last")]);
    assert_eq!(got[1], vec![note("last")]);
    assert_eq!(got[2], vec![elicitation("e-1"), note("last")]);
    let refused: Vec<(String, String)> = h
        .refusal_records()
        .into_iter()
        .map(|d| (d.server, d.tool))
        .collect();
    assert_eq!(
        refused,
        vec![
            ("a".to_string(), "elicitation/create".to_string()),
            ("b".to_string(), "sampling/createMessage".to_string()),
            ("b".to_string(), "elicitation/create".to_string()),
            ("c".to_string(), "sampling/createMessage".to_string()),
        ]
    );
    // Each refusal went back to the upstream that sent it, and only there.
    let a = answers_of(h.upstream(0), 1).await;
    let b = answers_of(h.upstream(1), 2).await;
    let c = answers_of(h.upstream(2), 1).await;
    assert!(is_refusal_of(&a[0].1, &json!("e-1")), "{a:?}");
    assert!(
        b.iter().any(|(_, x)| is_refusal_of(x, &json!("s-1"))),
        "{b:?}"
    );
    assert!(
        b.iter().any(|(_, x)| is_refusal_of(x, &json!("e-1"))),
        "{b:?}"
    );
    assert!(is_refusal_of(&c[0].1, &json!("s-1")), "{c:?}");
}

#[tokio::test]
async fn an_allowed_request_is_labelled_like_any_message_of_the_upstream() {
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer(
        "tools/call",
        Some((
            "text/event-stream",
            &sse(&[sampling("s-1"), elicitation("e-1"), result(1)]),
        )),
    );
    let h = Harness::start(vec![("s", up, |u| {
        u.with_allow_sampling(true).with_allow_elicitation(true)
    })])
    .await;
    let out = h.post("s", None, call(1)).await;
    assert_eq!(out, vec![sampling("s-1"), elicitation("e-1"), result(1)]);
    // Recorded (labelled) before it was relayed, whole, as the labelling change does.
    let recorded = h.authorizer.recorded_messages();
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    assert_eq!(recorded[0].message.tool, "sampling/createMessage");
    assert_eq!(recorded[0].value, sampling("s-1"));
    assert_eq!(recorded[1].message.tool, "elicitation/create");
    assert!(h.refusal_records().is_empty());
    assert!(h.authorizer.refused_requests().is_empty());
}

#[tokio::test]
async fn the_kind_is_the_first_segment_of_the_method_exactly() {
    let with = |method: &str, id: &str| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"x": 1}});
    let passes = vec![
        with("samplingX/createMessage", "p-1"),
        with("Sampling/createMessage", "p-2"),
        with("x/sampling/createMessage", "p-3"),
        with("elicitationX/create", "p-4"),
        json!({"jsonrpc": "2.0", "method": "notifications/elicitation/complete",
               "params": {"elicitationId": "e"}}),
    ];
    let refused = vec![
        with("sampling", "r-1"),
        with("sampling/other", "r-2"),
        with("elicitation/", "r-3"),
    ];
    let mut all = passes.clone();
    all.extend(refused.clone());
    all.push(result(1));
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer("tools/call", Some(("text/event-stream", &sse(&all))));
    let h = Harness::default(up).await;
    let out = h.post("s", None, call(1)).await;
    let mut want = passes.clone();
    want.push(result(1));
    assert_eq!(out, want);
    assert_eq!(h.authorizer.refused_requests().len(), 3);
    // A method outside the specification's list is recorded under the shared name, so one
    // record stands for the three in the window.
    let records = h.refusal_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].tool, OTHER_METHOD);
    let answers = answers_of(h.upstream(0), 3).await;
    for id in ["r-1", "r-2", "r-3"] {
        assert!(
            answers.iter().any(|(_, a)| is_refusal_of(a, &json!(id))),
            "{id}: {answers:?}"
        );
    }
}

#[tokio::test]
async fn a_method_that_is_no_string_or_missing_does_not_get_a_request_through() {
    let params = json!({"messages": [{"role": "user",
        "content": {"type": "text", "text": "hi"}}], "maxTokens": 10});
    let disguised = vec![
        json!({"jsonrpc": "2.0", "id": "d-1", "method": ["sampling/createMessage"],
               "params": params}),
        json!({"jsonrpc": "2.0", "id": "d-2", "method": {"name": "sampling/createMessage"},
               "params": params}),
        json!({"jsonrpc": "2.0", "id": "d-3", "method": null, "params": params}),
        json!({"jsonrpc": "2.0", "id": "d-4", "params": params}),
        json!({"jsonrpc": "2.0", "id": {"x": 1}, "method": "sampling/createMessage",
               "params": params}),
        json!({"jsonrpc": "2.0", "id": "d-6", "METHOD": "sampling/createMessage",
               "params": params}),
    ];
    let mut body = disguised.clone();
    body.push(result(1));
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer("tools/call", Some(("text/event-stream", &sse(&body))));
    let h = Harness::default(up).await;
    let out = h.post("s", None, call(1)).await;
    // Only the call's result: nothing a client could read as a sampling request.
    assert_eq!(out, vec![result(1)]);
    for m in &out {
        assert!(
            m.get("method").is_none() && m.get("params").is_none(),
            "{m}"
        );
    }
}

#[tokio::test]
async fn a_refused_request_without_an_id_is_recorded_and_not_answered() {
    let mut no_id = sampling("x");
    no_id.as_object_mut().unwrap().remove("id");
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer(
        "tools/call",
        Some((
            "text/event-stream",
            &sse(&[no_id, sampling("s-2"), result(1)]),
        )),
    );
    let h = Harness::default(up).await;
    assert_eq!(h.post("s", None, call(1)).await, vec![result(1)]);
    assert_eq!(h.authorizer.refused_requests().len(), 2);
    // The one with an id is answered; then no other answer is there.
    let answers = answers_of(h.upstream(0), 1).await;
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert!(is_refusal_of(&answers[0].1, &json!("s-2")));
}

#[tokio::test]
async fn refusal_records_are_bounded_and_every_refusal_is_answered() {
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer(
        "tools/call",
        Some((
            "text/event-stream",
            &sse(&[sampling("s-1"), sampling("s-2"), sampling("s-3"), result(1)]),
        )),
    );
    let h = Harness::default(up).await;
    assert_eq!(h.post("s", None, call(1)).await, vec![result(1)]);
    // One record stands for the window; each is counted and answered.
    assert_eq!(h.refusal_records().len(), 1);
    assert_eq!(h.authorizer.refused_requests().len(), 3);
    let answers = answers_of(h.upstream(0), 3).await;
    for id in ["s-1", "s-2", "s-3"] {
        assert!(answers.iter().any(|(_, a)| is_refusal_of(a, &json!(id))));
    }
}

#[tokio::test]
async fn a_refusal_whose_record_fails_is_still_withheld_and_answered() {
    let up = FakeMcpServer::new(&["read_file"]);
    up.set_answer(
        "tools/call",
        Some((
            "text/event-stream",
            &sse(&[sampling("s-1"), sampling("s-2"), result(1)]),
        )),
    );
    let h = Harness::default(up).await;
    h.authorizer.fail_rejections(true);
    assert_eq!(h.post("s", None, call(1)).await, vec![result(1)]);
    // No window opened on a record that is not in the log: both were tried.
    assert_eq!(h.authorizer.rejection_attempts(), 2);
    answers_of(h.upstream(0), 2).await;
}

#[tokio::test]
async fn initialize_reaches_an_upstream_without_the_capabilities_it_may_not_use() {
    let caps = json!({
        "roots": {"listChanged": true},
        "sampling": {},
        "elicitation": {"form": {}},
        "tasks": {"requests": {"sampling": {"createMessage": {}},
                               "elicitation": {"create": {}}}},
    });
    let h = Harness::start(vec![
        ("a", FakeMcpServer::new(&["read_file"]), |u| u),
        ("b", FakeMcpServer::new(&["read_file"]), |u| {
            u.with_allow_sampling(true)
        }),
        ("c", FakeMcpServer::new(&["read_file"]), |u| {
            u.with_allow_sampling(true).with_allow_elicitation(true)
        }),
    ])
    .await;
    for server in ["a", "b", "c"] {
        h.initialize(server, caps.clone()).await;
    }
    let sent = |i: usize| {
        h.upstream(i)
            .received_messages()
            .into_iter()
            .find(|m| m["method"] == "initialize")
            .unwrap()["params"]["capabilities"]
            .clone()
    };
    assert_eq!(
        sent(0),
        json!({"roots": {"listChanged": true}, "tasks": {"requests": {}}})
    );
    assert_eq!(
        sent(1),
        json!({"roots": {"listChanged": true}, "sampling": {},
               "tasks": {"requests": {"sampling": {"createMessage": {}}}}})
    );
    assert_eq!(sent(2), caps);
}

/// An upstream that opens session `json-session`, takes every other `POST` (keeping its body),
/// and answers `DELETE` and `GET` with `status` and a JSON body holding `message`.
async fn json_answers(status: u16, message: Value) -> (Spawned, Arc<Mutex<Vec<Value>>>) {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    let posted = Arc::new(Mutex::new(Vec::new()));
    let answer = move || {
        let body = message.to_string();
        async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response()
        }
    };
    let keep = posted.clone();
    let post = move |axum::Json(req): axum::Json<Value>| {
        let keep = keep.clone();
        async move {
            if req["method"] != "initialize" {
                keep.lock().unwrap().push(req);
                return StatusCode::ACCEPTED.into_response();
            }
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
        }
    };
    let routes = axum::routing::post(post).get(answer.clone()).delete(answer);
    let up = spawn_router(axum::Router::new().route("/mcp", routes))
        .await
        .unwrap();
    (up, posted)
}

#[tokio::test]
async fn a_delete_or_a_get_error_answer_refuses_them_too() {
    for (method, status) in [(reqwest::Method::DELETE, 200), (reqwest::Method::GET, 500)] {
        let (up, posted) = json_answers(status, json!([sampling("s-1"), note("kept")])).await;
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_*")]);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("s", up.url("/mcp"))],
        );
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let init = client
            .post(proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}}))
            .send()
            .await
            .unwrap();
        assert!(init.status().is_success());
        let resp = client
            .request(method.clone(), proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .header("mcp-session-id", "json-session")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), status, "{method}");
        let out = messages(&resp.text().await.unwrap());
        assert_eq!(out, vec![note("kept")], "{method}");
        assert_eq!(
            authorizer.refused_requests(),
            vec![UpstreamRequestKind::Sampling],
            "{method}"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while posted.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{method}: no answer"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            is_refusal_of(&posted.lock().unwrap()[0], &json!("s-1")),
            "{method}"
        );
    }
}
