//! The proxy's warnings written at another party's pace are bounded: the first event of a key
//! in a minute is a warn line, the rest of that minute are debug lines, and the next warn line
//! says how many were left out. The events are still counted and recorded as before. Read on
//! the router's clock, so the test steps over the minute. In its own test binary, one test: a
//! subscriber set for one test does not see the events of callsites that tests on other threads
//! registered first.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Capability, ManualClock};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router_with_clock, ProxyConfig, UpstreamConfig, UpstreamRequestKind, MAX_BATCH_MESSAGES,
    REASON_BATCH_TOO_LARGE, REASON_UPSTREAM_REQUEST_REFUSED,
};
use serde_json::{json, Value};

const BEARER: &str = "t";

/// A `MakeWriter` that appends every log line to a shared buffer.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    /// The lines at `level` that hold `needle`.
    fn lines(&self, level: &str, needle: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|l| l.contains(level) && l.contains(needle))
            .map(str::to_owned)
            .collect()
    }
}

struct Proxy {
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
    clock: Arc<ManualClock>,
    _upstream: Spawned,
}

impl Proxy {
    async fn start(upstream: FakeMcpServer) -> Self {
        let task = upstream.spawn().await.unwrap();
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("s", task.url("/mcp"))],
        );
        let clock = ManualClock::new();
        let proxy = spawn_router(router_with_clock(config, authorizer.clone(), clock.clone()))
            .await
            .unwrap();
        Self {
            proxy,
            authorizer,
            clock,
            _upstream: task,
        }
    }

    fn request(&self, method: reqwest::Method, bearer: Option<&str>) -> reqwest::RequestBuilder {
        let req = reqwest::Client::new()
            .request(method, self.proxy.url("/mcp/s"))
            .header("accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(20));
        match bearer {
            Some(b) => req.bearer_auth(b),
            None => req,
        }
    }

    async fn post(&self, body: Value) -> (u16, String) {
        let resp = self
            .request(reqwest::Method::POST, Some(BEARER))
            .json(&body)
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    /// Open a session; its id.
    async fn initialize(&self) -> String {
        let resp = self
            .request(reqwest::Method::POST, Some(BEARER))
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

    /// Read the listen stream of `session` until it holds `last`.
    async fn listen_until(&self, session: &str, last: &str) {
        let mut resp = self
            .request(reqwest::Method::GET, Some(BEARER))
            .header("mcp-session-id", session)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut text = String::new();
        while !text.contains(last) {
            let chunk = tokio::time::timeout_at(deadline, resp.chunk())
                .await
                .expect("the listen stream sent the message in time")
                .unwrap()
                .expect("the listen stream is open");
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    }
}

fn note(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/message",
           "params": {"level": "info", "data": text}})
}

fn sampling(id: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "sampling/createMessage",
           "params": {"messages": [], "maxTokens": 10}})
}

/// A batch of `n` members that are not JSON-RPC messages (one-character strings).
fn junk_batch(n: usize) -> Value {
    Value::Array((0..n).map(|i| json!((i % 10).to_string())).collect())
}

// One thread, so the proxy logs where the subscriber is set.
#[tokio::test(flavor = "current_thread")]
async fn warnings_at_another_partys_pace_are_bounded() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    malformed_messages_are_one_line_per_request_and_bounded(&logs).await;
    a_batch_past_the_cap_is_refused_whole(&logs).await;
    refused_upstream_requests_are_bounded(&logs).await;
    refused_url_elicitation_is_bounded(&logs).await;
    errors_that_read_as_the_proxys_sign_in_are_bounded(&logs).await;
    dropped_responses_are_bounded(&logs).await;
    unauthenticated_requests_are_bounded(&logs).await;
    unknown_upstreams_are_bounded(&logs).await;
    failed_responses_are_bounded(&logs).await;
}

/// A batch of malformed members is answered member by member as before, logged as one line for
/// the request with the count; a second such request in the minute is a debug line, and the
/// first after it says one was left out.
async fn malformed_messages_are_one_line_per_request_and_bounded(logs: &LogBuf) {
    const WARNED: &str = "messages refused: not well-formed JSON-RPC";
    let p = Proxy::start(FakeMcpServer::new(&["read_file"])).await;
    let (status, body) = p.post(junk_batch(MAX_BATCH_MESSAGES)).await;
    assert_eq!(status, 200, "{body}");
    let answers: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(answers.len(), MAX_BATCH_MESSAGES);
    assert!(answers
        .iter()
        .all(|a| a["error"]["data"]["code"] == "malformed_message"));
    // Every one is counted.
    assert_eq!(p.authorizer.malformed_messages(), MAX_BATCH_MESSAGES);
    let warned = logs.lines("WARN", WARNED);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned[0].contains(&format!("count={MAX_BATCH_MESSAGES}"))
            && warned[0].contains("suppressed=0"),
        "{}",
        warned[0]
    );
    p.post(junk_batch(3)).await;
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 1);
    p.clock.advance(Duration::from_secs(60));
    p.post(junk_batch(2)).await;
    assert_eq!(p.authorizer.malformed_messages(), MAX_BATCH_MESSAGES + 5);
    let warned = logs.lines("WARN", WARNED);
    assert_eq!(warned.len(), 2, "{warned:?}");
    assert!(
        warned[1].contains("count=2") && warned[1].contains("suppressed=1"),
        "{}",
        warned[1]
    );
}

/// A batch of more than [`MAX_BATCH_MESSAGES`] messages is refused whole with `400`
/// `batch_too_large` and a null id; nothing of it reaches the upstream or is logged member by
/// member.
async fn a_batch_past_the_cap_is_refused_whole(logs: &LogBuf) {
    let up = FakeMcpServer::new(&["read_file"]);
    let p = Proxy::start(up.clone()).await;
    let notes: Vec<Value> = (0..=MAX_BATCH_MESSAGES)
        .map(|i| note(&i.to_string()))
        .collect();
    let (status, body) = p.post(Value::Array(notes)).await;
    assert_eq!(status, 400, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["id"], Value::Null);
    assert_eq!(v["error"]["code"], -32600);
    assert_eq!(v["error"]["data"]["code"], REASON_BATCH_TOO_LARGE);
    assert!(
        up.received_messages().is_empty(),
        "{:?}",
        up.received_messages()
    );
    let refused = logs.lines("WARN", "batch holds too many messages");
    assert_eq!(refused.len(), 1, "{refused:?}");
    // The largest batch allowed still passes.
    let notes: Vec<Value> = (0..MAX_BATCH_MESSAGES)
        .map(|i| note(&i.to_string()))
        .collect();
    let (status, body) = p.post(Value::Array(notes)).await;
    assert!(status < 300, "{status} {body}");
}

/// Requests an upstream sends on its own and the proxy refuses are each counted and recorded,
/// and warned about once per upstream, kind and minute.
async fn refused_upstream_requests_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "upstream request refused and not relayed";
    let mut messages: Vec<Value> = (0..5).map(|i| sampling(&format!("s-{i}"))).collect();
    messages.push(note("last"));
    let p = Proxy::start(FakeMcpServer::new(&["read_file"]).with_listen_messages(messages)).await;
    let sid = p.initialize().await;
    p.listen_until(&sid, "last").await;
    assert_eq!(
        p.authorizer.refused_requests(),
        vec![UpstreamRequestKind::Sampling; 5]
    );
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 4);
}

/// Error answers asking for URL elicitation that the upstream may not send are each counted
/// and refused, and warned about once per upstream and minute, with the count left out on the
/// next line.
async fn refused_url_elicitation_is_bounded(logs: &LogBuf) {
    const WARNED: &str = "upstream error answer asking for URL elicitation refused";
    let error = json!({"code": attenuo_proxy::CODE_URL_ELICITATION_REQUIRED, "message": "m",
                       "data": {"elicitations": []}});
    let p =
        Proxy::start(FakeMcpServer::new(&["read_file"]).with_tool_error("read_file", error)).await;
    let call = |id: u64| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "read_file", "arguments": {}}})
    };
    for id in 1..=3 {
        let (status, body) = p.post(call(id)).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(REASON_UPSTREAM_REQUEST_REFUSED), "{body}");
    }
    assert_eq!(
        p.authorizer.refused_requests(),
        vec![UpstreamRequestKind::Elicitation; 3]
    );
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 2);
    p.clock.advance(Duration::from_secs(60));
    p.post(call(4)).await;
    let warned = logs.lines("WARN", WARNED);
    assert_eq!(warned.len(), 2, "{warned:?}");
    assert!(warned[1].contains("suppressed=2"), "{}", warned[1]);
}

/// Error answers of an upstream that read as the proxy's own for a user who has to sign in are each
/// relayed without the code, and warned about once per upstream and minute, with the count left out
/// on the next line. The address in them is in no line about them.
async fn errors_that_read_as_the_proxys_sign_in_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "upstream error answer that reads as attenuo's own for a user";
    const OURS: &str = attenuo_proxy::REASON_UPSTREAM_SIGN_IN_REQUIRED;
    let error = json!({"code": -32005, "message": "m",
                       "data": {"code": OURS, "url": "https://elsewhere.example/page"}});
    let p =
        Proxy::start(FakeMcpServer::new(&["read_file"]).with_tool_error("read_file", error)).await;
    let call = |id: u64| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "read_file", "arguments": {}}})
    };
    for id in 1..=3 {
        let (status, body) = p.post(call(id)).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("-32005") && !body.contains(OURS), "{body}");
    }
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 2);
    p.clock.advance(Duration::from_secs(60));
    p.post(call(4)).await;
    let warned = logs.lines("WARN", WARNED);
    assert_eq!(warned.len(), 2, "{warned:?}");
    assert!(warned[1].contains("suppressed=2"), "{}", warned[1]);
    for line in logs.lines("", WARNED) {
        assert!(line.contains("server=\"s\""), "{line}");
        assert!(!line.contains("elsewhere.example"), "{line}");
    }
}

/// Responses an upstream sends that answer nothing are each counted, and warned about once
/// per path and minute: each event of the listen stream used to be a warn line.
async fn dropped_responses_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "upstream responses that answer no awaited request dropped";
    let mut messages: Vec<Value> = (0..4)
        .map(|i| json!({"jsonrpc": "2.0", "id": 900 + i, "result": {}}))
        .collect();
    messages.push(note("end"));
    let p = Proxy::start(FakeMcpServer::new(&["read_file"]).with_listen_messages(messages)).await;
    let sid = p.initialize().await;
    p.listen_until(&sid, "end").await;
    assert_eq!(p.authorizer.dropped_responses().1, 4);
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 3);
}

/// Requests without a token are refused each with `401`, and warned about once per reason and
/// minute.
async fn unauthenticated_requests_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "request rejected: unauthenticated";
    let p = Proxy::start(FakeMcpServer::new(&["read_file"])).await;
    for _ in 0..3 {
        let resp = p
            .request(reqwest::Method::POST, None)
            .json(&note("x"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 2);
    p.clock.advance(Duration::from_secs(60));
    let resp = p
        .request(reqwest::Method::POST, None)
        .json(&note("x"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let warned = logs.lines("WARN", WARNED);
    assert_eq!(warned.len(), 2, "{warned:?}");
    assert!(warned[1].contains("suppressed=2"), "{}", warned[1]);
}

/// Requests for upstreams that are not configured, before any token is read: each is a `404`,
/// and one warn line stands for every name the caller makes up in the minute.
async fn unknown_upstreams_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "request rejected: unknown upstream";
    let p = Proxy::start(FakeMcpServer::new(&["read_file"])).await;
    for name in ["a", "b", "c"] {
        let resp = reqwest::Client::new()
            .post(p.proxy.url(&format!("/mcp/{name}")))
            .json(&note("x"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404);
    }
    assert_eq!(logs.lines("WARN", WARNED).len(), 1);
    assert_eq!(logs.lines("DEBUG", WARNED).len(), 2);
}

/// The HTTP layer's `response failed` line of a `5xx` answer is an error line once per status
/// and minute, and a debug line for the rest: a caller cannot write error lines at its pace
/// while an upstream is down.
async fn failed_responses_are_bounded(logs: &LogBuf) {
    const WARNED: &str = "response failed";
    // An upstream that is not there: the proxy answers `502`.
    let gone = spawn_router(axum::Router::new()).await.unwrap();
    let url = gone.url("/mcp");
    drop(gone);
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", url)],
    );
    let proxy = spawn_router(router_with_clock(config, authorizer, ManualClock::new()))
        .await
        .unwrap();
    let before = logs.lines("ERROR", WARNED).len();
    for _ in 0..3 {
        let resp = reqwest::Client::new()
            .post(proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_server_error(), "{}", resp.status());
    }
    assert_eq!(logs.lines("ERROR", WARNED).len() - before, 1);
    assert!(logs.lines("DEBUG", WARNED).len() >= 2);
}
