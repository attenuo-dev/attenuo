//! An answer the upstream writes in the body of an earlier `POST` that is still open when a
//! later call or list request is remembered: the client routes it by id, so it must be
//! labelled and recorded (a call) or filtered (a list) like an answer in any other body,
//! though nothing was awaited when that earlier body's headers arrived. The connector's side
//! is in `attenuo-cli`'s `tests/connect.rs`.

use std::sync::Arc;
use std::time::Duration;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ListFilterMode, ProxyConfig, UpstreamConfig};
use serde_json::{json, Value};

const BEARER: &str = "t";
const SSE: &str = "text/event-stream";
const JSON: &str = "application/json";

struct Harness {
    _upstream_task: Spawned,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
    upstream: FakeMcpServer,
    session: String,
}

impl Harness {
    async fn start(media: &str) -> Self {
        Self::start_with(media, "read_*", ListFilterMode::Capabilities).await
    }

    /// With the token's capability `tool` at `s`, and `delete_repo` hidden by the list screen
    /// when `mode` is [`ListFilterMode::Policy`].
    async fn start_with(media: &str, tool: &str, mode: ListFilterMode) -> Self {
        let upstream = FakeMcpServer::new(&["read_file", "delete_repo"]).with_held_ping(media);
        let upstream_task = upstream.spawn().await.unwrap();
        let chain = test_chain("user:a", "agent:a", [Capability::new("s", tool)]);
        let authorizer = Arc::new(
            StaticAuthorizer::new()
                .with_chain(BEARER, chain)
                .with_hidden_tools(&["delete_repo"]),
        );
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new("s", upstream_task.url("/mcp"))],
        )
        .with_list_filter(mode);
        let proxy = spawn_router(router(config, authorizer.clone()))
            .await
            .unwrap();
        let mut h = Self {
            _upstream_task: upstream_task,
            proxy,
            authorizer,
            upstream,
            session: String::new(),
        };
        let init = h
            .post(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}}))
            .await;
        h.session = init.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        h.post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        h
    }

    fn request(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut req = reqwest::Client::new()
            .post(self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .json(body);
        if !self.session.is_empty() {
            req = req.header("mcp-session-id", &self.session);
        }
        req
    }

    async fn post(&self, body: Value) -> reqwest::Response {
        self.request(&body).send().await.unwrap()
    }

    /// Send a `ping` the upstream holds open; return once the upstream has it (and, for SSE,
    /// once its headers are relayed), with the task that reads its whole body.
    async fn held_ping(&self, media: &str) -> tokio::task::JoinHandle<String> {
        let req = self.request(&json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}));
        let (headers_tx, headers_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let resp = req.send().await.unwrap();
            let _ = headers_tx.send(resp.status().as_u16());
            resp.text().await.unwrap()
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !self.upstream.recorded_methods().iter().any(|m| m == "ping") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the upstream never got the ping"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if media == SSE {
            let status = tokio::time::timeout_at(deadline, headers_rx)
                .await
                .expect("the held ping's headers")
                .unwrap();
            assert_eq!(status, 200);
        }
        task
    }
}

/// Every JSON-RPC message of a body, JSON (one message or a batch) or SSE.
fn messages(body: &str) -> Vec<Value> {
    let values: Vec<Value> = if body.trim_start().starts_with(['{', '[']) {
        vec![serde_json::from_str(body).unwrap()]
    } else {
        body.lines()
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

async fn body_of(task: tokio::task::JoinHandle<String>) -> String {
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the held body ends")
        .unwrap()
}

/// A call remembered while an earlier `POST`'s body is open, answered in that body: the
/// answer is recorded before it is relayed.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_answered_in_an_earlier_open_body_is_labelled() {
    for media in [SSE, JSON] {
        let h = Harness::start(media).await;
        let held = h.held_ping(media).await;
        let resp = h
            .post(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": "read_file", "arguments": {"path": "a"}}}))
            .await;
        assert_eq!(resp.status(), 202, "{media}");
        let body = body_of(held).await;
        let answer = messages(&body)
            .into_iter()
            .find(|m| m["id"] == 7)
            .unwrap_or_else(|| panic!("{media}: no answer to call 7: {body}"));
        assert!(answer["result"].is_object(), "{media}: {answer}");
        let recorded = h.authorizer.recorded_results();
        assert_eq!(recorded.len(), 1, "{media}: the answer is recorded: {body}");
        assert_eq!(recorded[0].call.tool, "read_file", "{media}");
    }
}

/// A list request remembered while an earlier `POST`'s body is open, answered in that body:
/// the list is filtered by the token's capabilities, and screened under
/// `list_filter = "policy"`.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_answered_in_an_earlier_open_body_is_filtered() {
    let modes = [
        ("read_*", ListFilterMode::Capabilities),
        ("*", ListFilterMode::Policy),
    ];
    for (media, (tool, mode)) in [SSE, JSON]
        .into_iter()
        .flat_map(|m| modes.into_iter().map(move |x| (m, x)))
    {
        let h = Harness::start_with(media, tool, mode).await;
        let held = h.held_ping(media).await;
        let resp = h
            .post(json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list"}))
            .await;
        assert_eq!(resp.status(), 202, "{media}");
        let body = body_of(held).await;
        let answer = messages(&body)
            .into_iter()
            .find(|m| m["id"] == 8)
            .unwrap_or_else(|| panic!("{media}: no answer to list 8: {body}"));
        let tools: Vec<&str> = answer["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{media}: {answer}"))
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(tools, ["read_file"], "{media} {tool}: the list is filtered");
    }
}
