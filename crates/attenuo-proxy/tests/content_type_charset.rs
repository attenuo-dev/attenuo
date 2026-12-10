//! The proxy reads request and response bodies as UTF-8. A `charset` on `Content-Type` must not
//! cross it in either direction: a peer that decodes JSON by the declared charset, as some
//! common body parsers and HTTP clients do, would read other JSON than the proxy decided on or
//! recorded. Nor may an answer with two `Content-Type` headers: the proxy reads one and the
//! client may read the other.

use std::sync::{Arc, Mutex};

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use axum::http::HeaderMap;
use serde_json::json;

const BEARER: &str = "t";

/// The `Content-Type` of each POST the upstream received.
type Seen = Arc<Mutex<Vec<String>>>;

async fn start(content_type: &'static str, body: &'static str) -> (Spawned, Spawned, Seen) {
    let seen: Seen = Arc::default();
    let record = seen.clone();
    let upstream = axum::Router::new().route(
        "/mcp",
        axum::routing::post(move |headers: HeaderMap| {
            let sent = String::from_utf8_lossy(headers["content-type"].as_bytes()).into_owned();
            record.lock().unwrap().push(sent);
            async move { ([("content-type", content_type)], body) }
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_file")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    );
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    (up, proxy, seen)
}

async fn call(proxy: &Spawned, content_type: &str) -> reqwest::Response {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {"path": "/a"}}});
    reqwest::Client::new()
        .post(proxy.url("/mcp/s"))
        .bearer_auth(BEARER)
        .header("content-type", content_type)
        .header("accept", "application/json, text/event-stream")
        .body(call.to_string())
        .send()
        .await
        .unwrap()
}

const RESULT: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

#[tokio::test]
async fn the_agents_charset_does_not_reach_the_upstream() {
    let (_up, proxy, seen) = start("application/json", RESULT).await;
    for sent in [
        "application/json; charset=utf-7",
        "application/json;charset=utf-16le",
        "text/plain; charset=utf-7",
    ] {
        assert_eq!(call(&proxy, sent).await.status(), 200, "{sent}");
    }
    assert_eq!(*seen.lock().unwrap(), ["application/json"; 3]);
}

#[tokio::test]
async fn the_upstreams_charset_does_not_reach_the_agent() {
    for (sent, relayed, body) in [
        (
            "application/json; charset=utf-7",
            "application/json",
            RESULT,
        ),
        (
            "Text/Event-Stream;charset=utf-7",
            "text/event-stream",
            "+AGQ-ata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
        ),
    ] {
        let (_up, proxy, _seen) = start(sent, body).await;
        let resp = call(&proxy, "application/json").await;
        assert_eq!(resp.headers()["content-type"], relayed, "{sent}");
    }
}

/// The method and the `Content-Type` headers of each request the upstream received.
type SeenByMethod = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// The `GET` listen stream and the session `DELETE` are passed through without a decision on
/// a body: the agent's `Content-Type` does not go with them either, nor does a second one, an
/// upper-case one or one with extra parameters on a `POST`.
#[tokio::test]
async fn no_content_type_of_the_agents_reaches_the_upstream_on_any_method() {
    let seen: SeenByMethod = Arc::default();
    let record = seen.clone();
    let upstream = axum::Router::new().route(
        "/mcp",
        axum::routing::any(move |method: axum::http::Method, headers: HeaderMap| {
            let types = headers
                .get_all("content-type")
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .collect();
            record.lock().unwrap().push((method.to_string(), types));
            async move {
                if method == axum::http::Method::GET {
                    ([("content-type", "text/event-stream")], String::new())
                } else {
                    ([("content-type", "application/json")], RESULT.to_string())
                }
            }
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_file")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    );
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    let client = reqwest::Client::new();
    for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
        let resp = client
            .request(method.clone(), proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("content-type", "application/json; charset=utf-7")
            .header("accept", "application/json, text/event-stream")
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{method}: {}", resp.status());
    }
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {"path": "/a"}}});
    for types in [
        &["text/plain", "application/json; charset=utf-7"][..],
        &["APPLICATION/JSON; CHARSET=UTF-7"],
        &["application/json; charset=utf-8; charset=utf-7"],
        &["application/json; boundary=\"; charset=utf-7\""],
    ] {
        let mut req = client
            .post(proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .body(call.to_string());
        for t in types {
            req = req.header("content-type", *t);
        }
        assert_eq!(req.send().await.unwrap().status(), 200, "{types:?}");
    }
    let seen = seen.lock().unwrap();
    let methods: Vec<&str> = seen.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["GET", "DELETE", "POST", "POST", "POST", "POST"]);
    for (method, types) in seen.iter() {
        let want: &[&str] = if method == "POST" {
            &["application/json"]
        } else {
            &[]
        };
        assert_eq!(types, want, "{method}");
    }
}

/// An upstream answer with two `Content-Type` headers is refused with `502`: the proxy would
/// read the first to filter and label it, and the agent might read the second.
#[tokio::test]
async fn an_answer_with_two_content_types_is_refused() {
    let upstream = axum::Router::new().route(
        "/mcp",
        axum::routing::any(|| async {
            axum::response::Response::builder()
                .header("content-type", "text/plain")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(RESULT))
                .unwrap()
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "read_file")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    );
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    let post = call(&proxy, "application/json").await;
    let client = reqwest::Client::new();
    let get = client
        .get(proxy.url("/mcp/s"))
        .bearer_auth(BEARER)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    let delete = client
        .delete(proxy.url("/mcp/s"))
        .bearer_auth(BEARER)
        .send()
        .await
        .unwrap();
    for (what, resp) in [("POST", post), ("GET", get), ("DELETE", delete)] {
        assert_eq!(resp.status(), 502, "{what}");
        assert_eq!(
            resp.headers().get_all("content-type").iter().count(),
            1,
            "{what}"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32005, "{what}");
        assert_eq!(
            body["error"]["data"]["reason"], "upstream_invalid_response",
            "{what}"
        );
    }
}
