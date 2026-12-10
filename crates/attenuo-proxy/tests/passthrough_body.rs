//! Nothing decides on the body of a `GET` (the listen stream; `HEAD` goes to the same handler)
//! or a `DELETE` (the session end). The proxy sends none to the upstream on these methods and
//! refuses a request that carries one, at `/mcp/{server}` and at the gateway route.

use std::sync::{Arc, Mutex};

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ExtAuthzRoute, ProxyConfig, UpstreamConfig};
use axum::body::Bytes;
use axum::http::Method;
use serde_json::Value;

const BEARER: &str = "t";
const GATEWAY_SECRET: &str = "gateway-test-secret";

/// The method and body length of each request the upstream received.
type Seen = Arc<Mutex<Vec<(String, usize)>>>;

async fn start() -> (Spawned, Spawned, Seen) {
    let seen: Seen = Arc::default();
    let record = seen.clone();
    let upstream = axum::Router::new().route(
        "/mcp",
        axum::routing::any(move |method: Method, body: Bytes| {
            record
                .lock()
                .unwrap()
                .push((method.to_string(), body.len()));
            async move {
                if method == Method::GET || method == Method::HEAD {
                    ([("content-type", "text/event-stream")], String::new())
                } else {
                    ([("content-type", "application/json")], String::new())
                }
            }
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    )
    .with_ext_authz(vec![ExtAuthzRoute {
        server: "s".into(),
        secret_sha256: attenuo_core::digest::sha256_bytes(GATEWAY_SECRET.as_bytes()),
        dpop_url: None,
    }]);
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    (up, proxy, seen)
}

#[tokio::test]
async fn a_get_head_or_delete_with_a_body_is_refused_and_none_is_sent() {
    let (_up, proxy, seen) = start().await;
    let client = reqwest::Client::new();
    let methods = [Method::GET, Method::HEAD, Method::DELETE];
    for method in &methods {
        let resp = client
            .request(method.clone(), proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{method}");
        if *method != Method::HEAD {
            let v: Value = resp.json().await.unwrap();
            assert_eq!(v["error"]["code"], -32600, "{method}: {v}");
            assert_eq!(
                v["error"]["data"]["code"], "invalid_request",
                "{method}: {v}"
            );
        }
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
    // Without a body each goes on, and with none.
    for method in &methods {
        let resp = client
            .request(method.clone(), proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{method}: {}", resp.status());
    }
    let seen = seen.lock().unwrap();
    let got: Vec<(&str, usize)> = seen.iter().map(|(m, n)| (m.as_str(), *n)).collect();
    assert_eq!(got, [("GET", 0), ("HEAD", 0), ("DELETE", 0)]);
}

#[tokio::test]
async fn the_gateway_route_refuses_a_get_or_delete_with_a_body() {
    let (_up, proxy, _seen) = start().await;
    let client = reqwest::Client::new();
    for method in [Method::GET, Method::DELETE] {
        let ask = |body: &'static str| {
            client
                .request(method.clone(), proxy.url("/ext-authz/v1/mcp/s"))
                .bearer_auth(BEARER)
                .header("x-attenuo-gateway-secret", GATEWAY_SECRET)
                .header("x-envoy-auth-partial-body", "false")
                .body(body)
                .send()
        };
        assert_eq!(ask("{}").await.unwrap().status(), 400, "{method}");
        assert_eq!(ask("").await.unwrap().status(), 200, "{method}");
    }
}
