//! ADR-0049: an upstream without a credential on a loopback host is reached directly, whatever
//! `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` say, and one on another host through the proxy they
//! name. One test in its own binary, because the variables hold for the whole process. Upstreams
//! with a credential are in `upstream_credential_env_proxy.rs`.

mod env_proxy;

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use axum::http::header::LOCATION;
use axum::routing::post;
use axum::Router;
use env_proxy::EnvProxy;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

const TOKEN: &str = "agent-token";

/// An upstream that answers every `POST` with a redirect to `to`.
fn redirect(to: &'static str) -> Router {
    let answer = move || async move { (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, to)]) };
    Router::new().route("/mcp", post(answer))
}

#[tokio::test]
async fn an_upstream_on_loopback_is_reached_directly() {
    let env = EnvProxy::start().await;

    let fake = FakeMcpServer::new(&["read_file"])
        .with_listen_stream(true)
        .with_fresh_session_ids(true);
    let up = fake.spawn().await.unwrap();
    let port = up.addr.port();
    let to_http = spawn_router(redirect("http://other.test/mcp"))
        .await
        .unwrap();
    let to_https = spawn_router(redirect("https://other.test/mcp"))
        .await
        .unwrap();

    let upstreams = [
        ("ip", up.url("/mcp")),
        ("name", format!("http://localhost:{port}/mcp")),
        ("short", format!("http://127.1:{port}/mcp")),
        // Nothing may listen on `[::1]`, so only the proxy is looked at. The fake speaks no TLS,
        // so that connection fails.
        ("v6", format!("http://[::1]:{port}/mcp")),
        ("tls", format!("https://localhost:{port}/mcp")),
        ("to_http", to_http.url("/mcp")),
        ("to_https", to_https.url("/mcp")),
        ("other", "http://upstream.test/mcp".to_owned()),
        ("other_tls", "https://upstream.test/mcp".to_owned()),
        ("dot", format!("http://localhost.:{port}/mcp")),
    ];
    let caps = upstreams.each_ref().map(|(n, _)| Capability::new(*n, "*"));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        upstreams.map(|(n, url)| UpstreamConfig::new(n, url)).into(),
    );
    let auth = Arc::new(
        StaticAuthorizer::new().with_chain(TOKEN, test_chain("user:alice", "agent:a", caps)),
    );
    let proxy = spawn_router(router(config.clone(), auth.clone()))
        .await
        .unwrap();
    // The test's own client talks to attenuo's proxy directly.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let request_at = |proxy: &Spawned, method: Method, server: &str| {
        client
            .request(method, proxy.url(&format!("/mcp/{server}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(TOKEN)
    };
    let request = |method: Method, server: &str| request_at(&proxy, method, server);
    let tool_call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "read_file", "arguments": {}}});
    let call = |server: &str| request(Method::POST, server).json(&tool_call).send();
    let none = Vec::<String>::new();

    // A call, `initialize`, the listen stream and `DELETE`.
    for server in ["ip", "name", "short"] {
        let before = fake.recorded_requests().len();
        let resp = call(server).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{server}");
        let v: Value = resp.json().await.unwrap();
        assert!(v["result"].is_object(), "{server}: {v}");
        let init = json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}});
        let init = request(Method::POST, server).json(&init);
        let resp = init.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{server}");
        let session = resp.headers()["mcp-session-id"].clone();
        for method in [Method::GET, Method::DELETE] {
            let next = request(method.clone(), server).header("mcp-session-id", &session);
            let resp = next.send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{server} {method}");
        }
        let requests = fake.recorded_requests().split_off(before);
        let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(methods, ["POST", "POST", "GET", "DELETE"], "{server}");
        assert_eq!(env.seen(), none, "{server}");
    }
    call("v6").await.unwrap();
    assert_eq!(env.seen(), none);
    let resp = call("tls").await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["data"]["reason"], "upstream_unreachable", "{v}");
    assert_eq!(env.seen(), none);

    // A redirect is given to the agent without its `Location`, and not followed.
    for server in ["to_http", "to_https"] {
        let resp = call(server).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT, "{server}");
        assert!(!resp.headers().contains_key(LOCATION), "{server}");
        assert_eq!(env.seen(), none, "{server}");
    }

    // Any other host is reached through the environment's proxy, a name that only looks like
    // loopback included.
    let before = fake.recorded_requests().len();
    for (server, asked) in [
        ("other", "POST http://upstream.test/mcp".to_owned()),
        ("other_tls", "CONNECT upstream.test:443".to_owned()),
        ("dot", format!("POST http://localhost.:{port}/mcp")),
    ] {
        let resp = call(server).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{server}");
        assert_eq!(env.seen(), [asked], "{server}");
    }
    assert_eq!(fake.recorded_requests().len(), before);

    // A host that `NO_PROXY` names, when the proxy is built, is reached directly as well.
    std::env::set_var("NO_PROXY", "upstream.test");
    let proxy = spawn_router(router(config, auth)).await.unwrap();
    for (server, asked) in [
        ("other", none),
        ("dot", vec![format!("POST http://localhost.:{port}/mcp")]),
    ] {
        let call = request_at(&proxy, Method::POST, server).json(&tool_call);
        call.send().await.unwrap();
        assert_eq!(env.seen(), asked, "{server}");
    }
}
