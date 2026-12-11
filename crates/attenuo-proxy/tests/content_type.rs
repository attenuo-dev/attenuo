//! The `Content-Type` that reaches the agent is one the proxy chose: the bare
//! `application/json` or `text/event-stream` of an answer whose media type is exactly one of
//! those, and `application/octet-stream` for any other, so that a body the proxy did not
//! screen as SSE never reaches a client under a type it could read as SSE.

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::testing::{
    spawn_router, stream_end_lookalike, test_chain, FakeMcpServer, StaticAuthorizer,
};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use serde_json::json;

/// `initialize` answered with `content_type` and `body`: the `Content-Type` and body the
/// agent gets.
async fn answer_with(content_type: &str, body: &str) -> (Option<String>, String) {
    let fake = FakeMcpServer::new(&["read_file"]).with_initialize_answer(content_type, body);
    let up = fake.spawn().await.unwrap();
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "t",
        test_chain("user:a", "agent:a", [Capability::new("s", "*")]),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    );
    let proxy = spawn_router(router(cfg, authorizer)).await.unwrap();
    let resp = reqwest::Client::new()
        .post(proxy.url("/mcp/s"))
        .bearer_auth("t")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .send()
        .await
        .unwrap();
    let ct = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    (ct, resp.text().await.unwrap())
}

/// An upstream's odd type that names `text/event-stream` in a parameter, with a body in the
/// shape of the proxy's stream-end event: the proxy did not read it as SSE, so the agent gets
/// it as `application/octet-stream`, never under the upstream's own type.
#[tokio::test]
async fn an_odd_content_type_reaches_the_agent_as_octet_stream() {
    let body = format!("data: {}\n\n", stream_end_lookalike());
    for odd in [
        "application/x; a=text/event-stream",
        "text/event-streams",
        "application/jsonx",
        "text/plain; charset=utf-8",
    ] {
        let (ct, got) = answer_with(odd, &body).await;
        assert_eq!(ct.as_deref(), Some("application/octet-stream"), "{odd}");
        assert_eq!(got, body, "{odd}: the body is relayed as it came");
    }
}

/// JSON and SSE keep their bare media type, whatever the case and the parameters.
#[tokio::test]
async fn json_and_sse_keep_their_bare_media_type() {
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
    let (ct, _) = answer_with("Application/JSON; charset=latin1", &result.to_string()).await;
    assert_eq!(ct.as_deref(), Some("application/json"));
    let (ct, got) = answer_with(
        " text/event-stream;charset=utf-8",
        &format!("event: message\ndata: {result}\n\n"),
    )
    .await;
    assert_eq!(ct.as_deref(), Some("text/event-stream"));
    assert!(got.contains("\"result\""), "{got}");
}

/// An answer with no `Content-Type` (the `202` to a notification) reaches the agent with none:
/// the proxy names a type only for a body that has one.
#[tokio::test]
async fn an_answer_with_no_content_type_keeps_none() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        "t",
        test_chain("user:a", "agent:a", [Capability::new("s", "*")]),
    ));
    let cfg = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", up.url("/mcp"))],
    );
    let proxy = spawn_router(router(cfg, authorizer)).await.unwrap();
    let resp = reqwest::Client::new()
        .post(proxy.url("/mcp/s"))
        .bearer_auth("t")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    assert_eq!(resp.headers().get("content-type"), None);
}
