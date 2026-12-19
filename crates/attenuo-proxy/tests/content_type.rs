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
    answer_to("initialize", content_type, body).await.1
}

/// `method` (with id 1, or as a notification when it is one) answered `200` with
/// `content_type` and `body`: the status, `Content-Type` and body the agent gets.
async fn answer_to(
    method: &str,
    content_type: &str,
    body: &str,
) -> (u16, (Option<String>, String)) {
    let fake = FakeMcpServer::new(&["read_file"]);
    fake.set_answer(method, Some((content_type, body)));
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
        .json(&if method.starts_with("notifications/") {
            json!({"jsonrpc": "2.0", "method": method})
        } else {
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}})
        })
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    (status, (ct, resp.text().await.unwrap()))
}

const ODD: [&str; 4] = [
    "application/x; a=text/event-stream",
    "text/event-streams",
    "application/jsonx",
    "text/plain; charset=utf-8",
];

/// An upstream's odd type that names `text/event-stream` in a parameter, with a body in the
/// shape of the proxy's stream-end event, as the error answer to a `GET`: the proxy did not
/// read it as SSE, so it can label nothing in it. The agent gets the status with no body, as
/// `application/octet-stream`, never under the upstream's own type.
#[tokio::test]
async fn an_odd_content_type_reaches_the_agent_as_octet_stream() {
    let body = format!("data: {}\n\n", stream_end_lookalike());
    for odd in ODD {
        let upstream = axum::Router::new().route(
            "/mcp",
            axum::routing::get({
                let body = body.clone();
                move || async move {
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        [(axum::http::header::CONTENT_TYPE, odd)],
                        body,
                    )
                }
            }),
        );
        let up = spawn_router(upstream).await.unwrap();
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
            .get(proxy.url("/mcp/s"))
            .bearer_auth("t")
            .header("accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{odd}");
        let ct = resp
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned());
        assert_eq!(ct.as_deref(), Some("application/octet-stream"), "{odd}");
        assert_eq!(
            resp.text().await.unwrap(),
            "",
            "{odd}: a body the proxy cannot read is not relayed"
        );
    }
}

/// A `POST` that carried only a notification gets no body at all, whatever the upstream sent:
/// no client reads one.
#[tokio::test]
async fn a_notification_gets_no_body() {
    let body = format!("data: {}\n\n", stream_end_lookalike());
    for ct in ODD.iter().chain(&["application/json", "text/event-stream"]) {
        let (status, (_, got)) = answer_to("notifications/initialized", ct, &body).await;
        assert_eq!((status, got.as_str()), (200, ""), "{ct}");
    }
}

/// The same body as the answer to a request: the proxy cannot read it for answers, so it is
/// not relayed at all, and the agent gets the proxy's own `502`.
#[tokio::test]
async fn an_odd_content_type_to_a_request_is_not_relayed() {
    let body = format!("data: {}\n\n", stream_end_lookalike());
    for method in ["initialize", "ping"] {
        for odd in ODD {
            let (status, (ct, got)) = answer_to(method, odd, &body).await;
            assert_eq!(status, 502, "{method} {odd}: {got}");
            assert_eq!(ct.as_deref(), Some("application/json"), "{method} {odd}");
            assert!(
                got.contains("upstream_invalid_response"),
                "{method} {odd}: {got}"
            );
            assert!(!got.contains("lease_revoked"), "{method} {odd}: {got}");
        }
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
