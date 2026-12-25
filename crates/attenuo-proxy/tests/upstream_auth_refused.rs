//! An upstream's `401` (and a `407` that reaches the proxy as an answer) is not relayed: the agent gets
//! `502` `upstream_auth_refused`, without the upstream's `WWW-Authenticate` and without its
//! body, on `POST` (buffered JSON, SSE, a streamed body), `GET` and `DELETE`, with and without
//! an upstream credential. A `403` is still relayed. The session stays bound. Over real
//! sockets. Logs: `upstream_auth_refused_logs.rs`.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::jsonrpc::CODE_UPSTREAM;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials, DECISION_ID_HEADER, REASON_UPSTREAM_AUTH_REFUSED,
};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use reqwest::Method;
use serde_json::{json, Value};

const SERVER: &str = "github";
const ALICE: &str = "alice";
/// A word of the upstream's body that must not reach the agent.
const MARKER: &str = "upstream-credential-detail";
const EVIL: &str = "Bearer resource_metadata=\"https://evil.example/x\"";

fn authorizer() -> Arc<StaticAuthorizer> {
    Arc::new(StaticAuthorizer::new().with_chain(
        ALICE,
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
    ))
}

/// The upstream's refusal: `status` with its own challenge and a body of `content_type`.
fn refusal(status: StatusCode, content_type: &str) -> Response {
    let body = match content_type {
        "text/event-stream" => format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": MARKER}})
        ),
        "application/json" => {
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": MARKER}})
                .to_string()
        }
        _ => format!("{MARKER}: the token you sent has expired"),
    };
    (
        status,
        [
            (header::WWW_AUTHENTICATE, EVIL.to_owned()),
            (header::CONTENT_TYPE, content_type.to_owned()),
            (
                header::HeaderName::from_static("mcp-session-id"),
                "up-1".to_owned(),
            ),
        ],
        body,
    )
        .into_response()
}

/// An upstream that answers every request with `status` and a body of `content_type`.
async fn refusing(status: StatusCode, content_type: &'static str) -> Spawned {
    let router = Router::new().route(
        "/mcp",
        any(move || async move { refusal(status, content_type) }),
    );
    spawn_router(router).await.unwrap()
}

fn plain(url: &str) -> ProxyConfig {
    ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, url)],
    )
}

/// A secret for the credential tests, built at run time.
fn secret() -> String {
    format!("refused-test-secret-{}", "z4".repeat(12))
}

fn credentialed(url: &str) -> ProxyConfig {
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(CredentialKind::Bearer, None, &secret(), url).unwrap(),
    );
    ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, url)
            .with_credential(CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"))],
    )
    .with_credentials(credentials)
}

async fn send(
    proxy: &Spawned,
    method: Method,
    session: Option<&str>,
    body: Option<&Value>,
) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .request(method, proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(ALICE);
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    req.send().await.unwrap()
}

/// The `POST` bodies that take each response path of the proxy: an allowed `tools/call` (its
/// answer is labelled: buffered for JSON, framed for SSE), a `tools/list` (filtered), a `ping`
/// (relayed as it comes), a notification and a batch.
fn post_bodies() -> Vec<Value> {
    vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "read_file", "arguments": {"path": "a"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!([{"jsonrpc": "2.0", "id": 4, "method": "ping"},
               {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "b"}}}]),
    ]
}

/// The agent's answer is the `502`, with no challenge, no upstream header or body.
async fn assert_refused(resp: reqwest::Response, what: &str) {
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{what}");
    assert!(
        resp.headers().get(header::WWW_AUTHENTICATE).is_none(),
        "{what}: {:?}",
        resp.headers()
    );
    assert!(resp.headers().get("mcp-session-id").is_none(), "{what}");
    let text = resp.text().await.unwrap();
    assert!(!text.contains(MARKER), "{what}: {text}");
    assert!(!text.contains("evil.example"), "{what}: {text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"]["code"], CODE_UPSTREAM, "{what}: {body}");
    assert_eq!(
        body["error"]["data"]["code"], REASON_UPSTREAM_AUTH_REFUSED,
        "{what}: {body}"
    );
    assert_eq!(
        body["error"]["data"]["reason"], REASON_UPSTREAM_AUTH_REFUSED,
        "{what}: {body}"
    );
}

async fn every_path_is_refused(config: impl Fn(&str) -> ProxyConfig, status: StatusCode) {
    for content_type in ["application/json", "text/event-stream", "text/plain"] {
        let up = refusing(status, content_type).await;
        let proxy = spawn_router(router(config(&up.url("/mcp")), authorizer()))
            .await
            .unwrap();
        for body in post_bodies() {
            let what = format!("{status} {content_type} POST {body}");
            let resp = send(&proxy, Method::POST, None, Some(&body)).await;
            // A request with an allowed call names its decision; one without names none.
            let decided = body.to_string().contains("tools/call");
            assert_eq!(
                resp.headers().contains_key(DECISION_ID_HEADER),
                decided,
                "{what}"
            );
            assert_refused(resp, &what).await;
        }
        for method in [Method::GET, Method::DELETE] {
            let what = format!("{status} {content_type} {method}");
            assert_refused(send(&proxy, method, None, None).await, &what).await;
        }
    }
}

#[tokio::test]
async fn an_upstream_401_is_a_502_on_every_path() {
    every_path_is_refused(plain, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn an_upstream_401_is_a_502_on_every_path_with_a_credential() {
    every_path_is_refused(credentialed, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn a_407_on_the_way_is_a_502_too() {
    every_path_is_refused(plain, StatusCode::PROXY_AUTHENTICATION_REQUIRED).await;
}

/// A `403` is the upstream's answer to a request it could authenticate: relayed, as before,
/// without its challenge. The error in it has no id, so of the answer to a `GET` or a `DELETE`,
/// which carry no request, only the status is relayed.
#[tokio::test]
async fn an_upstream_403_is_still_relayed_without_its_challenge() {
    let up = refusing(StatusCode::FORBIDDEN, "application/json").await;
    let proxy = spawn_router(router(plain(&up.url("/mcp")), authorizer()))
        .await
        .unwrap();
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    for (method, body) in [
        (Method::POST, Some(&ping)),
        (Method::GET, None),
        (Method::DELETE, None),
    ] {
        let resp = send(&proxy, method.clone(), None, body).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method}");
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none());
        let text = resp.text().await.unwrap();
        assert_eq!(text.contains(MARKER), method == Method::POST, "{method}");
    }
}

/// The proxy's session state is kept: a session bound before the upstream starts refusing is
/// still the caller's after a refused `POST` and `GET`. A refused `DELETE` releases the
/// proxy's binding all the same: the client is done with the session, whatever the upstream
/// answers.
#[tokio::test]
async fn a_refusal_keeps_the_session() {
    let fake = FakeMcpServer::new(&["read_file"]).with_session_id("sess-1");
    // 0: answer normally; otherwise answer with that status.
    let refuse = Arc::new(AtomicU16::new(0));
    let flag = refuse.clone();
    let upstream = fake.router().layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let flag = flag.clone();
            async move {
                match flag.load(Ordering::SeqCst) {
                    0 => next.run(req).await,
                    s => refusal(StatusCode::from_u16(s).unwrap(), "application/json"),
                }
            }
        },
    ));
    let up = spawn_router(upstream).await.unwrap();
    let proxy = spawn_router(router(plain(&up.url("/mcp")), authorizer()))
        .await
        .unwrap();

    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let resp = send(&proxy, Method::POST, None, Some(&init)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["mcp-session-id"], "sess-1");

    refuse.store(401, Ordering::SeqCst);
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    assert_refused(
        send(&proxy, Method::POST, Some("sess-1"), Some(&ping)).await,
        "POST",
    )
    .await;
    assert_refused(send(&proxy, Method::GET, Some("sess-1"), None).await, "GET").await;

    // The session id the refusals carried (`up-1`) was not bound from any of them: it is
    // unknown to the proxy.
    for method in [Method::POST, Method::GET, Method::DELETE] {
        let body = (method == Method::POST).then(|| ping.clone());
        let resp = send(&proxy, method.clone(), Some("up-1"), body.as_ref()).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(
            v["error"]["data"]["code"], "session_unknown",
            "{method}: {v}"
        );
    }

    // The upstream accepts again: the session is still bound to the caller (an unknown one
    // would be `404`).
    refuse.store(0, Ordering::SeqCst);
    // The refused ping was left behind: the upstream that answered `401` may still answer it
    // on the listen stream. It waits for no call, so a new request with its id takes its
    // place and is sent.
    let resp = send(&proxy, Method::POST, Some("sess-1"), Some(&ping)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    let resp = send(&proxy, Method::POST, Some("sess-1"), Some(&ping)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    // A `DELETE` the upstream refuses: refused, and the binding is gone all the same.
    refuse.store(401, Ordering::SeqCst);
    assert_refused(
        send(&proxy, Method::DELETE, Some("sess-1"), None).await,
        "DELETE",
    )
    .await;
    refuse.store(0, Ordering::SeqCst);
    let resp = send(&proxy, Method::POST, Some("sess-1"), Some(&ping)).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// attenuo's own `401` is unchanged: a request without a token never reaches the upstream.
#[tokio::test]
async fn attenuos_own_401_is_unchanged() {
    let up = refusing(StatusCode::UNAUTHORIZED, "application/json").await;
    let proxy = spawn_router(router(plain(&up.url("/mcp")), authorizer()))
        .await
        .unwrap();
    let resp = reqwest::Client::new()
        .post(proxy.url(&format!("/mcp/{SERVER}")))
        .header("content-type", "application/json")
        .body(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let challenge = resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.starts_with("Bearer realm=\"attenuo\""),
        "{challenge}"
    );
    assert!(!challenge.contains("evil.example"), "{challenge}");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["data"]["reason"], "missing_token", "{body}");
}
