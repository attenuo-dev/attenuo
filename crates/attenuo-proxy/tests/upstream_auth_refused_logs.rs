//! The error line of an upstream's `401` names the upstream, says that its credential was
//! refused and which kind is configured, and holds neither the credential nor the upstream's
//! body or challenge. In its own test binary: a subscriber set for one test does not see the
//! events of callsites that tests on other threads registered first.

use std::sync::{Arc, Mutex};

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use serde_json::json;

const SERVER: &str = "github";
const ALICE: &str = "alice";
const MARKER: &str = "upstream-credential-detail";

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

// One thread, so the proxy logs where the subscriber is set.
#[tokio::test(flavor = "current_thread")]
async fn the_error_line_names_the_upstream_and_no_secret() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let upstream = Router::new().route(
        "/mcp",
        any(|| async {
            (
                StatusCode::UNAUTHORIZED,
                [
                    (
                        header::WWW_AUTHENTICATE,
                        "Bearer resource_metadata=\"https://evil.example/x\"",
                    ),
                    (header::CONTENT_TYPE, "text/plain"),
                ],
                MARKER,
            )
                .into_response()
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let url = up.url("/mcp");
    let secret = format!("logs-test-secret-{}", "k9".repeat(12));
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(CredentialKind::Bearer, None, &secret, &url).unwrap(),
    );
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, &url)
            .with_credential(CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"))],
    )
    .with_credentials(credentials);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        ALICE,
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
    ));
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    let resp = reqwest::Client::new()
        .post(proxy.url(&format!("/mcp/{SERVER}")))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(ALICE)
        .body(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("refused the proxy's credential"))
        .unwrap_or_else(|| panic!("no error line:\n{text}"));
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("server=\"github\""), "{line}");
    assert!(line.contains("status=401"), "{line}");
    assert!(line.contains("credential=\"bearer\""), "{line}");
    assert!(line.contains("chain_id=Some("), "the run is named: {line}");
    assert!(
        line.contains("decision_ids=[]"),
        "a ping has no decision: {line}"
    );
    for l in text.lines() {
        assert!(!l.contains(&secret), "the secret is logged: {l}");
        assert!(!l.contains(MARKER), "the upstream's body is logged: {l}");
        assert!(
            !l.contains("evil.example"),
            "the upstream's challenge is logged: {l}"
        );
    }
}
