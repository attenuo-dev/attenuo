//! ADR-0030: no log line holds an upstream's credential, at the most verbose level of every
//! crate. In its own test binary: a subscriber set for one test does not see the events of
//! callsites that tests on other threads registered first.

use std::sync::{Arc, Mutex};

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use axum::http::StatusCode;
use serde_json::{json, Value};

const SERVER: &str = "github";
const TOKEN: &str = "attenuo-agent-token-abc";
const SECRET: &str = "ghp_UPSTREAM-s3cr3t-0123456789";

fn call(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"path": "README.md"}}})
}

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

/// At the most verbose level, of every crate (the HTTP client and server included), no log
/// line holds the secret, for an allowed call, a denied one and an upstream that refuses.
// One thread, so the proxy, the upstream and the client log where the subscriber is set.
#[tokio::test(flavor = "current_thread")]
async fn no_log_line_holds_the_secret() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // An upstream that wants another value refuses with 401.
    let fake = FakeMcpServer::new(&["read_file", "delete_repo"])
        .with_required_header("authorization", "Bearer something-else");
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, &url).unwrap(),
    );
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, &url)
            .with_credential(CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"))],
    )
    .with_credentials(credentials);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(
        TOKEN,
        test_chain(
            "user:alice",
            "agent:reader",
            [Capability::new(SERVER, "read_*")],
        ),
    ));
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    let post = |body: Value| {
        reqwest::Client::new()
            .post(proxy.url(&format!("/mcp/{SERVER}")))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(TOKEN)
            .body(body.to_string())
            .send()
    };
    let resp = post(call(1, "read_file")).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
    assert_eq!(fake.recorded_requests().len(), 1);
    let resp = post(call(2, "delete_repo")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // An upstream that is gone.
    drop(up);
    let _ = post(call(3, "read_file")).await;

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("request authorized"), "{text}");
    assert!(!text.contains(SECRET) && !text.contains("s3cr3t"), "{text}");
}
