//! ADR-0030 and ADR-0046: a credential bound for a plain `http://` or loopback upstream, shared
//! or the user's own, does not go through a forward proxy named in the environment, which would
//! see it. One test in its own binary, because the variables that name the proxy hold for the
//! whole process. Upstreams without a credential are in `upstream_env_proxy.rs`.

mod env_proxy;
mod user_source;

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use env_proxy::EnvProxy;
use reqwest::StatusCode;
use serde_json::{json, Value};
use user_source::{MemorySource, Upstream};

const TOKEN: &str = "agent-token";
const SECRET: &str = "ghp_ENVPROXY-s3cr3t-0123456789";

#[tokio::test]
async fn an_environment_proxy_never_sees_a_credential_for_http_or_loopback() {
    let env = EnvProxy::start().await;

    let with_credential = FakeMcpServer::new(&["read_file"])
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let by_localhost = FakeMcpServer::new(&["read_file"])
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let a = with_credential.spawn().await.unwrap();
    let b = by_localhost.spawn().await.unwrap();
    let a_url = a.url("/mcp");
    let b_url = format!("http://localhost:{}/mcp", b.addr.port());
    // A name that resolves nowhere: reached directly, it fails.
    let c_url = "http://upstream.test/mcp".to_owned();
    let per_user = Upstream::default();
    let d = per_user.spawn().await;

    let mut credentials = UpstreamCredentials::new();
    let source = CredentialConfig::new(CredentialKind::Bearer).with_secret_env("UNUSED");
    let mut upstreams = Vec::new();
    for (name, url) in [("ip", &a_url), ("name", &b_url), ("http", &c_url)] {
        credentials.insert(
            name,
            UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, url.as_str()).unwrap(),
        );
        upstreams.push(UpstreamConfig::new(name, url.as_str()).with_credential(source.clone()));
    }
    upstreams.push(UpstreamConfig::new("plain", &c_url));
    upstreams.push(UpstreamConfig::new("user", d.url("/mcp")));
    upstreams.push(UpstreamConfig::new("user_http", &c_url));
    let user_source = MemorySource::new("https://idp.test");
    let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstreams)
        .with_credentials(credentials)
        .with_user_credential_source("user", user_source.clone())
        .unwrap()
        .with_user_credential_source("user_http", MemorySource::new("https://idp.test"))
        .unwrap();
    let caps =
        ["ip", "name", "http", "plain", "user", "user_http"].map(|s| Capability::new(s, "*"));
    let auth = Arc::new(
        StaticAuthorizer::new().with_chain(TOKEN, test_chain("user:alice", "agent:a", caps)),
    );
    let proxy = spawn_router(router(config, auth)).await.unwrap();
    // The test's own client talks to the proxy directly.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let call = |server: &str| {
        client
            .post(proxy.url(&format!("/mcp/{server}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "read_file", "arguments": {}}}))
            .send()
    };

    for (server, fake) in [("ip", &with_credential), ("name", &by_localhost)] {
        let resp = call(server).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{server}");
        let v: Value = resp.json().await.unwrap();
        assert!(v["result"].is_object(), "{server}: {v}");
        assert_eq!(fake.recorded_requests().len(), 1, "{server}");
    }
    let resp = call("user").await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "user");
    let seen = per_user.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].token(), user_source.tokens()[0]);
    for server in ["http", "user_http"] {
        let resp = call(server).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{server}");
        let v: Value = resp.json().await.unwrap();
        let reason = &v["error"]["data"]["reason"];
        assert_eq!(reason, "upstream_unreachable", "{server}: {v}");
    }
    assert_eq!(env.seen(), Vec::<String>::new());
    // The control: without a credential the same URL is reached through the environment's proxy.
    let resp = call("plain").await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(env.seen(), ["POST http://upstream.test/mcp"]);
}
