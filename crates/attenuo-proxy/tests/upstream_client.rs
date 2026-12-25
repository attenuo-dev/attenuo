//! `ProxyConfig::upstream_client`: every request to every upstream, with a credential or
//! without, goes through the caller's client when it gives one (the server's tenants build it
//! under their egress rule), and through the proxy's own otherwise. Over real sockets.

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamClient, UpstreamConfig,
    UpstreamCredential, UpstreamCredentials,
};
use reqwest::StatusCode;
use serde_json::json;

const ALICE: &str = "alice";
/// A name only the caller's client resolves.
const HOST: &str = "upstream.client.test";

fn authorizer() -> Arc<StaticAuthorizer> {
    Arc::new(StaticAuthorizer::new().with_chain(
        ALICE,
        test_chain(
            "user:alice",
            "agent:a",
            [
                Capability::new("plain", "*"),
                Capability::new("secret", "*"),
            ],
        ),
    ))
}

/// A secret built at run time.
fn secret() -> String {
    format!("client-test-{}", "q7".repeat(10))
}

/// The proxy for `plain` and `secret` (with a bearer credential) at `HOST` on `port`, with
/// `client` when given.
async fn proxy(port: u16, client: Option<UpstreamClient>) -> Spawned {
    let url = format!("http://{HOST}:{port}/mcp");
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        "secret",
        UpstreamCredential::new(CredentialKind::Bearer, None, &secret(), &url).unwrap(),
    );
    let mut config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![
            UpstreamConfig::new("plain", &url),
            UpstreamConfig::new("secret", &url).with_credential(
                CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"),
            ),
        ],
    )
    .with_credentials(credentials);
    if let Some(c) = client {
        config = config.with_upstream_client(c);
    }
    spawn_router(router(config, authorizer())).await.unwrap()
}

async fn initialize(proxy: &Spawned, server: &str) -> StatusCode {
    attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap()
        .post(proxy.url(&format!("/mcp/{server}")))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(ALICE)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "1"}}}))
        .send()
        .await
        .unwrap()
        .status()
}

/// With the caller's client, both upstreams (one with a credential) are reached through it:
/// the name only it resolves works, and the credential is still added. Without it, the
/// proxy's own clients cannot resolve the name and nothing is reached.
#[tokio::test]
async fn every_upstream_request_goes_through_the_callers_client() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve(HOST, up.addr)
        .build()
        .unwrap();
    let with = proxy(up.addr.port(), Some(UpstreamClient::new(client))).await;
    for server in ["plain", "secret"] {
        assert_eq!(initialize(&with, server).await, StatusCode::OK, "{server}");
    }
    let seen = fake.recorded_requests();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].headers.get("authorization").is_none());
    assert_eq!(
        seen[1].headers.get("authorization").unwrap(),
        &format!("Bearer {}", secret())
    );

    let without = proxy(up.addr.port(), None).await;
    for server in ["plain", "secret"] {
        // Not reached: `502`, or whatever a proxy of the environment answers for the name.
        assert_ne!(
            initialize(&without, server).await,
            StatusCode::OK,
            "{server}"
        );
    }
    assert_eq!(
        fake.recorded_requests().len(),
        2,
        "nothing more was reached"
    );
}
