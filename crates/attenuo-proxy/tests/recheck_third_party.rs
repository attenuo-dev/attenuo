//! The lease re-check after the append with an authorizer that does not re-check after its
//! own append (ADR-0037 section 11, `Authorizer::rechecks_after_append` false, the default):
//! the proxy checks the chain itself, through `Authorizer::recheck_allowed`, before it
//! forwards an allowed call.

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::jsonrpc::CODE_DENIED;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, StaticAuthorizer};
use attenuo_proxy::{router, ProxyConfig, UpstreamConfig};
use serde_json::{json, Value};

const BEARER: &str = "t";

async fn call(client: &reqwest::Client, url: &str, id: u64) -> Value {
    client
        .post(url)
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {}}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// A lease revoked after the authorizer allowed the call (and before the forward) stops the
/// call: the answer is the lease denial and the upstream never sees it.
#[tokio::test]
async fn a_third_party_allow_is_rechecked_before_the_forward() {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", upstream_task.url("/mcp"))],
    );
    let proxy = spawn_router(router(config, authorizer.clone()))
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let url = proxy.url("/mcp/s");

    // Live chain: forwarded.
    let body = call(&client, &url, 1).await;
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(upstream.recorded_calls().len(), 1);

    authorizer.revoke_after_next_allow(BEARER);
    let body = call(&client, &url, 2).await;
    assert_eq!(body["error"]["code"], json!(CODE_DENIED), "{body}");
    assert_eq!(body["error"]["data"]["reason"], "lease_revoked", "{body}");
    // The authorizer's own record of the call is an allow: the re-check ran after it.
    let decisions = authorizer.decisions();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[1].decision, attenuo_core::Decision::Allow);
    assert_eq!(
        upstream.recorded_calls().len(),
        1,
        "the stopped call reached the upstream"
    );
}
