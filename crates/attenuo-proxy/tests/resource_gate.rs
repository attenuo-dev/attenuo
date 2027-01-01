//! The RFC 8707 resource check of `/mcp/{server}` (ADR-0032), with the test authorizer: its
//! record window opens only on a record that was written (SR-81, as for lease refusals), and
//! it runs before the upstream credential gate (ADR-0030), so a token bound elsewhere is
//! refused for its binding whatever else the request would be refused for.

use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::jsonrpc::CODE_UNAUTHORIZED;
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, StaticAuthorizer};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, ResourceBinding, UpstreamConfig,
    UpstreamCredential, UpstreamCredentials, DECISION_ID_HEADER, REASON_RESOURCE_REQUIRED,
};
use reqwest::Method;
use serde_json::{json, Value};

const BEARER: &str = "t";
const SERVER: &str = "s";

/// The binding of `s` under `"required"`: the test authorizer's tokens are bound to no
/// resource, so each one is refused with `resource_required`.
fn required() -> ResourceBinding {
    ResourceBinding {
        urls: BTreeMap::from([(SERVER.to_owned(), "https://a.test/mcp/s".to_owned())]),
        required: true,
    }
}

/// `method /mcp/s` with the bearer: status, `data.reason`, and the decision id (header and
/// body agree).
async fn send(client: &reqwest::Client, url: &str, method: Method) -> (u16, Value, Option<String>) {
    let mut req = client
        .request(method.clone(), url)
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream");
    if method == Method::POST {
        req = req.json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    } else {
        req = req.header("mcp-session-id", "session-1");
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let header = resp
        .headers()
        .get(DECISION_ID_HEADER)
        .map(|h| h.to_str().unwrap().to_owned());
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if status == 401 {
        assert_eq!(body["error"]["code"], CODE_UNAUTHORIZED, "{body}");
        assert_eq!(
            body["error"]["data"]["decision_id"]
                .as_str()
                .map(str::to_owned),
            header,
            "{body}"
        );
    }
    (status, body["error"]["data"]["reason"].clone(), header)
}

/// With appends failing, two resource refusals of one chain, server, tool and reason in one
/// window each try to record and name no decision id. With appends succeeding again, the next
/// is recorded and the one after it names that record and writes none.
#[tokio::test]
async fn a_failed_append_opens_no_resource_window_sr81() {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new(SERVER, "*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, upstream_task.url("/mcp"))],
    )
    .with_resource_binding(required());
    let proxy = spawn_router(router(config, authorizer.clone()))
        .await
        .unwrap();
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    let url = proxy.url("/mcp/s");

    authorizer.fail_rejections(true);
    for _ in 0..2 {
        let (status, reason, id) = send(&client, &url, Method::POST).await;
        assert_eq!((status, reason), (401, json!(REASON_RESOURCE_REQUIRED)));
        assert_eq!(id, None, "a record that was not written is not named");
    }
    assert_eq!(
        authorizer.rejection_attempts(),
        2,
        "the second refusal was suppressed behind a record that was never written"
    );
    assert!(authorizer.decisions().is_empty());

    authorizer.fail_rejections(false);
    let (_, _, first) = send(&client, &url, Method::POST).await;
    let records = authorizer.decisions();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].reason, REASON_RESOURCE_REQUIRED);
    assert_eq!(first, Some(records[0].id.to_string()));
    let (status, _, again) = send(&client, &url, Method::POST).await;
    assert_eq!(status, 401);
    assert_eq!(again, first);
    assert_eq!(authorizer.rejection_attempts(), 3);
    assert_eq!(authorizer.decisions().len(), 1);
}

/// A secret for the credential, built at run time.
fn secret() -> String {
    format!("resource-gate-secret-{}", "k4".repeat(12))
}

/// An upstream `s` with a credential, and a token whose capabilities name only `other`: the
/// credential gate refuses it at `s` (403 `capability_denied`). With `"required"` the token
/// is refused for its binding first (401 `resource_required`), on `POST`, `GET` and
/// `DELETE`, and nothing reaches the upstream.
#[tokio::test]
async fn the_resource_check_comes_before_the_credential_gate_adr0032() {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let url = upstream_task.url("/mcp");
    let config = |binding: ResourceBinding| {
        let mut credentials = UpstreamCredentials::new();
        credentials.insert(
            SERVER,
            UpstreamCredential::new(CredentialKind::Bearer, None, &secret(), &url).unwrap(),
        );
        ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new(SERVER, url.as_str()).with_credential(
                CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"),
            )],
        )
        .with_credentials(credentials)
        .with_resource_binding(binding)
    };
    let chain = test_chain("user:a", "agent:a", [Capability::new("other", "*")]);
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    for (binding, expected) in [
        (
            ResourceBinding::default(),
            (403, json!("capability_denied")),
        ),
        (required(), (401, json!(REASON_RESOURCE_REQUIRED))),
    ] {
        let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain.clone()));
        let proxy = spawn_router(router(config(binding), authorizer))
            .await
            .unwrap();
        for method in [Method::POST, Method::GET, Method::DELETE] {
            let (status, reason, _) = send(&client, &proxy.url("/mcp/s"), method.clone()).await;
            assert_eq!((status, reason), expected, "{method}");
        }
    }
    assert!(upstream.recorded_requests().is_empty());
}
